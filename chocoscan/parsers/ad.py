"""
Sorties Active Directory à croiser (voir adpaths.py) : collecte BloodHound (nœuds, droits, GPO
liées, confiances de domaine, sessions), objets modifiables (bloodyAD), vulnérabilités AD CS
(Certipy) et délégations (impacket-findDelegation).
"""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path

from chocoscan import kev
from chocoscan.parsers import ParseResult
from chocoscan.hashes import new_cred
from chocoscan.workspace import Finding

MAX_JSON = 200 * 1024 * 1024        # taille décompressée d'un fichier de la collecte
MAX_EDGES = 200_000
MAX_SESSIONS = 5_000

# ── BloodHound ───────────────────────────────────────────────────────────────

_ZIP = re.compile(r"Compressing output into\s+(\S+\.zip)")
_KINDS = ("users", "groups", "computers", "domains", "gpos", "ous", "containers")


def read_bloodhound(zip_path: Path) -> dict:
    """Nœuds et droits d'un zip BloodHound CE (bloodhound-ce-python ou SharpHound)."""
    raw: dict[str, list] = {}
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            kind = next((k for k in _KINDS if info.filename.lower().endswith(f"{k}.json")), None)
            if not kind or info.file_size > MAX_JSON:
                continue
            doc = json.loads(z.read(info).decode("utf-8-sig", errors="replace"))
            raw.setdefault(kind, []).extend(doc.get("data") or [])

    nodes: dict[str, dict] = {}
    ids: dict[str, str] = {}        # ObjectIdentifier -> clé du nœud (le nom de compte si possible)
    for kind, items in raw.items():
        for o in items:
            oid = str(o.get("ObjectIdentifier") or "")
            if not oid:
                continue
            p = o.get("Properties") or {}
            sam = str(p.get("samaccountname") or "")
            name = sam or str(p.get("name") or oid).split("@")[0]
            # Les groupes intégrés gardent leur SID : leur nom dépend de la langue du domaine
            builtin = "-S-1-" in oid or (oid.startswith("S-1-5-21-") and oid.rsplit("-", 1)[-1] in
                                         ("512", "516", "518", "519"))
            key = oid.lower() if builtin or not sam else sam.lower()
            ids[oid] = key
            node = {"name": name, "type": {"users": "user", "groups": "group", "computers": "computer",
                                           "domains": "domain", "gpos": "gpo", "ous": "ou",
                                           "containers": "container"}[kind]}
            if p.get("distinguishedname"):
                node["dn"] = str(p["distinguishedname"])
            if p.get("enabled") is not False:
                if p.get("dontreqpreauth"):
                    node["asrep"] = True
                if p.get("hasspn"):
                    node["spn"] = True
            if kind == "computers" and (o.get("IsDC") or str(o.get("PrimaryGroupSID", "")).endswith("-516")):
                node["dc"] = True
            nodes[key] = node

    def ref(oid: str) -> str:
        return ids.get(oid) or oid.lower()

    edges: list[list[str]] = []
    contains: dict[str, list[str]] = {}      # domaine/OU/conteneur -> ce qu'il contient directement
    gplinks: dict[str, list[list]] = {}      # OU/domaine -> [[gpo, appliquée de force], ...]
    trusts: list[dict] = []
    sessions: list[list] = []                # [machine, utilisateur]
    for kind, items in raw.items():
        for o in items:
            oid = str(o.get("ObjectIdentifier") or "")
            if not oid:
                continue
            dst = ref(oid)
            for ace in o.get("Aces") or []:
                sid, right = str(ace.get("PrincipalSID") or ""), str(ace.get("RightName") or "")
                if sid and right and len(edges) < MAX_EDGES:
                    edges.append([ref(sid), right, dst])
            for m in o.get("Members") or []:
                if m.get("ObjectIdentifier"):
                    edges.append([ref(str(m["ObjectIdentifier"])), "MemberOf", dst])
            primary = str(o.get("PrimaryGroupSID") or "")
            if primary:
                edges.append([dst, "MemberOf", ref(primary)])
            if kind in ("domains", "ous", "containers"):
                for c in o.get("ChildObjects") or []:
                    coid = str(c.get("ObjectIdentifier") or "")
                    if coid:
                        contains.setdefault(dst, []).append(ref(coid))
                for link in o.get("Links") or []:
                    guid = str(link.get("GUID") or "")
                    if guid:
                        gplinks.setdefault(dst, []).append([ref(guid), bool(link.get("IsEnforced"))])
            if kind == "domains":
                for t in o.get("Trusts") or []:
                    trusts.append({"from": dst, "target": str(t.get("TargetDomainName") or ""),
                                   "target_sid": str(t.get("TargetDomainSid") or ""),
                                   "direction": str(t.get("TrustDirection") or ""),
                                   "type": str(t.get("TrustType") or ""),
                                   "transitive": bool(t.get("IsTransitive")),
                                   "sidfilter": bool(t.get("SidFilteringEnabled"))})
            if kind == "computers":
                for field in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
                    for s in (o.get(field) or {}).get("Results") or []:
                        usid = str(s.get("UserSID") or "")
                        # Un serveur voit la session d'un autre poste : la machine est ComputerSID, pas `o`
                        where = ref(str(s.get("ComputerSID") or oid))
                        if usid and len(sessions) < MAX_SESSIONS:
                            sessions.append([where, ref(usid)])
    return {"nodes": nodes, "edges": edges, "contains": contains, "gplinks": gplinks,
            "trusts": trusts, "sessions": sessions}


def parse_bloodhound(base: Path, console: str, state) -> ParseResult:
    m = _ZIP.search(console)
    if not m:
        return ParseResult()
    zip_path = base.parent / Path(m.group(1)).name     # jamais hors du dossier des jobs
    if not zip_path.is_file():
        return ParseResult()
    bh = read_bloodhound(zip_path)
    return ParseResult(ad={"bh": bh}) if bh["nodes"] else ParseResult()


# ── bloodyAD get writable ────────────────────────────────────────────────────

_DANGEROUS = {
    "member": "AddMember",
    "msds-keycredentiallink": "AddKeyCredentialLink",
    "serviceprincipalname": "WriteSPN",
    "msds-allowedtoactonbehalfofotheridentity": "AddAllowedToAct",
    "useraccountcontrol": "GenericWrite",
    "gplink": "WriteGPLink",
    "permission": "GenericWrite",
    "owner": "WriteOwner",
    "dacl": "WriteDacl",
}
# Droits que tout compte authentifié a déjà : rien à en tirer
_NOISE = ("cn=foreignsecurityprincipals,", "dc=domaindnszones,", "dc=forestdnszones,", "cn=microsoftdns,",
          "cn=deleted objects,")


def parse_writable(base: Path, console: str, state) -> ParseResult:
    blocks: list[tuple[str, set[str]]] = []
    for line in console.splitlines():
        key, sep, value = line.partition(": ")
        if not sep:
            continue
        if key == "distinguishedName":
            blocks.append((value.strip(), set()))
        elif blocks and "WRITE" in value:
            right = _DANGEROUS.get(key.strip().lower())
            if right:
                blocks[-1][1].add(right)
    if not blocks:                   # essai raté : les droits trouvés la fois d'avant restent
        return ParseResult()
    entries = []
    for dn, rights in blocks[:5000]:
        low = dn.lower()
        if not rights or any(n in low for n in _NOISE):
            continue
        name = re.sub(r"\\(.)", r"\1", re.split(r"(?<!\\),", dn)[0].split("=", 1)[-1])
        kind = "domain" if low.startswith("dc=") else "ou" if low.startswith("ou=") else ""
        if rights >= {"AddMember"}:
            kind = "group"
        # Les droits précis l'emportent sur le « permission: WRITE » général
        if len(rights) > 1:
            rights.discard("GenericWrite")
        entries.append([dn, name, kind, sorted(rights)])
    findings = [Finding(source="ad", title=f"Modifiable : {name}", severity="medium",
                        detail=f"{dn} · {', '.join(rights)}", target=name)
                for dn, name, _, rights in entries[:100]]
    # Le compte utilisé est ajouté par le gestionnaire de jobs (il n'est pas dans la sortie)
    return ParseResult(findings=findings, ad={"writable": {"": entries}})


# ── Certipy find ─────────────────────────────────────────────────────────────

_SECTION = re.compile(r"^(Certificate Authorities|Certificate Templates|Issuance Policies)\s*$")
_ENTRY = re.compile(r"^  \d+\s*$")
_FIELD = re.compile(r"^ {4}(Template Name|CA Name|Certificate Authorities)\s*: (.*)$")
_VULN = re.compile(r"^ {6}(ESC\d+)\s*: (.*)$")


def parse_certipy(base: Path, console: str, state) -> ParseResult:
    hits: list[dict] = []
    section, props, in_vulns = "", {}, False
    seen = False
    for line in console.splitlines():
        m = _SECTION.match(line)
        if m:
            section, props, in_vulns, seen = m.group(1), {}, False, True
            continue
        if _ENTRY.match(line):
            props, in_vulns = {}, False
            continue
        m = _FIELD.match(line)
        if m:
            props[m.group(1)] = m.group(2).strip()
            in_vulns = False
            continue
        if line.startswith("    [") and not line.startswith("     "):
            in_vulns = line.strip() == "[!] Vulnerabilities"
            continue
        if in_vulns:
            v = _VULN.match(line)
            if v:
                template = props.get("Template Name", "") if section == "Certificate Templates" else ""
                ca = props.get("CA Name", "") or props.get("Certificate Authorities", "")
                hits.append({"esc": v.group(1), "template": template, "ca": ca, "why": v.group(2).strip()})
    if not seen:
        return ParseResult()
    cas = [h["ca"] for h in hits if h["ca"]]
    for h in hits:
        h["ca"] = h["ca"] or (cas[0] if cas else "")
    findings = [Finding(source="adcs", severity="high", target=h["template"] or h["ca"],
                        title=f"{h['esc']} : {h['template'] or h['ca']}", detail=h["why"]) for h in hits]
    if cas:                 # Certipy ne cherche pas Certighost : on le signale dès qu'une AC existe
        findings.append(_certighost(cas[0], state))
    return ParseResult(findings=findings, ad={"adcs": hits})


def _certighost(ca: str, state) -> Finding:
    """CVE-2026-54121 : une AC non corrigée laisse n'importe quel compte usurper un DC via l'enrôlement
    « chase ». Certipy ne le voit pas ; à vérifier à la main (le drapeau n'est pas dans la sortie `find`)."""
    return Finding(
        source="adcs", severity="high", confidence="à vérifier", checkable=False,
        kev=any(e.cve == "CVE-2026-54121" for e in kev.cached() or []),     # le rapport le dit : lu dans le catalogue
        cve="CVE-2026-54121", host=getattr(state, "target", ""), target=ca,
        title=f"Certighost (CVE-2026-54121) à vérifier sur {ca}",
        detail=("Une AD CS non corrigée (avant juillet 2026) avec le drapeau de repli « chase » "
                "(EDITF_ENABLECHASECLIENTDC) laisse un compte ordinaire se faire passer pour un DC, puis "
                "DCSync. Certipy find ne le signale pas. À vérifier si MachineAccountQuota > 0 (NetExec -M maq) "
                "et si le modèle Machine est enrôlable."))


# ── certipy auth : le hash NT rendu, gardé comme identifiant ──────────────────

_CERTIPY_HASH = re.compile(r"(?i)Got hash for '([^'@]+)(?:@[^']*)?'\s*:\s*([0-9a-f]{32}:[0-9a-f]{32})")


def parse_certipy_auth(base: Path, console: str, state) -> ParseResult:
    creds = []
    for m in _CERTIPY_HASH.finditer(console):
        creds.append(new_cred(user=m.group(1), secret=m.group(2).lower(), kind="hash NTLM",
                              service="smb", source="certipy auth"))
    return ParseResult(creds=creds)


# ── impacket-findDelegation ──────────────────────────────────────────────────

_HEADER = "AccountName"


def parse_delegation(base: Path, console: str, state) -> ParseResult:
    lines = console.splitlines()
    rows: list[dict] = []
    found = False
    for i, line in enumerate(lines[:-1]):
        if not line.startswith(_HEADER) or "DelegationType" not in line or not lines[i + 1].startswith("---"):
            continue
        found = True
        # Les colonnes se lisent d'après les tirets : un type comme « Constrained w/ … » a des espaces
        cols = [m.span() for m in re.finditer(r"-+", lines[i + 1])]
        for row in lines[i + 2:]:
            if not row.strip():
                break
            cells = [row[a:cols[n + 1][0] if n + 1 < len(cols) else None].strip()
                     for n, (a, _) in enumerate(cols)]
            if len(cells) >= 4 and cells[0]:
                rows.append({"account": cells[0], "type": cells[2], "rights": "" if cells[3] == "N/A" else cells[3]})
    if not found and "No entries found" not in console:
        return ParseResult()
    findings = [Finding(source="ad", severity="medium", target=r["account"],
                        title=f"Délégation {r['type']} : {r['account']}", detail=r["rights"]) for r in rows]
    return ParseResult(findings=findings, ad={"delegation": rows})


PARSERS = {"bloodhound": parse_bloodhound, "writable": parse_writable, "certipy": parse_certipy,
           "certipy-auth": parse_certipy_auth, "delegation": parse_delegation}
