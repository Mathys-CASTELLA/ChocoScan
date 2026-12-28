"""
CVE « peu mais fiables », recherchées en ligne.

Les CVE viennent du NVD (voir nvd.py) : pour chaque service, toutes les CVE de
son produit, puis ChocoScan compare lui-même la version exacte aux plages
vulnérables. Niveaux de confiance :

    confirmé     la commande de vérification a trouvé la preuve
    probable     version exacte dans la plage, attaque à distance, exploit
                 public ou exploitation connue (CISA KEV), pas de backport
    à vérifier   le reste : version partielle ou approchée (« 9.6.0 or later »),
                 backport possible (Ubuntu, Debian…), pas d'exploit public,
                 attaque locale…
    écarté       la vérification n'a pas trouvé la preuve (masqué par défaut)

Cibles : les services vus par nmap, et les applications web reconnues avec leur
version (Langflow, LiteLLM, Grafana… derrière nginx : voir webapps.py).

Pas de version détectée = pas de CVE. C'est la principale source de faux
positifs de la v1.

Exception : les technos Microsoft très courantes (IIS / ASP.NET, Exchange,
SharePoint, RDP) dont la version visible ne dit rien du niveau de correctifs.
Pour elles, les CVE ajoutées au catalogue CISA KEV ces trois derniers mois
sont remontées « à vérifier », avec l'avertissement « vérifier le build »
(voir kev.py).

checks.yaml (+ ~/.chocoscan/checks.d/) n'est pas une base de CVE : il donne,
pour quelques CVE connues, une commande qui prouve la vulnérabilité et le
module d'exploit à utiliser.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from chocoscan import kev as kev_mod
from chocoscan import filecache, nvd, versions
from chocoscan.workspace import Finding, Service, home_dir

CHECKS_FILE = Path(__file__).with_name("checks.yaml")
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
DISTRO_RE = re.compile(r"\b(ubuntu|debian|deb\d+u\d+|el\d|centos|red ?hat|rhel|fedora|suse|"
                       r"amzn|alpine|raspbian|\d+ubuntu\d)", re.I)
OPS = ("==", ">=", "<=", ">", "<")

CONFIRMED, PROBABLE, VERIFY, DISMISSED = "confirmé", "probable", "à vérifier", "écarté"


def nvd_url(cve_id: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}"


# ── Comparaison de versions ───────────────────────────────────────────────────

def vkey(version: str) -> tuple:
    """'8.9p1' -> (8, 9, 'p', 1) ; '2.4.49' -> (2, 4, 49)."""
    parts = re.findall(r"\d+|[a-z]+", version.lower())
    return tuple(int(p) if p.isdigit() else p for p in parts)


def _cmp(a: tuple, b: tuple) -> int:
    for x, y in zip(a, b):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        # chiffre contre lettre : 1.0 < 1.0p1, et 1.0rc1 < 1.0.1
        if isinstance(x, str) and isinstance(y, str):
            return -1 if x < y else 1
        return 1 if isinstance(x, int) else -1
    return (len(a) > len(b)) - (len(a) < len(b))


def in_range(version: str, spec: str) -> bool:
    """spec : '>=2.4.49,<=2.4.50' (ET entre les conditions)."""
    v = vkey(version)
    for cond in spec.split(","):
        cond = cond.strip()
        op = next(o for o in OPS if cond.startswith(o))
        c = _cmp(v, vkey(cond[len(op):].strip()))
        ok = {"==": c == 0, ">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0}[op]
        if not ok:
            return False
    return True


def precision(spec: str) -> int:
    """Nombre de composants numériques le plus fin utilisé dans la plage."""
    return max(len(re.findall(r"\d+", c)) for c in spec.split(","))


# ── Vérifications connues (checks.yaml) ───────────────────────────────────────

@dataclass
class Check:
    cmd: str
    confirm: str
    needs: str = ""


@dataclass
class Known:
    id: str
    title: str = ""
    exploit: str = ""
    check: Check | None = None


def validate_known(raw: dict) -> Known:
    allowed = {"id", "title", "exploit", "check"}
    if not isinstance(raw, dict) or set(raw) - allowed:
        raise ValueError(f"Entrée invalide : {raw!r:.80}")
    if not CVE_ID_RE.match(str(raw.get("id", ""))):
        raise ValueError(f"id invalide : {raw.get('id')}")
    check = None
    if raw.get("check"):
        c = raw["check"]
        if not isinstance(c, dict) or not c.get("cmd") or not c.get("confirm"):
            raise ValueError(f"{raw['id']} : check doit avoir cmd et confirm")
        re.compile(c["confirm"])
        check = Check(cmd=str(c["cmd"]), confirm=str(c["confirm"]), needs=str(c.get("needs", "")))
    return Known(id=raw["id"], title=str(raw.get("title", "")), exploit=str(raw.get("exploit", "")), check=check)


def load_known(path: Path = CHECKS_FILE) -> dict[str, Known]:
    files = [path, *sorted((home_dir() / "checks.d").glob("*.yaml"))]
    return dict(filecache.cached(("checks", str(path), str(home_dir())), files, lambda: _read_known(path, files)))


def _read_known(path: Path, files: list[Path]) -> dict[str, Known]:
    known: dict[str, Known] = {}
    for f in files:
        if not f.exists():
            continue
        try:
            doc = filecache.parse_yaml(f.read_text(encoding="utf-8")) or []
            if not isinstance(doc, list):
                raise ValueError("liste attendue")
        except (OSError, ValueError, yaml.YAMLError) as e:
            if f == path:
                raise
            print(f"[chocoscan] {f.name} : {e}")
            continue
        for raw in doc:
            try:
                k = validate_known(raw)
            except (ValueError, TypeError, AttributeError, re.error) as e:
                if f == path:
                    raise
                print(f"[chocoscan] {f.name} : {e}")
                continue
            known[k.id] = k
    return known


# ── Correspondance version <-> critères du NVD ────────────────────────────────

def _nums(version: str) -> int:
    return len(re.findall(r"\d+", version))


def match_criteria(version: str, m: dict) -> tuple[bool, str, bool]:
    """(version touchée ?, plage lisible, version assez précise ?)"""
    v, upd = m.get("version", "*"), m.get("update", "*")
    if v not in ("*", "-", ""):
        target = v + ("" if upd in ("*", "-", "") else upd)
        if vkey(version) == vkey(target):
            return True, f"=={target}", _nums(version) >= _nums(target)
        # nmap écrit « 7.4 » pour OpenSSH 7.4p1 : même version, suffixe portable
        if upd.startswith("p") and vkey(version) == vkey(v) and not re.search(r"[a-z]", version, re.I):
            return True, f"=={target}", True
        return False, "", False
    conds = [op + m[k] for k, op in (("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
                                     ("versionEndIncluding", "<="), ("versionEndExcluding", "<")) if m.get(k)]
    if not conds:
        return True, "*", False                      # « toutes les versions » : trop vague
    spec = ",".join(conds)
    try:
        ok = in_range(version, spec)
    except (StopIteration, ValueError):
        return False, "", False
    return ok, spec, ok and _nums(version) >= precision(spec)


def readable(spec: str) -> str:
    if spec.startswith("=="):
        return "version touchée selon le NVD"
    return "dans la plage " + spec.replace(">=", "≥ ").replace("<=", "≤ ").replace(">", "> ").replace("<", "< ").replace(",", ", ")


def classify(svc: Service, version: str, cve: nvd.NvdCve) -> tuple[str, str] | None:
    """(confiance, raison) si la version est touchée, sinon None."""
    hits = [match_criteria(version, m) for m in cve.matches]
    hits = [h for h in hits if h[0]]
    if not hits:
        return None
    _, spec, precise = max(hits, key=lambda h: (h[2], h[1] != "*"))
    approx = versions.approximate(svc) if version == versions.version(svc) else ""
    if approx:
        # La vraie version peut être bien plus récente : seulement ce qui s'exploite, et jamais « probable »
        return (VERIFY, f"nmap ne donne qu'une version approchée (« {approx} ») : trouve la vraie avant "
                        "de tester") if cve.kev or cve.exploits else None
    full = f"{svc.product} {svc.version} {svc.extrainfo}"
    distro = DISTRO_RE.search(full)
    remote = cve.vector in ("NETWORK", "ADJACENT_NETWORK", "")
    if spec == "*":
        return VERIFY, "le NVD liste toutes les versions : dépend de la configuration"
    if not precise:
        return VERIFY, f"version partielle ({version}) : la CVE touche {spec.replace(',', ', ')}"
    where = readable(spec)
    if distro:
        return VERIFY, f"{where}, mais paquet {distro.group(0)} : correctif peut-être rétroporté"
    if not remote:
        return VERIFY, f"{where}, mais attaque locale ou physique"
    if not (cve.kev or cve.exploits):
        return VERIFY, f"{where}, aucun exploit public connu"
    return PROBABLE, where


def _exploit_link(cve: nvd.NvdCve) -> str:
    return next((u for u in cve.exploits if "exploit-db.com" in u), cve.exploits[0] if cve.exploits else "")


@dataclass
class WebTarget(Service):
    """Appli web vue comme un service, pour la même logique de correspondance des versions."""
    url: str = ""


def target_label(svc: Service) -> str:
    if isinstance(svc, WebTarget):
        return f"{svc.url} {svc.product} {svc.version}".strip()
    # port à 0 : logiciel lu dans un shell, pas un service réseau scanné (voir scan_host_software)
    where = f"{svc.host}:{svc.port}" if svc.port else svc.host
    return f"{where} {svc.product} {svc.version}".strip()


def finding_for(svc: Service, cve: nvd.NvdCve, confidence: str, reason: str, known: Known | None) -> Finding:
    desc = re.sub(r"\s+", " ", cve.desc).strip()
    short = known.title if known and known.title else (desc[:110] + ("…" if len(desc) > 110 else ""))
    where = target_label(svc)
    bits = [where, reason]
    if cve.score is not None:
        bits.append(f"CVSS {cve.score:g}" + (f" ({cve.severity.lower()})" if cve.severity else ""))
    if cve.kev:
        bits.append("exploitée dans la nature (CISA KEV)")
    if known and known.exploit:
        bits.append(known.exploit)
    return Finding(
        source="cve", title=f"{cve.id} — {short}" if short else cve.id, url=nvd_url(cve.id),
        detail=" · ".join(bits), cve=cve.id, confidence=confidence, host=svc.host, port=svc.port,
        checkable=bool(known and known.check), score=cve.score, kev=bool(cve.kev), exploit=_exploit_link(cve),
        description=cve.desc.strip(), cvss_vector=cve.cvss_vector, cwes=list(cve.cwes), refs=[dict(r) for r in cve.refs],
        target=where,
    )


MAX_VERIFY_PER_SERVICE = 25


def _is_ip(host: str) -> bool:
    return bool(re.match(r"^[\d.]+$|:", host))


def web_targets(state) -> list[WebTarget]:
    """Applis web avec version, sauf celles déjà couvertes par un service nmap (même produit, même version
    sur ce port : nginx vu par nmap sur l'IP et par WhatWeb sur le vhost, c'est le même nginx)."""
    by_port: dict[int, list[tuple]] = {}
    for svc in state.services:
        for vendor, product, v in nvd.sought(svc):
            by_port.setdefault(svc.port, []).append((svc.host, (vendor, product), v))
    out = []
    for app in getattr(state, "webapps", []) or []:
        tgt = WebTarget(host=app.host, port=app.port, name="http", product=app.name, version=app.version,
                        extrainfo=app.extra, cpe=[f"{app.cpe}:{app.version}"], url=app.url)
        prods = set(nvd.products_for(tgt))
        clean = versions.version(tgt)
        dup = any(prod in prods and ver == clean and (host == app.host or not _is_ip(app.host))
                  for host, prod, ver in by_port.get(app.port, []))
        if not dup:
            out.append(tgt)
    return out


def targets(state) -> list[Service]:
    """Tout ce dont on cherche les CVE : services nmap puis applis web."""
    return list(state.services) + web_targets(state)


def products_needed(state) -> list[tuple[str, str]]:
    return list(dict.fromkeys((vendor, product) for svc in targets(state)
                              for vendor, product, version in nvd.sought(svc) if version))


def refresh(state, lookup=None, known: dict[str, Known] | None = None,
            kev_entries: list | None = None, details=None) -> int:
    """
    Recalcule les CVE du workspace à partir des CVE du NVD déjà récupérées
    (lookup(vendor, product) -> liste ou None ; par défaut : le cache, sans réseau),
    puis ajoute les CVE KEV récentes des technos courantes (kev_entries ; par défaut
    le catalogue KEV en cache). Garde les verdicts des vérifications déjà faites.
    Renvoie le nombre de CVE.
    """
    lookup = lookup or (lambda v, p: nvd.cached(v, p))
    known = known if known is not None else load_known()
    old = {(f.cve, f.host, f.port): f for f in state.findings if f.source == "cve"}
    fresh = []
    for svc in targets(state):
        seen, rows = set(), []
        for vendor, product, version in nvd.sought(svc):
            if not version:
                continue                                # pas de version = pas de CVE
            for cve in lookup(vendor, product) or []:
                if cve.id in seen:
                    continue
                res = classify(svc, version, cve)
                if res:
                    seen.add(cve.id)
                    rows.append((cve, *res))
        rows.sort(key=lambda r: (r[1] != PROBABLE, not r[0].kev, not r[0].exploits, -(r[0].score or 0)))
        verify = 0
        for cve, conf, reason in rows:
            prev = old.get((cve.id, svc.host, svc.port))
            if prev and prev.confidence in (CONFIRMED, DISMISSED):
                fresh.append(prev)
                continue
            if conf == VERIFY:
                verify += 1
                if verify > MAX_VERIFY_PER_SERVICE:
                    continue
            fresh.append(finding_for(svc, cve, conf, reason, known.get(cve.id)))
    fresh += kev_findings(state, fresh, old, known, kev_entries, details)
    for f in fresh:                                     # un nouveau calcul ne perd pas les preuves liées
        prev = old.pop((f.cve, f.host, f.port), None)
        if prev and prev is not f:
            f.job, f.proofs = prev.job, prev.proofs
    fresh += [f for f in old.values() if f.proofs]
    fresh += nmap_vuln_findings(state, known, _places(fresh), old)
    fresh += cgi_shellshock_findings(state, known, _places(fresh), old)
    state.findings = [f for f in state.findings if f.source != "cve"] + fresh
    return len(fresh)


# ── Scripts « vuln » de nmap → CVE confirmées (exploit proposé en Accès) ─────
# Une faille prouvée par un script nmap (ex. smb-vuln-ms17-010) crée un résultat
# « nmap », qu'aucune version ne relie au NVD. L'onglet Accès ne regarde que les
# résultats « cve » : ces failles n'y apparaissaient donc jamais, et aucun exploit
# n'était proposé (cas Blue, EternalBlue). On convertit ces résultats en CVE
# confirmées, en reliant l'identifiant du script à l'entrée de checks.yaml qui porte
# la même commande de vérification (donc son exploit : module Metasploit, EDB).

_SCRIPT_IN_TITLE = re.compile(r"^([\w-]+) sur ")
_SCRIPT_IN_CHECK = re.compile(r"--script[= ]['\"]?([\w-]+)")


def _script_to_known(known: dict[str, Known]) -> dict[str, Known]:
    """{identifiant de script nmap -> entrée checks.yaml} d'après la commande de vérification."""
    out: dict[str, Known] = {}
    for kn in known.values():
        if kn.check and (m := _SCRIPT_IN_CHECK.search(kn.check.cmd)):
            out.setdefault(m.group(1), kn)
    return out


def _places(findings: list[Finding]) -> set[tuple]:
    """Où chaque CVE est déjà signalée : {(cve, hôte, port)}."""
    return {(f.cve, f.host, f.port) for f in findings}


def _covered(places: set[tuple], cve_id: str, host: str, port: int | None) -> bool:
    """CVE déjà signalée sur cet hôte et ce port (un script nmap « hôte » n'a pas de port : l'hôte suffit)."""
    return any(c == cve_id and h == host and (p == port or p is None or port is None) for c, h, p in places)


def _judged(old: dict | None, cve_id: str, host: str, port: int | None) -> Finding | None:
    """Le résultat déjà tranché par une vérification (confirmé ou écarté) : un recalcul ne l'oublie pas."""
    prev = (old or {}).get((cve_id, host, port))
    return prev if prev and prev.confidence in (CONFIRMED, DISMISSED) else None


def nmap_vuln_findings(state, known: dict[str, Known], already: set[tuple], old: dict | None = None) -> list[Finding]:
    """Résultats « cve » confirmés tirés des scripts vuln de nmap déjà VULNERABLE dans l'état.
    `already` : (cve, hôte, port) déjà signalés ; `old` : résultats du calcul précédent."""
    by_script = _script_to_known(known)
    out, seen = [], set(already)
    for f in state.findings:
        if f.source != "nmap":
            continue
        m = _SCRIPT_IN_TITLE.match(f.title)
        kn = by_script.get(m.group(1)) if m else None
        if kn is None or _covered(seen, kn.id, f.host, f.port):
            continue                                    # script inconnu, ou CVE déjà trouvée ici par le NVD
        seen.add((kn.id, f.host, f.port))
        prev = _judged(old, kn.id, f.host, f.port)
        if prev:
            out.append(prev)
            continue
        where = (f"{f.host}:{f.port}" if f.port else f.host) or "la cible"
        bits = [where, "confirmé par le script nmap"]
        if kn.exploit:
            bits.append(kn.exploit)
        out.append(Finding(
            source="cve", title=f"{kn.id} — {kn.title}" if kn.title else kn.id, url=nvd_url(kn.id),
            detail=" · ".join(bits), cve=kn.id, confidence=CONFIRMED, host=f.host, port=f.port,
            checkable=bool(kn.check), exploit=kn.exploit, target=where,
        ))
    return out


# ── Script CGI découvert → Shellshock à tester (Shocker) ─────────────────────
# http-shellshock de nmap ne teste que « / » par défaut : il ne trouve jamais le
# script réel (cgi-bin/user.sh...). Dès qu'un .sh/.cgi/.pl est trouvé sous cgi-bin
# par gobuster/ffuf/feroxbuster, on propose de le tester directement (checks.yaml).

_CGI_SCRIPT = re.compile(r"/cgi-bin/[^/]+\.(?:sh|cgi|pl)$", re.I)


def cgi_shellshock_findings(state, known: dict[str, Known], already: set[tuple],
                            old: dict | None = None) -> list[Finding]:
    """Un résultat « cve » Shellshock par script CGI trouvé (hôte:port), à vérifier à la main."""
    kn = known.get("CVE-2014-6271")
    if kn is None:
        return []
    out, seen = [], set(already)
    for f in state.findings:
        if f.source not in ("gobuster", "ffuf", "feroxbuster") or not f.url:
            continue
        if f.status is not None and f.status >= 400:
            continue
        p = urlsplit(f.url)
        if not _CGI_SCRIPT.search(p.path):
            continue
        host = p.hostname or f.host
        port = p.port or (443 if p.scheme == "https" else 80)
        if _covered(seen, kn.id, host, port):
            continue
        seen.add((kn.id, host, port))
        prev = _judged(old, kn.id, host, port)
        if prev:
            out.append(prev)
            continue
        bits = [f.url, "en-tête HTTP forgé (User-Agent)"]
        if kn.exploit:
            bits.append(kn.exploit)
        out.append(Finding(
            source="cve", title=f"{kn.id} — {kn.title}" if kn.title else kn.id, url=nvd_url(kn.id),
            detail=" · ".join(bits), cve=kn.id, confidence=VERIFY, host=host, port=port,
            checkable=bool(kn.check), exploit=kn.exploit, target=f.url,
        ))
    return out


# ── Technos courantes ↔ CVE KEV récentes (sans version précise) ──────────────

def _kev_as_nvd(e) -> nvd.NvdCve:
    """Détails minimaux depuis le KEV quand le NVD n'a pas (encore) analysé la CVE."""
    urls = [u for u in re.findall(r"https?://[^\s;]+", e.notes) if "cisa.gov/news-events/directives" not in u]
    return nvd.NvdCve(id=e.cve, desc=e.desc, kev=e.added, cwes=list(e.cwes),
                      refs=[{"url": u, "tags": ["Vendor Advisory"] if "nvd.nist.gov" not in u else []} for u in urls][:10])


def kev_reason(fam, svc: Service, e) -> str:
    version = versions.version(svc)
    seen = f"{svc.product} {version}".strip() if version else f"{svc.product or fam.label} sans version"
    warn = (f"⚠ vérifier le build : {fam.label} détecté ({seen}), la version visible ne dit pas "
            "si le correctif est appliqué")
    bits = [warn, f"ajoutée au catalogue CISA KEV le {e.added}"]
    if e.ransomware.lower() == "known":
        bits.append("utilisée par des rançongiciels")
    return " · ".join(bits)


def kev_findings(state, fresh: list[Finding], old: dict, known: dict[str, Known],
                 entries: list | None = None, details=None) -> list[Finding]:
    """CVE ajoutées au KEV ces derniers mois pour chaque techno courante reconnue (IIS, Exchange…)."""
    entries = kev_mod.cached() if entries is None else entries
    if not entries:
        return []
    details = details or nvd.cached_cve
    days = kev_mod.window_days()
    host_to_ip = {h.name.lower(): h.ip for h in getattr(state, "hostnames", []) or [] if h.name and h.ip}
    target_ip = state.target if _is_ip(getattr(state, "target", "")) else ""

    def _canon(h: str) -> str:
        if _is_ip(h):
            return h
        return host_to_ip.get(h.lower(), target_ip or h.lower())

    have = {(f.cve, _canon(f.host), f.port) for f in fresh}
    out: list[Finding] = []
    for svc in targets(state):
        chost = _canon(svc.host)
        for fam in kev_mod.families_for(svc):
            for e in kev_mod.recent(entries, fam, days):
                if (e.cve, chost, svc.port) in have:
                    continue                            # déjà vue par le NVD (ou sur un autre nom du même hôte/port)
                have.add((e.cve, chost, svc.port))
                prev = old.get((e.cve, svc.host, svc.port))
                if prev and prev.confidence in (CONFIRMED, DISMISSED):
                    out.append(prev)
                    continue
                cve = details(e.cve) or _kev_as_nvd(e)
                cve.kev = cve.kev or e.added
                if not cve.desc:
                    cve.desc = e.desc
                f = finding_for(svc, cve, VERIFY, kev_reason(fam, svc, e), known.get(e.cve))
                if not (known.get(e.cve) and known[e.cve].title) and e.name:
                    f.title = f"{e.cve} — {e.name}"
                f.kev_recent = e.added
                out.append(f)
    return out


def kev_families(state) -> list:
    """Familles de techno courantes présentes sur la cible (sans tenir compte des versions)."""
    seen: dict[str, object] = {}
    for svc in targets(state):
        for fam in kev_mod.families_for(svc):
            seen.setdefault(fam.id, fam)
    return list(seen.values())


def lookup_kev(state, force: bool = False) -> dict:
    """
    Met à jour le catalogue KEV local si une techno courante est présente, et récupère
    sur le NVD le score des CVE KEV récentes concernées. Renvoie l'état de la recherche.
    """
    fams = kev_families(state)
    if not fams:
        return {"status": "skip", "families": [], "recent": 0, "message": ""}
    labels = ", ".join(f.label for f in fams)
    status = "ok"
    try:
        entries = kev_mod.fetch(force=force)
    except kev_mod.KevError as e:
        entries = kev_mod.cached()
        if entries is None:
            return {"status": "offline", "families": [f.id for f in fams], "recent": 0,
                    "message": f"catalogue KEV injoignable ({e})"}
        status = "offline"
    days = kev_mod.window_days()
    ids = list(dict.fromkeys(x.cve for fam in fams for x in kev_mod.recent(entries, fam, days)))
    for cve_id in ids:                                  # scores CVSS : au mieux, sans bloquer
        try:
            nvd.fetch_cve(cve_id)
        except nvd.NvdError:
            break
    msg = (f"KEV : {len(ids)} CVE exploitée(s) ces {days} derniers jours pour {labels}"
           + (" (catalogue en cache, hors ligne)" if status == "offline" else ""))
    return {"status": status, "families": [f.id for f in fams], "recent": len(ids), "message": msg}


def lookup_online(products: list[tuple[str, str]], force: bool = False, progress=None) -> dict:
    """Télécharge (ou relit du cache) les CVE de chaque produit. Renvoie l'état de la recherche."""
    errors, done, from_cache, offline = [], 0, 0, False
    for i, (vendor, product) in enumerate(products):
        if offline:                                     # hors ligne : le cache seulement
            if nvd.cached(vendor, product) is not None:
                from_cache += 1
            continue
        if progress:
            progress(i, len(products), f"{vendor}:{product}")
        try:
            nvd.fetch(vendor, product, force=force)
            done += 1
        except nvd.NvdError as e:
            if "injoignable" in str(e):
                offline = True
                if nvd.cached(vendor, product) is not None:
                    from_cache += 1
            errors.append(f"{product} : {e}")
    if not products:
        status, msg = "ok", "aucun service ni appli web avec une version précise : rien à chercher"
    elif not errors:
        status, msg = "ok", f"{done} produit(s) recherché(s) sur le NVD"
    elif offline:
        status = "offline"
        msg = (f"NVD injoignable : {done + from_cache}/{len(products)} produit(s) depuis le cache"
               f" (vérifie ta connexion, ou un proxy)")
    else:
        status = "partial"
        msg = f"{done}/{len(products)} produit(s) : " + " ; ".join(errors[:3])
    return {"status": status, "at": time.time(), "products": len(products), "done": done,
            "message": msg, "errors": errors[:5]}


def apply_verdict(state, cve_id: str, host: str, port: int, vulnerable: bool) -> None:
    for f in state.findings:
        if f.source == "cve" and f.cve == cve_id and f.host == host and f.port == port:
            f.confidence = CONFIRMED if vulnerable else DISMISSED
            note = "vérifié : preuve trouvée" if vulnerable else "vérifié : preuve non trouvée"
            f.detail = re.sub(r" · vérifié : [^·]*$", "", f.detail) + f" · {note}"
