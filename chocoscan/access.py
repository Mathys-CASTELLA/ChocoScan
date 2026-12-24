"""
Accès initial : choisir et adapter le bon exploit à partir des vulnérabilités trouvées.

ChocoScan sait déjà repérer les CVE (NVD, KEV, searchsploit, nuclei), copier un exploit
public (exploits.py) et lancer un script sans shell. Ce qui restait manuel, c'est le
cœur de la phase « accès initial » d'une box :

    1. décider QUELLE faille attaquer en premier ;
    2. choisir QUEL exploit (module Metasploit ? exploit public d'Exploit-DB ?) ;
    3. l'ADAPTER à la cible : RHOST/RPORT, LHOST/LPORT, URL, charge utile.

Ce module s'occupe des trois, sans jamais rien exécuter :

    plan()            classe les CVE exploitables (confirmées d'abord, puis exploit public,
                      KEV, CVSS) et, pour chacune, liste les exploits candidats repérés dans
                      les champs déjà remplis (checks.yaml + références « Exploit » du NVD).
    advise()          le détail d'une seule faille : ses candidats et, pour chaque module
                      Metasploit, le bloc de commandes prêt à coller (options pré-remplies).
    msf_resource()    `use … / set RHOSTS … / set LHOST … / run` pour un module donné.
    analyze_script()  lit le source d'un exploit copié et repère les variables à régler
                      (rhost, lport, url…), avec la valeur suggérée depuis le workspace.

Rien ici n'ouvre de connexion ni ne lance de processus : ce sont des fonctions pures qui
transforment l'état déjà connu en commandes et en conseils. L'exécution reste au choix de
l'utilisateur (Metasploit à part, l'Atelier Scripts lance les PoC copiés).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from chocoscan import exploits
from chocoscan.cves import CONFIRMED, PROBABLE, VERIFY, DISMISSED

# Module Metasploit : exploit/…, auxiliary/…, post/…, payload/… (lettres, chiffres, _ / . séparés par /)
MSF_RE = re.compile(r"\b((?:exploit|auxiliary|post|payload)/[a-z0-9][\w.]*(?:/[\w.]+)+)", re.I)
URL_RE = re.compile(r"https?://[^\s;·|)\"']+")
# Seules pages dont le chemin désigne vraiment un module : la base Rapid7.
RAPID7_RE = re.compile(r"^https?://(?:www\.)?rapid7\.com/db/modules/", re.I)

# Ordre des confiances pour le classement (plus petit = à tenter en premier).
_CONF_ORDER = {CONFIRMED: 0, PROBABLE: 1, VERIFY: 2, DISMISSED: 9}


# ── Repérage des exploits candidats ───────────────────────────────────────────

@dataclass
class Candidate:
    kind: str           # "metasploit" | "edb" | "url" | "nmap-check"
    ref: str            # module msf, identifiant EDB, ou URL
    label: str          # texte lisible
    url: str = ""       # page Exploit-DB / avis (si connue)
    action: str = ""    # "msf" | "fetch" | "open"

    def to_dict(self) -> dict:
        return {"kind": self.kind, "ref": self.ref, "label": self.label, "url": self.url, "action": self.action}


def _edb_url(edb: str) -> str:
    return f"https://www.exploit-db.com/exploits/{edb}"


def candidates(finding, known=None) -> list[Candidate]:
    """
    Exploits candidats pour un résultat, du plus directement exploitable au plus brut.

    On rassemble tout ce que ChocoScan a déjà noté : l'indication d'exploit de checks.yaml
    (`known.exploit`), le champ `detail` du résultat, le lien d'exploit du NVD (`finding.exploit`)
    et les références du NVD taguées « Exploit ». On en extrait les modules Metasploit, les
    identifiants Exploit-DB et les autres pages d'exploit, sans doublon.
    """
    texts = []
    if known is not None and getattr(known, "exploit", ""):
        texts.append(known.exploit)
    texts.append(getattr(finding, "detail", "") or "")
    texts.append(getattr(finding, "exploit", "") or "")
    blob = "\n".join(texts)

    out: list[Candidate] = []
    seen: set[tuple[str, str]] = set()

    def add(c: Candidate) -> None:
        key = (c.kind, c.ref.lower())
        if key not in seen:
            seen.add(key)
            out.append(c)

    # 1) Modules Metasploit (les plus pratiques sur une box : options à poser puis `run`).
    #    Une adresse de blog en /post/… n'est pas un module : on ignore les URL, sauf celles de Rapid7.
    prose = URL_RE.sub(lambda m: RAPID7_RE.sub(" ", m[0]).rstrip("/") if RAPID7_RE.match(m[0]) else " ", blob)
    for mod in MSF_RE.findall(prose):
        add(Candidate("metasploit", mod, f"Metasploit · {mod}", action="msf"))

    # 2) Exploits publics Exploit-DB (copie locale via searchsploit, à lire et adapter).
    for edb in exploits.edb_ids(blob):
        add(Candidate("edb", edb, f"Exploit-DB · EDB-{edb}", url=_edb_url(edb), action="fetch"))

    # 3) Pages d'exploit référencées par le NVD (PoC, avis avec exploit…).
    for ref in getattr(finding, "refs", None) or []:
        url = (ref.get("url") or "").strip()
        tags = [t.lower() for t in (ref.get("tags") or [])]
        if not url or not any("exploit" in t for t in tags):
            continue
        if exploits.edb_ids(url) or RAPID7_RE.match(url):
            continue                                    # déjà couvert comme EDB / module
        add(Candidate("url", url, "Exploit référencé (NVD)", url=url, action="open"))

    # Lien d'exploit direct du NVD, s'il n'a rien donné d'autre.
    direct = (getattr(finding, "exploit", "") or "").strip()
    if direct and direct.startswith("http") and not exploits.edb_ids(direct):
        add(Candidate("url", direct, "Exploit public (NVD)", url=direct, action="open"))

    return out


# ── Metasploit : bloc de commandes prêt à coller ──────────────────────────────

@dataclass
class MsfContext:
    rhost: str = ""
    rport: int | None = None
    lhost: str = ""
    lport: str = "4444"


def _msf_lines(module: str, ctx: MsfContext) -> list[str]:
    """Les commandes msfconsole communes au bloc à coller et au lancement direct, sans `run`."""
    module = module.strip()
    if not MSF_RE.fullmatch(module):
        raise ValueError("Module Metasploit invalide")
    is_exploit = module.lower().startswith("exploit/")
    lines = [f"use {module}"]
    if ctx.rhost:
        lines.append(f"set RHOSTS {ctx.rhost}")
    if ctx.rport:
        lines.append(f"set RPORT {ctx.rport}")
    if is_exploit:
        if ctx.lhost:
            lines.append(f"set LHOST {ctx.lhost}")
        lines.append(f"set LPORT {ctx.lport or '4444'}")
        lines.append("check")                           # d'abord tester si le module le gère…
    return lines


def msf_resource(module: str, ctx: MsfContext) -> str:
    """
    Bloc `msfconsole` prêt à coller pour un module, options pré-remplies depuis le workspace.

    - `set RHOSTS` / `set RPORT` : la cible (toujours).
    - `set LHOST` / `set LPORT`  : seulement pour un module `exploit/…` (une charge utile
      inverse en a besoin ; un `auxiliary/…` ou un scanner, non).

    On ne choisit pas la charge utile à la place de l'utilisateur : Metasploit propose une
    charge par défaut, et LHOST/LPORT s'y appliquent. Rien n'est lancé : à coller dans msfconsole.
    """
    return "\n".join([*_msf_lines(module, ctx), "run"]) + "\n"                 # …puis lancer


def msf_launch_argv(module: str, ctx: MsfContext) -> list[str]:
    """
    argv pour ouvrir un msfconsole déjà pointé sur le module, RHOSTS/RPORT/LHOST/LPORT posés
    (et `check` passé pour un exploit) — mais sans `run` : comme partout dans ChocoScan, rien
    ne part sans un geste de plus de l'utilisateur, ici tapé dans la console msfconsole qui
    s'ouvre (job interactif, pty). Évite de retaper le bloc à la main dans un terminal à part.
    """
    return ["msfconsole", "-q", "-x", "; ".join(_msf_lines(module, ctx))]


# ── Classement des failles à exploiter ────────────────────────────────────────

def _sort_key(f) -> tuple:
    conf = _CONF_ORDER.get(f.confidence, 5)
    has_exploit = not bool(candidates(f))               # avec exploit d'abord
    return (conf, has_exploit, not bool(f.kev), -(f.score or 0.0))


def rank(findings) -> list:
    """Les CVE à tenter, dans l'ordre : confirmées, puis exploit public, KEV, CVSS. Écartées exclues."""
    cve = [f for f in findings if f.source == "cve" and f.confidence != DISMISSED]
    return sorted(cve, key=_sort_key)


def advise(finding, known=None, msf_ctx: MsfContext | None = None) -> dict:
    """Détail « accès » d'un résultat : ses candidats, et le bloc Metasploit de chacun."""
    cands = candidates(finding, known)
    ctx = msf_ctx or MsfContext(rhost=finding.host or "", rport=finding.port)
    msf = []
    for c in cands:
        if c.kind == "metasploit":
            try:
                msf.append({"module": c.ref, "resource": msf_resource(c.ref, ctx)})
            except ValueError:
                continue
    return {
        "cve": finding.cve, "title": finding.title, "host": finding.host, "port": finding.port,
        "target": finding.target or f"{finding.host}:{finding.port}".strip(":"),
        "confidence": finding.confidence, "score": finding.score, "kev": bool(finding.kev),
        "candidates": [c.to_dict() for c in cands], "msf": msf,
    }


def plan(state, known_by_id=None, msf_ctx: MsfContext | None = None) -> list[dict]:
    """
    Plan d'accès initial : les failles classées, avec pour chacune ses exploits candidats.

    `known_by_id` : dict CVE -> Known (checks.yaml), pour enrichir avec l'indication d'exploit.
    """
    known_by_id = known_by_id or {}
    base = msf_ctx or MsfContext()
    rows = []
    for f in rank(state.findings):
        # RHOST/RPORT viennent du résultat ; LHOST/LPORT du contexte commun (VPN, port d'écoute).
        ctx = MsfContext(rhost=f.host or base.rhost, rport=f.port, lhost=base.lhost, lport=base.lport)
        adv = advise(f, known_by_id.get(f.cve), ctx)
        if adv["candidates"]:
            rows.append(adv)
    return rows


def unlisted(state, known_by_id=None) -> list[dict]:
    """Les CVE que `plan` ne montre pas faute d'exploit repéré : à chercher sur GitHub."""
    known_by_id = known_by_id or {}
    return [{"cve": f.cve, "title": f.title, "host": f.host, "port": f.port, "target": f.target,
             "confidence": f.confidence, "score": f.score}
            for f in rank(state.findings) if not candidates(f, known_by_id.get(f.cve))]


# ── Adaptation d'un exploit copié ─────────────────────────────────────────────

@dataclass
class AdaptContext:
    rhost: str = ""
    rport: int | None = None
    lhost: str = ""
    lport: str = "4444"
    url: str = ""


# Nom de variable -> rôle. L'ordre compte : lhost/lport avant rhost/rport avant host/ip génériques.
_FIELD_RULES = [
    ("lport", re.compile(r"(?:^|_)l_?port$|local_?port|listen_?port|lport|my_?port", re.I)),
    ("lhost", re.compile(r"(?:^|_)l_?host$|local_?(?:host|ip)|listen_?(?:host|ip)|lhost|my_?ip|attacker|callback", re.I)),
    ("rport", re.compile(r"(?:^|_)r_?port$|remote_?port|target_?port|dst_?port|\bport\b|rport", re.I)),
    ("url",   re.compile(r"\burl\b|target_?url|base_?url|host_?url|endpoint", re.I)),
    ("rhost", re.compile(r"(?:^|_)r_?host$|remote_?(?:host|ip)|target_?(?:host|ip|addr)?|victim|dst_?(?:host|ip)|rhost|rhosts|\bhost\b|\bip\b", re.I)),
]

# Une valeur « à changer » : affectation d'un littéral (chaîne, nombre, IP, URL) — pas un appel de fonction.
_ASSIGN_RE = re.compile(
    r"""^\s*(?P<name>[A-Za-z_][\w]*)\s*=\s*(?P<val>"[^"\n]*"|'[^'\n]*'|[0-9][\d.]*|https?://\S+)\s*(?:#.*)?$"""
)
# Indices d'un exploit qui prend ses arguments sur la ligne de commande.
_ARGV_RE = re.compile(r"sys\.argv|argparse|ArgumentParser|add_argument|@ARGV|\$ARGV|\bARGV\b|getopt|process\.argv")
_USAGE_RE = re.compile(r"""(?im)^[ \t]*(?:(?:#|//|\*|print\(|puts[ \t]|echo[ \t])[ \t]*)?(?:["'][ \t]*)?(usage\s*:.*)$""")


def _role_for(name: str) -> str:
    for role, rx in _FIELD_RULES:
        if rx.search(name):
            return role
    return ""


def _suggested(role: str, ctx: AdaptContext) -> str:
    return {
        "rhost": ctx.rhost, "rport": str(ctx.rport) if ctx.rport else "",
        "lhost": ctx.lhost, "lport": ctx.lport or "4444", "url": ctx.url,
    }.get(role, "")


_PLACEHOLDER_HINT = re.compile(
    r"127\.0\.0\.1|localhost|0\.0\.0\.0|x\.x\.x\.x|10\.10\.\d|192\.168\.|changeme|change_me|your[_-]?ip|target[_-]?ip|<.*?>|example\.com",
    re.I,
)


def analyze_script(content: str, ctx: AdaptContext, *, max_lines: int = 4000) -> dict:
    """
    Repère, dans le source d'un exploit copié, ce qu'il faut adapter à la cible.

    Deux cas, souvent mêlés :
      - l'exploit lit ses arguments en ligne de commande → on renvoie la ligne « Usage: »
        trouvée et une invocation suggérée (cible pré-remplie) ;
      - l'exploit a des valeurs en dur (RHOST, LPORT, URL…) → on liste les lignes à éditer,
        avec le rôle deviné et la valeur suggérée depuis le workspace.

    Fonction pure : elle ne lit aucun fichier et n'exécute rien ; on lui passe le texte.
    """
    lines = (content or "").replace("\r\n", "\n").split("\n")[:max_lines]
    fields: list[dict] = []
    seen_lines: set[int] = set()
    for i, line in enumerate(lines, 1):
        if len(line) > 400:
            continue
        m = _ASSIGN_RE.match(line)
        if not m:
            continue
        role = _role_for(m.group("name"))
        if not role:
            continue
        raw = m.group("val")
        current = raw[1:-1] if raw[:1] in "\"'" else raw
        fields.append({
            "line": i, "name": m.group("name"), "role": role,
            "current": current, "suggested": _suggested(role, ctx),
            "placeholder": bool(_PLACEHOLDER_HINT.search(current)) or current == "",
        })
        seen_lines.add(i)

    takes_argv = bool(_ARGV_RE.search(content or ""))
    usage = ""
    um = _USAGE_RE.search(content or "")
    if um:
        usage = re.sub(r"\s+", " ", um.group(1)).strip().strip("\"'")[:200]

    notes: list[str] = []
    if fields:
        notes.append("Valeurs en dur à vérifier avant de lancer (les lignes ci-dessous).")
    if takes_argv:
        notes.append("Prend ses paramètres en ligne de commande : règle les arguments, pas le code.")
    if not fields and not takes_argv:
        notes.append("Ni argument ni variable évidente repérés : lis l'en-tête de l'exploit à la main.")

    return {
        "fields": fields, "takes_argv": takes_argv, "usage": usage, "notes": notes,
        "suggested": {"rhost": ctx.rhost, "rport": str(ctx.rport) if ctx.rport else "",
                      "lhost": ctx.lhost, "lport": ctx.lport or "4444", "url": ctx.url},
    }
