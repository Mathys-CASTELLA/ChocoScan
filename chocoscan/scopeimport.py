"""
Import du scope d'un programme de bug bounty.

Accepte :
- l'export CSV de HackerOne (colonnes identifier, asset_type, eligible_for_submission…) ;
- le texte copié depuis la page d'un programme (HackerOne, YesWeHack, Intigriti, Bugcrowd) :
  domaines, *.wildcards, URLs, IP et plages CIDR, avec les sections « In scope » /
  « Out of scope » (ou « Hors périmètre », « Non éligible »…) pour savoir ce qui est exclu.

Renvoie une proposition à relire (scope, exclusions, en-tête), jamais appliquée seule.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from urllib.parse import urlsplit

from chocoscan.workspace import validate_header, validate_scope_entry

OUT_RE = re.compile(r"out[\s_-]*of[\s_-]*scope|hors[\s_-]*(du[\s_-]*)?(scope|p[ée]rim[eè]tre)|non[\s_-]*[ée]ligible|"
                    r"not[\s_-]*eligible|ineligible|exclu(s|ded|sions?)?\b|excluded|non[\s_-]*inclus", re.I)
IN_RE = re.compile(r"\bin[\s_-]*scope\b|\bscope\b|p[ée]rim[eè]tre|\btargets?\b|\bcibles?\b|\bassets?\b|[ée]ligible", re.I)
TOKEN_RE = re.compile(
    r"(?P<url>https?://[^\s\"'<>,;()\[\]]+)"
    r"|(?P<cidr>\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b)"
    r"|(?P<ip>\b\d{1,3}(?:\.\d{1,3}){3}\b)"
    r"|(?P<dom>(?<![@\w.-])(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b(?![\w-]*@))", re.I)
HEADER_RE = re.compile(r"(?<![\w-])((?:X-[A-Za-z0-9-]+)|User-Agent)\s*:\s*([^\s\"'`,;]{1,200})")
HEADER_NAME_RE = re.compile(r"\b(X-(?:Bug-?Bounty|HackerOne|Intigriti|YesWeHack|YWH|Bugcrowd)[A-Za-z0-9-]*)\b", re.I)
# Faux domaines : extensions de fichiers et identifiants d'application (com.société.app)
FILE_EXT = {"js", "json", "php", "html", "htm", "asp", "aspx", "jsp", "png", "jpg", "jpeg", "gif", "svg", "css",
            "txt", "md", "pdf", "zip", "xml", "yml", "yaml", "csv", "exe", "apk", "ipa", "dmg", "msi", "py",
            "go", "rb", "java", "sh", "log", "bak", "map", "ts", "tsx", "jsx", "lock", "toml", "ini", "conf"}
REVERSED_TLD = {"com", "org", "net"}         # com.societe.app : identifiant Android/iOS, pas un hôte
H1_TYPES = {"URL", "WILDCARD", "CIDR", "IP_ADDRESS", "DOMAIN", "API", "WEB_APPLICATION"}


def _host(token: str, kind: str) -> str | None:
    if kind == "url":
        host = urlsplit(token).hostname or ""
        if "*" in token.split("//", 1)[-1].split("/", 1)[0]:
            host = token.split("//", 1)[-1].split("/", 1)[0].split(":")[0].lower()
    else:
        host = token.lower().rstrip(".")
    if not host:
        return None
    if kind in ("ip", "cidr"):
        try:
            ipaddress.ip_network(host, strict=False)
        except ValueError:
            return None
        return host
    labels = host.lstrip("*.").split(".")
    if labels[-1] in FILE_EXT or (kind == "dom" and labels[0] in REVERSED_TLD and len(labels) >= 3):
        return None
    try:
        return validate_scope_entry(host)
    except ValueError:
        return None


def _add(out: list, notes: list, value: str, original: str) -> None:
    if value and value not in out:
        out.append(value)
        if original.lstrip("htps:/").startswith("*.") or "://*." in original:
            notes.append(f"{original} → {value} (le domaine couvre ses sous-domaines)")


def parse_h1_csv(text: str) -> dict | None:
    try:
        rows = list(csv.DictReader(io.StringIO(text)))
    except csv.Error:            # champ géant ou guillemets cassés : ce n'est pas un export HackerOne
        return None
    if not rows or "identifier" not in rows[0] or "asset_type" not in rows[0]:
        return None
    res = {"scope": [], "exclude": [], "header": "", "ignored": [], "notes": [], "format": "CSV HackerOne"}
    for r in rows:
        ident, kind = (r.get("identifier") or "").strip(), (r.get("asset_type") or "").strip().upper()
        if kind not in H1_TYPES:
            if ident:
                res["ignored"].append(f"{ident} ({kind.lower() or 'type inconnu'})")
            continue
        m = TOKEN_RE.search(ident)
        host = _host(m.group(0), m.lastgroup) if m else None
        if not host:
            res["ignored"].append(ident)
            continue
        eligible = str(r.get("eligible_for_submission", "true")).strip().lower() not in ("false", "0", "no", "non")
        _add(res["scope"] if eligible else res["exclude"], res["notes"], host, ident)
        for col in ("instruction",):
            h = find_header(r.get(col) or "")
            if h and not res["header"]:
                res["header"] = h
    return res


def find_header(text: str) -> str:
    for m in HEADER_RE.finditer(text):
        value = f"{m.group(1)}: {m.group(2).strip().rstrip('.')}"
        try:
            return validate_header(value)
        except ValueError:
            continue
    m = HEADER_NAME_RE.search(text)
    return f"{m.group(1)}: ton_pseudo" if m else ""


RATE_RE = re.compile(
    r"(?<!\d)(\d{1,9}(?:[.,]\d{1,9})?)\s*(?:(?:requests?|requ[êe]tes?|reqs?|rps|hits?|calls?|appels?)\s*)?"
    r"(?:/|per|par|an?|each|chaque|every)\s*(second|seconde|sec|s|minute|min|m)\b", re.I)
RATE_HINT = re.compile(r"(?i)rate|req|rps|débit|limit")
RPS_RE = re.compile(r"(?<!\d)(\d{1,9}(?:[.,]\d{1,9})?)\s*rps\b", re.I)


def find_rate(text: str) -> float:
    """Débit maximum demandé par le programme, en requêtes par seconde (0 si rien)."""
    best = 0.0
    for line in text.splitlines():
        if not RATE_HINT.search(line):
            continue
        for m in RATE_RE.finditer(line):
            n = float(m.group(1).replace(",", "."))
            per_min = m.group(2).lower().startswith("m")
            if not per_min and m.group(2).lower() == "s" and not re.search(r"(?i)req|rps|/\s*s", m.group(0)):
                continue                                   # « 5 s » seul : une durée, pas un débit
            rate = n / 60 if per_min else n
            if 0 < rate <= 1000:
                best = rate if not best else min(best, rate)
        for m in RPS_RE.finditer(line):
            rate = float(m.group(1).replace(",", "."))
            if 0 < rate <= 1000:
                best = rate if not best else min(best, rate)
    return round(best, 3)


def parse_text(text: str) -> dict:
    res = {"scope": [], "exclude": [], "header": find_header(text), "ignored": [], "notes": [], "format": "texte"}
    out_section = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        tokens = list(TOKEN_RE.finditer(stripped))
        # Un titre de section (peu ou pas de cibles sur la ligne) change le contexte
        if len(stripped) < 80 and not tokens:
            if OUT_RE.search(stripped):
                out_section = True
            elif IN_RE.search(stripped):
                out_section = False
            continue
        line_out = out_section or bool(OUT_RE.search(stripped))
        for m in tokens:
            if m.lastgroup == "dom" and HEADER_RE.search(stripped) and m.start() > stripped.find(":"):
                continue                       # « X-Bug-Bounty: pseudo.site » : valeur d'en-tête
            host = _host(m.group(0), m.lastgroup)
            if not host:
                res["ignored"].append(m.group(0))
                continue
            _add(res["exclude"] if line_out else res["scope"], res["notes"], host, m.group(0))
    return res


def parse(text: str) -> dict:
    """Proposition de scope à partir d'un export ou d'un copier-coller de programme."""
    text = text.replace("\r\n", "\n")[:500_000]
    res = parse_h1_csv(text) or parse_text(text)
    # Un hôte à la fois dans le scope et exclu : l'exclusion gagne, et on le dit
    both = [h for h in res["scope"] if h in res["exclude"]]
    res["scope"] = [h for h in res["scope"] if h not in res["exclude"]]
    res["notes"] += [f"{h} est à la fois dans le scope et exclu : gardé dans les exclusions" for h in both]
    # fr.site.com est déjà couvert par site.com : une seule ligne suffit
    covered = _covered(res["scope"])
    if covered:
        res["scope"] = [h for h in res["scope"] if h not in covered]
        res["notes"].append(f"{len(covered)} entrée(s) déjà couverte(s) par une entrée plus large : "
                            + ", ".join(covered[:8]) + ("…" if len(covered) > 8 else ""))
    res["ignored"] = list(dict.fromkeys(res["ignored"]))[:50]
    res["rate"] = find_rate(text)
    if res["rate"]:
        res["notes"].append(f"Débit maximum lu dans le programme : {res['rate']:g} requête(s)/s, appliqué à tous les outils")
    return res


def _covered(scope: list[str]) -> list[str]:
    """Les entrées déjà couvertes par une entrée plus large : fr.site.com par site.com, une IP par
    son réseau. En temps quasi linéaire : un gros programme a plusieurs milliers de sous-domaines, et
    comparer chacun à tous les autres (avec un parse ipaddress à chaque fois) prenait une dizaine de secondes."""
    domains = set(scope)
    nets = []                       # (position, texte, réseau) pour les seules IP / plages
    for i, h in enumerate(scope):
        try:
            nets.append((i, h, ipaddress.ip_network(h, strict=False)))
        except ValueError:
            pass
    covered = []
    for i, h in enumerate(scope):
        try:
            net = ipaddress.ip_network(h, strict=False)
        except ValueError:
            # Domaine : couvert si un de ses parents stricts est lui aussi dans le scope
            labels = h.split(".")
            if any(".".join(labels[j:]) in domains for j in range(1, len(labels))):
                covered.append(h)
            continue
        # IP / plage : couverte par un réseau plus large (à taille égale, seule la copie qui suit est retirée)
        if any(o is not net and net.version == o.version and net.subnet_of(o)
               and (net.prefixlen > o.prefixlen or k < i)
               for k, _t, o in nets):
            covered.append(h)
    return covered
