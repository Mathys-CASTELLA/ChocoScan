"""
OSINT : renseignement en sources ouvertes sur l'organisation cliente.

Le scope OSINT liste les domaines de l'organisation (contoso.com) et ses organisations
GitHub (github.com/contoso). Un domaine du scope de la cible compte aussi. On ne cherche
que l'organisation et ses comptes professionnels (adresses @domaine du scope) : pas de
recherche de comptes personnels d'une personne.

Ce module contient la partie « logique » (scope, formats d'adresse, génération de
logins, analyse SPF/DMARC, lecture de theHarvester et trufflehog), sans réseau.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
import unicodedata
from pathlib import Path

COMPANY_RE = re.compile(r"^[\w][\w &.,'-]{1,79}$")
MAX_HOSTS = 64
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
ORG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$")
EMAIL_RE = re.compile(r"^[a-z0-9._%+'-]{1,64}@((?:[a-z0-9-]{1,63}\.)+[a-z]{2,63})$")
# Une seule adresse, qui peut être locale à la machine (root@localhost), et que swaks ne prend pas pour une option
MAILBOX_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._%+'-]{0,63}@([A-Za-z0-9][A-Za-z0-9.-]{0,252})")
MAX_SCOPE = 30
MAX_EMAILS = 2000
MAX_NAMES = 2000

# Formats d'identifiant classiques (Jean Dupont)
FORMATS = {
    "prenom.nom": "jean.dupont",
    "p.nom": "j.dupont",
    "pnom": "jdupont",
    "prenomnom": "jeandupont",
    "nom.prenom": "dupont.jean",
    "nomp": "dupontj",
    "prenom": "jean",
    "prenom_nom": "jean_dupont",
    "prenom-nom": "jean-dupont",
}


# ── Scope ─────────────────────────────────────────────────────────────────────

def norm_entry(value: str) -> str:
    v = value.strip().lower().rstrip("/")
    for prefix in ("https://", "http://"):
        if v.startswith(prefix):
            v = v[len(prefix):]
    return v


def kind_of(entry: str) -> str:
    e = norm_entry(entry)
    if e.startswith("github.com/") and ORG_RE.match(e.split("/", 1)[1]):
        return "github"
    if DOMAIN_RE.match(e):
        return "domain"
    return ""


def validate_scope(entries: list[str]) -> list[str]:
    out = []
    for raw in entries:
        if not raw.strip():
            continue
        e = norm_entry(raw)
        if not kind_of(e):
            raise ValueError(f"Scope OSINT : {raw.strip()!r} n'est ni un domaine (contoso.com) ni une organisation "
                             "GitHub (github.com/contoso)")
        if e not in out:
            out.append(e)
    if len(out) > MAX_SCOPE:
        raise ValueError(f"Scope OSINT : {MAX_SCOPE} entrées au plus")
    return out


def domain_allowed(state, domain: str) -> bool:
    d = domain.strip().lower().rstrip(".")
    for e in state.osint_scope:
        if kind_of(e) == "domain" and (d == e or d.endswith("." + e)):
            return True
    from chocoscan.workspace import host_in_scope
    try:
        return host_in_scope(d, state.scope, state.exclude)
    except ValueError:
        return False


def split_hosts(value: str) -> list[str]:
    out = []
    for h in re.split(r"[\s,;]+", str(value or "").strip().lower()):
        h = h.rstrip(".")
        if h and h not in out:
            out.append(h)
    if len(out) > MAX_HOSTS:
        raise ValueError(f"{MAX_HOSTS} hôtes au plus")
    for h in out:
        try:
            ipaddress.ip_address(h)
        except ValueError:
            if not DOMAIN_RE.match(h):
                raise ValueError(f"{h} n'est ni une IP ni un nom d'hôte")
    return out


def host_allowed(state, host: str) -> bool:
    """Une IP ou un nom du scope de la cible, ou un nom sous un domaine du scope OSINT."""
    from chocoscan.workspace import host_in_scope
    try:
        if host_in_scope(host, state.scope, state.exclude):
            return True
    except ValueError:
        return False
    try:
        ipaddress.ip_address(host)
        return host in state.osint_infra               # IP obtenue en résolvant un nom du scope
    except ValueError:
        return domain_allowed(state, host)


def default_hosts(state) -> str:
    """Ce qu'on géolocalise par défaut : la cible, son domaine, les domaines OSINT et les sous-domaines."""
    cands = [state.target, state.domain] + [e for e in state.osint_scope if kind_of(e) == "domain"] + list(state.subdomains)
    out = []
    for h in cands:
        h = (h or "").strip().lower()
        if not h or "/" in h or h in out:
            continue
        try:
            if host_allowed(state, h):
                out.append(h)
        except ValueError:
            continue
        if len(out) >= 30:
            break
    return ",".join(out)


def org_allowed(state, org: str) -> bool:
    return f"github.com/{org.strip().lower()}" in state.osint_scope


def email_allowed(state, email: str) -> bool:
    m = EMAIL_RE.match(email.strip().lower())
    return bool(m) and domain_allowed(state, m.group(1))


def check_values(tool, values: dict, state, mode: str = "") -> None:
    """ValueError = valeur invalide (400), PermissionError = hors scope (403)."""
    tool_vars = set(tool.variables)
    if mode == "bounty" and getattr(tool, "nobounty", False):
        raise PermissionError(f"{tool.name} : pas en bug bounty (les programmes excluent presque toujours les employés)")

    def val(k):
        return str(values.get(k, "") or "").strip().lower()

    if "osint_domain" in tool_vars:
        d = val("osint_domain").rstrip(".")
        if not DOMAIN_RE.match(d):
            raise ValueError("Domaine invalide (ex : contoso.com)")
        if not domain_allowed(state, d):
            raise PermissionError(f"Le domaine {d} n'est ni dans le scope OSINT ni dans celui de la cible")
    if "github_org" in tool_vars:
        o = val("github_org")
        if not ORG_RE.match(o):
            raise ValueError("Organisation GitHub invalide (ex : contoso)")
        if not org_allowed(state, o):
            raise PermissionError(f"github.com/{o} n'est pas dans le scope OSINT")
    if "osint_hosts" in tool_vars:
        hosts = split_hosts(values.get("osint_hosts", ""))
        if not hosts:
            raise ValueError("Indique au moins une IP ou un nom d'hôte du client")
        for h in hosts:
            if not host_allowed(state, h):
                raise PermissionError(f"{h} n'est ni dans le scope de la cible ni dans un domaine du scope OSINT "
                                      "(géolocalisation : seulement l'infrastructure du client)")
    if "company" in tool_vars:
        c = str(values.get("company", "") or "").strip()
        if not COMPANY_RE.match(c):
            raise ValueError("Nom d'entreprise invalide (2 à 80 caractères : lettres, chiffres, espace, & . - ')")
        if not state.osint_scope:
            raise PermissionError("Remplis d'abord le scope OSINT (domaine de l'entreprise)")
    if "xl_format" in tool_vars:
        f = str(values.get("xl_format", "") or "").strip()
        if not re.fullmatch(r"(?:\{(?:first|last|f|l)\}|[A-Za-z0-9._@\\-]){3,60}", f) or "{" not in f:
            raise ValueError("Format CrossLinked invalide (ex : {first}.{last} ou {f}{last}@contoso.com)")
    if "pseudo" in tool_vars:
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,38}", str(values.get("pseudo", "") or "").strip()):
            raise ValueError("Pseudo invalide (lettres, chiffres, . _ - ; 39 caractères au plus)")
    if "email" in tool_vars:
        e = val("email")
        if not EMAIL_RE.match(e):
            raise ValueError("Adresse e-mail invalide")
        if not email_allowed(state, e):
            raise PermissionError(f"{e} : seulement les adresses professionnelles d'un domaine du scope")
    if "mail_to" in tool_vars:
        check_mail(tool, values, state)


def check_mail(tool, values: dict, state) -> None:
    """Un e-mail ne part que vers la cible : un serveur mal réglé le relaierait à n'importe qui sur Internet."""
    given = {v: str(values.get(v, "") or "") for v in tool.variables}
    for var, what in (("mail_to", "Destinataire"), ("mail_from", "Expéditeur")):
        if var in given and not MAILBOX_RE.fullmatch(given[var]):
            raise ValueError(f"{what} invalide : une seule adresse, comme bob@{state.domain or 'box.htb'}")
    for var, what in (("mail_subject", "L'objet"), ("mail_body", "Le message")):
        if given.get(var, "").startswith("-"):
            raise ValueError(f"{what} ne peut pas commencer par « - » : swaks y lirait une option")
    port = given.get("smtp_port", "25")
    if not (port.isdecimal() and 0 < int(port) < 65536):
        raise ValueError("Port SMTP : un numéro de 1 à 65535")
    domain = MAILBOX_RE.fullmatch(given["mail_to"]).group(1).lower() if "mail_to" in given else "localhost"
    if "--quit-after" not in tool.cmd and domain != "localhost" and not domain_allowed(state, domain):
        raise PermissionError(f"{domain} n'est pas dans le scope : un e-mail ne part que vers la cible. "
                              "Si ce domaine est bien le sien, ajoute-le au scope (onglet Workspace & rapport)")
    if "mail_file" in given and not tool.via_wsl:           # Kali (WSL) : ses fichiers sont invisibles d'ici
        if not Path(given["mail_file"]).expanduser().is_file():
            raise ValueError(f"Fichier à joindre introuvable : {given['mail_file'] or 'indique son chemin sur ta machine'}")


# ── Adresses et identifiants ──────────────────────────────────────────────────

def merge_emails(state, emails: list[dict]) -> int:
    known = {e["email"] for e in state.osint_emails}
    added = 0
    for e in emails:
        addr = str(e.get("email", "")).strip().lower()
        if not EMAIL_RE.match(addr) or addr in known or len(state.osint_emails) >= MAX_EMAILS:
            continue
        state.osint_emails.append({"email": addr, "source": str(e.get("source", ""))[:40]})
        known.add(addr)
        added += 1
    state.osint_emails.sort(key=lambda e: e["email"])
    return added


def _ascii(s: str) -> str:
    s = unicodedata.normalize("NFKD", s)
    return re.sub(r"[^a-z0-9 '-]", "", "".join(c for c in s if not unicodedata.combining(c)).lower())


def username(first: str, last: str, fmt: str) -> str:
    f = re.sub(r"[ '-]", "", _ascii(first))
    lst = re.sub(r"[ ']", "", _ascii(last))
    if not f or not lst:
        return ""
    return {
        "prenom.nom": f"{f}.{lst}", "p.nom": f"{f[0]}.{lst}", "pnom": f"{f[0]}{lst}", "prenomnom": f"{f}{lst}",
        "nom.prenom": f"{lst}.{f}", "nomp": f"{lst}{f[0]}", "prenom": f, "prenom_nom": f"{f}_{lst}",
        "prenom-nom": f"{f}-{lst}",
    }[fmt]


def split_name(line: str) -> tuple[str, str]:
    """« Jean Dupont », « DUPONT Jean », « Jean-Pierre de la Tour » -> (prénom, nom)."""
    parts = [p for p in re.split(r"\s+", line.strip()) if p]
    if len(parts) < 2:
        return "", ""
    if parts[0].isupper() and not parts[-1].isupper():       # NOM Prénom
        return parts[-1], " ".join(parts[:-1])
    return parts[0], " ".join(parts[1:])


def generate(names: list[str], fmt: str) -> list[str]:
    if fmt not in FORMATS:
        raise ValueError(f"Format inconnu (choix : {', '.join(FORMATS)})")
    out = []
    for line in names[:MAX_NAMES]:
        u = username(*split_name(line), fmt)
        if u and u not in out:
            out.append(u)
    return out


# ── Mots de passe sur mesure ───────────────────────────────────────────────────
# Pas un clone de cupp : juste assez pour un spray réaliste (nom de la box/société,
# employés trouvés) sans fichier démesuré qui déclenche un verrouillage de compte.

MAX_PASSWORD_WORDS = 200
MAX_PASSWORDS = 1500


def mangle(word: str) -> list[str]:
    """Un mot de base propre (déjà en minuscules, sans accent) -> quelques variantes courantes."""
    year = time.strftime("%Y")
    cap = word[:1].upper() + word[1:]
    out = [word, cap, f"{word}123", f"{cap}123!", f"{word}{year}", f"{cap}{year}!"]
    return list(dict.fromkeys(out))


def _words(lines: list[str]) -> list[str]:
    seen, out = set(), []
    for w in lines:
        w = re.sub(r"[^a-z0-9]", "", _ascii(w))
        if len(w) >= 3 and w not in seen:
            seen.add(w)
            out.append(w)
    return out


def passwords(keywords: list[str], names: list[str]) -> list[str]:
    """Mots-clés (nom de la box/société…) et noms (« Prénom Nom », dont on tire prénom et nom)
    -> une liste de mots de passe candidats, prête pour un spray (nxc, hydra)."""
    bases = _words(keywords[:MAX_PASSWORD_WORDS])
    for line in names[:MAX_NAMES]:
        first, last = split_name(line)
        bases += _words([first, last])
    bases = list(dict.fromkeys(bases))[:MAX_PASSWORD_WORDS]
    out = []
    for w in bases:
        for variant in mangle(w):
            if variant not in out:
                out.append(variant)
    return out[:MAX_PASSWORDS]


def detect_format(emails: list[str]) -> dict:
    """Format le plus probable d'après les adresses connues : {format, exemple, part (0-1)}."""
    locals_ = [e.split("@")[0] for e in emails if "@" in e]
    if not locals_:
        return {}
    counts = {"prenom.nom": 0, "p.nom": 0, "prenom_nom": 0, "prenom-nom": 0, "pnom": 0}
    for lp in locals_:
        if re.fullmatch(r"[a-z]{2,}\.[a-z]{2,}", lp):
            counts["prenom.nom"] += 1
        elif re.fullmatch(r"[a-z]\.[a-z]{2,}", lp):
            counts["p.nom"] += 1
        elif re.fullmatch(r"[a-z]{2,}_[a-z]{2,}", lp):
            counts["prenom_nom"] += 1
        elif re.fullmatch(r"[a-z]{2,}-[a-z]{2,}", lp):
            counts["prenom-nom"] += 1
        elif re.fullmatch(r"[a-z]{4,12}", lp) and lp not in GENERIC:
            counts["pnom"] += 1
    best = max(counts, key=counts.get)
    if not counts[best]:
        return {}
    return {"format": best, "example": FORMATS[best], "share": round(counts[best] / len(locals_), 2)}


# Adresses de service, pas des personnes
GENERIC = {"contact", "info", "admin", "support", "sales", "hello", "rh", "jobs", "recrutement", "noreply",
           "no-reply", "webmaster", "postmaster", "abuse", "security", "compta", "facturation", "press", "presse"}


def person_locals(state) -> list[str]:
    """Parties locales des adresses du scope qui ressemblent à une personne (pour la liste d'utilisateurs)."""
    out = []
    for e in state.osint_emails:
        lp, _, dom = e["email"].partition("@")
        if lp in GENERIC or not domain_allowed(state, dom):
            continue
        if lp not in out:
            out.append(lp)
    return out


# ── Sécurité de la messagerie (SPF / DMARC) ───────────────────────────────────

def mail_security(domain: str, mx: list[str], txt: list[str], dmarc: list[str]) -> dict:
    """Verdict d'usurpation à partir des enregistrements DNS (déjà récupérés)."""
    spf = next((t for t in txt if t.lower().startswith("v=spf1")), "")
    dm = next((t for t in dmarc if t.lower().startswith("v=dmarc1")), "")
    policy = ""
    m = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", dm, re.I)
    if m:
        policy = m.group(1).lower()
    spf_all = ""
    m = re.search(r"([~+?-])all\b", spf)
    if m:
        spf_all = m.group(1) + "all"
    elif re.search(r"\bredirect=\S", spf, re.I):
        spf_all = "redirect"                 # la règle finale est dans l'enregistrement de l'autre domaine
    issues = []
    if not spf:
        issues.append("pas d'enregistrement SPF")
    elif spf_all in ("+all", "?all", ""):
        issues.append(f"SPF trop permissif ({spf_all or 'sans all'})")
    if not dm:
        issues.append("pas de DMARC")
    elif policy == "none":
        issues.append("DMARC en p=none (surveillance seulement)")
    spoofable = not dm or policy == "none" or not spf or spf_all in ("+all", "?all", "")
    provider = ""
    joined = " ".join(mx).lower()
    if "protection.outlook.com" in joined:
        provider = "Microsoft 365"
    elif "google.com" in joined or "googlemail.com" in joined:
        provider = "Google Workspace"
    return {"domain": domain, "mx": mx[:10], "spf": spf[:500], "dmarc": dm[:500], "policy": policy,
            "spf_all": spf_all, "spoofable": spoofable, "issues": issues, "provider": provider}


# ── Lecture des sorties ──────────────────────────────────────────────────────

def parse_harvester(data: dict) -> tuple[list[str], list[str]]:
    """JSON de theHarvester (-f) : (adresses, hôtes). Les hôtes sont parfois « nom:ip »."""
    emails = [str(e).strip().lower() for e in data.get("emails") or [] if isinstance(e, str)]
    hosts = []
    for h in data.get("hosts") or []:
        if isinstance(h, str):
            hosts.append(h.split(":")[0].strip().lower())
    return emails, hosts


def parse_trufflehog(text: str) -> list[dict]:
    """Sortie JSON (une ligne par secret) de trufflehog github --json."""
    out = []
    for line in text.splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if not isinstance(r, dict) or "DetectorName" not in r:
            continue
        gh = ((r.get("SourceMetadata") or {}).get("Data") or {}).get("Github") or {}
        out.append({"detector": str(r.get("DetectorName", ""))[:60], "verified": bool(r.get("Verified")),
                    "raw": str(r.get("Raw", ""))[:500], "redacted": str(r.get("Redacted", ""))[:200],
                    "repo": str(gh.get("repository", ""))[:300], "file": str(gh.get("file", ""))[:300],
                    "link": str(gh.get("link", ""))[:500], "commit": str(gh.get("commit", ""))[:64],
                    "email": str(gh.get("email", ""))[:200]})
    return out


def mask(secret: str) -> str:
    return secret if len(secret) <= 8 else f"{secret[:4]}…{secret[-4:]}"


# ── Infrastructure : à qui appartiennent les IP du client, et où elles sont ───

CDN = ("cloudflare", "akamai", "fastly", "incapsula", "imperva", "sucuri", "stackpath", "cloudfront", "edgecast")
CLOUD = {"amazon": "AWS", "aws": "AWS", "microsoft": "Azure", "azure": "Azure", "google": "Google Cloud",
         "ovh": "OVHcloud", "scaleway": "Scaleway", "online s.a.s": "Scaleway", "hetzner": "Hetzner",
         "digitalocean": "DigitalOcean", "linode": "Akamai/Linode", "akamai connected": "Akamai/Linode",
         "oracle": "Oracle Cloud", "ionos": "IONOS", "gandi": "Gandi", "o2switch": "o2switch", "vercel": "Vercel",
         "github": "GitHub", "netlify": "Netlify", "heroku": "Heroku"}


def infra_kind(org: str, net_name: str, keywords: set[str]) -> tuple[str, str]:
    """(type, fournisseur) : cdn | cloud | client | fai."""
    low = f"{org} {net_name}".lower()
    for c in CDN:
        if c in low:
            return "cdn", c.capitalize()
    provider = next((name for k, name in CLOUD.items() if k in low), "")
    # Bloc réseau au nom du client (même chez un hébergeur) : ce sont ses serveurs
    if any(k and len(k) >= 3 and k in net_name.lower() for k in keywords):
        return "client", provider
    return ("cloud", provider) if provider else ("fai", "")


def osint_keywords(state) -> set[str]:
    kws = {e.split(".")[0] for e in state.osint_scope if kind_of(e) == "domain"}
    kws |= {e.split("/", 1)[1] for e in state.osint_scope if kind_of(e) == "github"}
    if state.domain:
        kws.add(state.domain.split(".")[0])
    return {k for k in kws if k}


def merge_infra(state, hosts: list[dict]) -> int:
    added = 0
    for h in hosts:
        ip = str(h.get("ip", ""))
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        old = state.osint_infra.get(ip, {})
        names = sorted(set(old.get("names", [])) | set(h.get("names", [])))[:20]
        if not old:
            added += 1
        state.osint_infra[ip] = {**old, **h, "names": names}
        if len(state.osint_infra) > 500:
            break
    return added


def country_summary(infra: dict) -> list[tuple[str, int]]:
    counts: dict[str, int] = {}
    for h in infra.values():
        c = h.get("country") or "?"
        counts[c] = counts.get(c, 0) + 1
    return sorted(counts.items(), key=lambda x: -x[1])


# ── Métadonnées des documents publiés (exiftool -j) ──────────────────────────

AUTHOR_KEYS = ("Author", "Creator", "LastModifiedBy", "Last-Modified-By", "Manager", "Owner", "Artist")
SOFT_KEYS = ("Producer", "CreatorTool", "Software", "Application", "AppVersion", "Generator")
SOFT_HINT = re.compile(r"microsoft|\bword\b|excel|powerpoint|adobe|acrobat|libreoffice|openoffice|writer|pdf|®|™|"
                       r"office|indesign|photoshop|illustrator|quark|canva|google|latex|pages|keynote|\d+\.\d+", re.I)
PATH_RE = re.compile(r"(?:[A-Za-z]:\\|\\\\)[^\s\"'<>|]{3,200}")


def _gps(v) -> float | None:
    if isinstance(v, (int, float)):
        return float(v)
    m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*(?:deg)?\s*(\d+(?:\.\d+)?)?'?\s*(\d+(?:\.\d+)?)?\"?\s*([NSEW])?", str(v))
    if not m:
        return None
    d = float(m.group(1)) + float(m.group(2) or 0) / 60 + float(m.group(3) or 0) / 3600
    return -d if m.group(4) in ("S", "W") else d


def parse_exif(items: list) -> dict:
    """Sortie de exiftool -j : auteurs (des noms de personnes ou des logins), logiciels, chemins, GPS."""
    authors: dict[str, int] = {}
    software: dict[str, int] = {}
    paths, emails, gps, files = set(), set(), [], 0
    for it in items[:5000]:
        if not isinstance(it, dict):
            continue
        files += 1
        src = str(it.get("SourceFile", ""))[:300]
        for k in AUTHOR_KEYS:
            v = it.get(k)
            for a in (v if isinstance(v, list) else [v]):
                a = str(a or "").strip()
                if 2 <= len(a) <= 80 and a.lower() not in ("user", "utilisateur", "administrator", "admin", "unknown") \
                        and not SOFT_HINT.search(a):           # « Creator » d'un PDF = le logiciel, pas l'auteur
                    authors[a] = authors.get(a, 0) + 1
        for k in SOFT_KEYS:
            v = str(it.get(k) or "").strip()
            if 2 <= len(v) <= 120:
                software[v] = software.get(v, 0) + 1
        for v in it.values():
            if isinstance(v, str):
                paths.update(m for m in PATH_RE.findall(v)[:5])
                emails.update(e.lower() for e in re.findall(r"(?<![\w.+'-])[\w.+'-]+@[\w-]+(?:\.[\w-]+)+", v)[:5])
        if "GPSLatitude" in it and "GPSLongitude" in it:
            lat, lon = _gps(it["GPSLatitude"]), _gps(it["GPSLongitude"])
            if lat is not None and lon is not None and (lat or lon):
                gps.append({"file": src, "lat": round(lat, 5), "lon": round(lon, 5)})
    top = lambda d: [k for k, _ in sorted(d.items(), key=lambda x: -x[1])]
    return {"files": files, "authors": top(authors)[:200], "software": top(software)[:100],
            "paths": sorted(paths)[:100], "emails": sorted(emails)[:200], "gps": gps[:100]}


def merge_names(state, names: list[str], source: str) -> int:
    known = {n["name"].lower() for n in state.osint_names}
    added = 0
    for n in names:
        n = re.sub(r"\s+", " ", str(n)).strip()
        if not (3 <= len(n) <= 80) or n.lower() in known or len(state.osint_names) >= MAX_NAMES:
            continue
        state.osint_names.append({"name": n, "source": source[:40]})
        known.add(n.lower())
        added += 1
    return added


def looks_like_person(name: str) -> bool:
    """« Jean Dupont » oui, « jdupont » ou « Microsoft Word » non."""
    parts = name.split()
    return 2 <= len(parts) <= 4 and all(re.fullmatch(r"[A-Za-zÀ-ÿ][A-Za-zÀ-ÿ'-]*\.?", p) for p in parts) \
        and not any(p.lower() in ("microsoft", "office", "word", "excel", "adobe", "acrobat", "pdf", "user") for p in parts)
