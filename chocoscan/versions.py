"""
Ce que nmap affiche, traduit en ce qu'il faut chercher.

nmap écrit pour un humain : « Samba smbd 4.6.2 », « MySQL 5.5.5-10.11.14-MariaDB »,
« PostgreSQL DB 9.6.0 or later ». Repris tels quels, ces textes donnent de fausses CVE
(ce n'est pas la bonne version) et des recherches Exploit-DB vides (aucun titre d'exploit
ne contient « smbd » ni « httpd »). Ici :

    version(svc)       la version à comparer aux CVE, "" si nmap ne la connaît pas
    approximate(svc)   « 9.6.0 or later » quand nmap ne donne qu'un ordre de grandeur
    exploit_query(…)   « Samba 3.0.20 » : ce qu'il faut taper dans searchsploit
    fits(…)            ce résultat de searchsploit parle-t-il bien du logiciel cherché ?
"""

from __future__ import annotations

import re

VERSION_RE = re.compile(r"^\d+(?:\.\d+)+[a-z]*\d*", re.I)   # 2.4.49, 8.9p1, 3.2.8.1
# MariaDB 10 se présente comme un MySQL 5.5.5 pour rester accepté des vieux clients
MARIADB_RE = re.compile(r"^(?:5\.5\.5-)?(\d+\.\d+\.\d+)-mariadb", re.I)
# « 9.6.0 or later », « 10.3.23 or earlier », « 13.5 - 13.8 », « 3.0 or 3.1 », « 0.9.X », « 2.1.2+ »
APPROX_RE = re.compile(r"^\d+\.\S*\s+(?:-\s+\d|or\s)|^\d[\d.]*\.x\b|^\d[\d.]*\+$", re.I)

# (produit, version) que nmap affiche sans que la version soit celle du logiciel
UNRELATED: list[tuple[str, str]] = [
    (r"^Samba smbd$", r"^4\.6\.2$"),        # écrit en dur dans nmap pour tout Samba sans SMBv1, donc tous les récents
    (r"Coyote JSP engine", r""),            # version du connecteur HTTP, la même sur tous les Tomcat
]


def clean(text: str) -> str:
    """'9.6p1 Ubuntu 3ubuntu13.20' -> '9.6p1' ; '5.5.5-10.11.14-MariaDB' -> '10.11.14' ; '3.X - 4.X' -> ''."""
    text = text.strip()
    m = MARIADB_RE.match(text)
    if m:
        return m.group(1)
    m = VERSION_RE.match(text)
    return m.group(0) if m else ""


def _known(product: str, version: str) -> str:
    if any(re.search(p, product, re.I) and re.search(v, version.strip()) for p, v in UNRELATED):
        return ""
    return clean(version)


def version(svc) -> str:
    """La version de ce service, comparable à une plage de CVE, ou "" si nmap ne la connaît pas."""
    return _known(svc.product, svc.version)


def approximate(svc) -> str:
    """Le texte de nmap (« 9.6.0 or later ») s'il ne donne pas la version exacte, sinon ""."""
    raw = svc.version.strip()
    return raw if version(svc) and APPROX_RE.search(raw) else ""


def is_mariadb(svc) -> bool:
    return bool(MARIADB_RE.match(svc.version.strip()))


# ── Exploit-DB ────────────────────────────────────────────────────────────────

# Nom affiché par nmap (produit, puis détails) -> nom dans les titres d'Exploit-DB
_EDB_NAMES: list[tuple[str, str]] = [
    (r"^MiniServ\b", "Webmin"),
    (r"^HttpFileServer\b", "HTTP File Server"),
    (r"^Apache httpd\b", "Apache HTTP Server"),
    (r"^Apache Tomcat\b", "Apache Tomcat"),
    (r"^PHP\b", "PHP"),
    (r"\bPRTG\b", "PRTG"),                       # « Indy httpd », avec PRTG dans les détails
    (r"^Microsoft SQL Server \d{4}", r"\g<0>"),  # l'année est la version : « 15.00.2000 » n'est dans aucun titre
]
# Rôle du service, ajouté par nmap après le nom du logiciel
_ROLE_RE = re.compile(r"(?i)\s+(?:httpd|smtpd|ftpd|smbd|nmbd|imapd|pop3d|telnetd|sshd|nntpd|snmpd|sipd|rtspd|upnpd|ircd|"
                      r"DB|REST API|REST|key-value store|OpenWire transport|http (?:proxy|config|admin|interface|API))$")
# Seuls, ces noms ramèneraient des centaines de titres sans rapport
_TOO_WIDE = frozenset("microsoft oracle cisco google apple novell ibm d-link 3com android freebsd netscape netware "
                      "virtual simple router embedded news null monit".split())


def edb_name(product: str, extra: str = "") -> str:
    """Le nom du logiciel tel qu'Exploit-DB l'écrit : « Samba smbd » -> « Samba »."""
    product = product.strip()
    for pat, name in _EDB_NAMES:
        m = re.search(pat, product, re.I) or re.search(pat, f"{product} {extra}", re.I)
        if m:
            return m.expand(name)
    name = product
    while (shorter := _ROLE_RE.sub("", name)) != name:
        name = shorter
    return product if len(name) < 4 or name.lower() in _TOO_WIDE else name


def exploit_query(product: str, version_text: str, extra: str = "") -> str:
    """Ce qu'on cherche dans Exploit-DB : « Samba 3.0.20 », ou le nom seul sans version connue."""
    name = "MariaDB" if MARIADB_RE.match(version_text.strip()) else edb_name(product, extra)
    ver = _known(product, version_text)
    if name.lower().startswith("microsoft sql server "):
        ver = ""
    elif ver and APPROX_RE.search(version_text.strip()):
        ver = ".".join(ver.split(".")[:2])          # « 9.6.0 or later » : 9.6 trouve aussi 9.6.1
    return f"{name} {ver}".strip()


_ADDON_RE = re.compile(r"\b(?:plugin|theme|component|extension)\b", re.I)


def fits(query: str, title: str) -> bool:
    """
    searchsploit compare la version cherchée à toutes celles du titre. « WordPress 5.0.0 » ramène donc
    « WordPress Plugin X < 7.9 » (la version de l'extension), et « PHP 7.4.3 » tout ce qui est rangé
    dans php/ : ces résultats ne disent rien du logiciel cherché.
    """
    m = re.match(r"(.*\S)\s+v?\d+(?:\.\d+)+\S*$", query.strip())
    if not m:
        return True                                 # nom seul, ou recherche libre : tout garder
    name = m.group(1)
    if name.lower() == "php":
        return bool(re.match(r"PHP\s+[<>=\d]", title, re.I))
    return bool(_ADDON_RE.search(name)) or not _ADDON_RE.search(title)
