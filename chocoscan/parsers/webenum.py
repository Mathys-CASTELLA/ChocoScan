"""Parseurs gobuster dir, feroxbuster et nikto : leur console devient des résultats, comme pour ffuf."""

from __future__ import annotations

import re
import shlex
from pathlib import Path
from urllib.parse import urljoin

from chocoscan.parsers import ParseResult
from chocoscan.workspace import Finding

# /admin   (Status: 301) [Size: 0] [--> /admin/]   (ou l'URL complète avec -e)
GOBUSTER_RE = re.compile(r"^(\S(?:.*\S)?)\s+\(Status: (\d{3})\)(?:\s+\[Size: (\d+)\])?(?:\s+\[--> (.*)\])?$")
# 301  GET  9l  28w  313c http://x/admin => http://x/admin/
FEROX_RE = re.compile(r"^(\d{3})\s+[A-Z]+\s+\S+l\s+(\S+)w\s+(\S+)c\s+(https?://\S+)(?:\s+=>\s+(\S+))?\s*$")
# + /images/: Directory indexing found.   (« OSVDB-3268: », « [999990] » ou « GET » devant selon la version)
NIKTO_RE = re.compile(r"^\+ (?:\[\d+\]\s+)?(?:OSVDB-\d+:\s+)?(?:[A-Z]+\s+(?=/))?(?:(/\S*?):\s+)?(\S.*)$")
# Lignes de service de Nikto : ni une faille, ni une piste
NIKTO_INFO = re.compile(r"(?i)^(target |start time|end time|server:|error:|ssl info|no cgi directories|root page |"
                        r"scan terminated|\d+ (host|item|request)|no web server|platform:|your nikto|multiple ips)")


def lines(console: str) -> list[str]:
    """Lignes affichées : les outils effacent leur barre de progression avec \\r avant chaque résultat."""
    return [line.strip() for line in re.split(r"[\r\n]+", console)]


def base_url(console: str, *flags: str) -> str:
    """URL visée, lue dans la commande (première ligne du log : « $ gobuster dir -u http://… »)."""
    first = console.split("\n", 1)[0]
    try:
        argv = shlex.split(first.removeprefix("$ "))
    except ValueError:
        return ""
    return next((argv[i + 1] for i, a in enumerate(argv[:-1]) if a in flags), "")


def _hit(source: str, status: str, url: str, size: str, words: str = "", redirect: str = "") -> Finding:
    # Même titre que ffuf : une page trouvée par deux outils n'apparaît qu'une fois (merge_results)
    detail = [f"taille={size}" if size else "", f"mots={words}" if words else "",
              f"redirection={redirect}" if redirect else ""]
    return Finding(source=source, title=f"{status} {url}", url=url, status=int(status),
                   size=int(size) if size.isdigit() else None, detail=" ".join(x for x in detail if x))


def parse_gobuster(base: Path, console: str, state) -> ParseResult:
    res, root = ParseResult(), base_url(console, "-u", "--url").rstrip("/")
    for line in lines(console):
        m = GOBUSTER_RE.match(line)
        if m is None:
            continue
        path, status, size, redirect = m.groups(default="")
        url = path if path.startswith(("http://", "https://")) else f"{root}/{path.lstrip('/')}"
        res.findings.append(_hit("gobuster", status, url, size, redirect=redirect))
    return res


def parse_feroxbuster(base: Path, console: str, state) -> ParseResult:
    res, root = ParseResult(), base_url(console, "-u", "--url").rstrip("/")
    for line in lines(console):
        m = FEROX_RE.match(line)
        if m is None:
            continue
        status, words, size, url, redirect = m.groups(default="")
        if status != "404" and url.rstrip("/") != root:            # la page de départ n'est pas une trouvaille
            res.findings.append(_hit("feroxbuster", status, url, size, words, redirect))
    return res


def parse_nikto(base: Path, console: str, state) -> ParseResult:
    res, root = ParseResult(), base_url(console, "-h", "-host")
    for line in lines(console):
        m = NIKTO_RE.match(line)
        if m is None or NIKTO_INFO.match(m.group(2)):
            continue
        path, message = m.group(1) or "", m.group(2)
        res.findings.append(Finding(source="nikto", title=f"{path} : {message}"[:300] if path else message[:300],
                                    url=urljoin(root, path) if path else root))
    return res


PARSERS = {"gobuster": parse_gobuster, "feroxbuster": parse_feroxbuster, "nikto": parse_nikto}
