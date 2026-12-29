"""Parseur ffuf (-of json)."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from chocoscan.parsers import ParseResult
from chocoscan.workspace import Finding, HostName

PROGRESS_RE = re.compile(r":: Progress: \[(\d+)/\d+\] ::[^\[]*\[\d+/\d+\][^\[]*\[[\d:]+\] :: Errors: (\d+)")
VHOST_RE = re.compile(r"Host:\s*FUZZ(?:\.([\w.-]+))?", re.I)   # l'en-tête fuzzé : « Host: FUZZ.box.htb »


def domain_ip(state, domain: str = "") -> str:
    """IP à associer aux noms trouvés : celle du domaine (par défaut celui de la fiche), sinon de la cible."""
    if state is None:
        return ""
    for h in state.hostnames:
        if h.name == (domain or state.domain):
            return h.ip
    try:
        return str(ipaddress.ip_address(state.target))
    except ValueError:
        return ""


def vhost_name(r: dict, domain: str) -> str:
    host = (r.get("host") or "").split(":")[0].lower()
    if host and host != domain and host.endswith("." + domain):
        return host
    word = str((r.get("input") or {}).get("FUZZ", "")).strip().lower()
    return f"{word}.{domain}" if word and domain else ""


def parse_json(data: dict, state=None) -> ParseResult:
    res = ParseResult()
    # Fuzzing de vhost : l'URL ne change pas, c'est l'en-tête Host qui varie. Le domaine est celui de la
    # commande : la fiche peut ne pas encore en avoir, ou en avoir un autre.
    is_vhost = VHOST_RE.search(data.get("commandline") or "")
    domain = (is_vhost and is_vhost[1] or getattr(state, "domain", "") or "").strip(".").lower()
    ip = domain_ip(state, domain)
    for r in data.get("results") or []:
        if not isinstance(r, dict):
            continue
        url = r.get("url", "")
        title = f"{r.get('status')} {url}"
        if is_vhost:
            title = f"vhost {r.get('host', '')} ({r.get('status')}, {r.get('length')} octets)"
            name = vhost_name(r, domain)
            if name:
                if ip:
                    res.hostnames.append(HostName(name, ip, "vhost (ffuf)", "host"))
                # Le vhost devient une URL à fuzzer à son tour
                try:
                    parts = urlsplit(url)
                    port = f":{parts.port}" if parts.port else ""
                    scheme = parts.scheme or "http"
                except ValueError:
                    port, scheme = "", "http"
                res.urls.append(urlunsplit((scheme, name + port, "", "", "")))
        res.findings.append(Finding(
            source="ffuf", title=title, url=url,
            status=r.get("status"), size=r.get("length"),
            detail=f"taille={r.get('length')} mots={r.get('words')}"
            + (f" redirection={r['redirectlocation']}" if r.get("redirectlocation") else ""),
        ))
    return res


def parse(base: Path, console: str, state) -> ParseResult:
    # ffuf finit sans erreur même quand aucune requête n'est passée (cible éteinte, nom absent de /etc/hosts)
    sent, errors = map(int, (PROGRESS_RE.findall(console) or [(0, 0)])[-1])
    nothing = ParseResult(problem=f"aucune réponse de la cible ({errors} erreurs sur {sent} requêtes)"
                          if errors >= sent > 0 else "")
    f = Path(f"{base}.json")
    if not f.exists() or f.stat().st_size == 0:
        return nothing
    try:
        data = json.loads(f.read_text(encoding="utf-8", errors="replace"))
    except ValueError:
        return nothing                     # ffuf arrêté pendant l'écriture : JSON incomplet
    return parse_json(data, state) if isinstance(data, dict) and data.get("results") else nothing
