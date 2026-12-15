"""
Parseurs de l'onglet OSINT :

- harvester  : theHarvester (-f {out}) -> adresses e-mail et sous-domaines du scope
- osintmail  : chocoscan osint-mail -> MX / SPF / DMARC, usurpation possible ?
- holehe     : holehe -> services où une adresse professionnelle est inscrite
- trufflehog : trufflehog github --json -> secrets dans les dépôts publics de l'organisation
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from chocoscan import osint
from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult
from chocoscan.workspace import Finding

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(errors="replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def parse_harvester(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    emails, hosts = osint.parse_harvester(_json(Path(f"{base}.json")))
    for e in emails:
        if state is None or osint.email_allowed(state, e):
            res.osint_emails.append({"email": e, "source": "theHarvester"})
    res.subdomains.extend(hosts)               # filtrés par le scope de la cible au moment de la fusion
    return res


def parse_osintmail(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    r = _json(Path(f"{base}.json"))
    if not r.get("domain"):
        return res
    res.osint_mail = r
    if r.get("spoofable"):
        res.findings.append(Finding(source="osint", severity="medium", title=f"Usurpation d'e-mail possible : {r['domain']}",
                                    detail="; ".join(r.get("issues", [])) + "\nSPF : " + (r.get("spf") or "aucun")
                                    + "\nDMARC : " + (r.get("dmarc") or "aucun")))
    return res


def parse_holehe(base: Path, console: str, state) -> ParseResult:
    """Lignes « [+] service.com » de holehe --only-used : comptes ouverts avec l'adresse."""
    res = ParseResult()
    text = ANSI.sub("", console)
    m = re.search(r"([a-z0-9._%+'-]+@[a-z0-9.-]+\.[a-z]{2,})", text, re.I)
    email = m.group(1).lower() if m else ""
    sites = sorted({s for s in re.findall(r"^\[\+\]\s+([A-Za-z0-9.-]+\.[a-z]{2,})\s*$", text, re.M)})
    if email and sites:
        res.findings.append(Finding(source="osint", severity="info", title=f"{email} : inscrit sur {len(sites)} service(s)",
                                    detail=", ".join(sites)[:2000]))
    return res


def parse_trufflehog(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    try:
        text = Path(f"{base}.jsonl").read_text(errors="replace")
    except OSError:
        text = console
    seen = set()
    for s in osint.parse_trufflehog(text):
        key = (s["detector"], s["raw"])
        if key in seen:
            continue
        seen.add(key)
        res.findings.append(Finding(
            source="osint", severity="critical" if s["verified"] else "medium",
            title=f"Secret {s['detector']} {'VALIDE' if s['verified'] else 'à vérifier'} dans {s['repo'].rsplit('/', 1)[-1] or 'un dépôt'}",
            url=s["link"] if s["link"].startswith("https://") else "",
            detail=f"Fichier : {s['file']}\nCommit : {s['commit']}\nValeur : {osint.mask(s['raw'])}"
                   + (f"\nAuteur du commit : {s['email']}" if s["email"] else "")))
        if s["verified"] and s["raw"]:
            res.creds.append(new_cred(user=s["detector"], secret=s["raw"], kind="token", service="github (trufflehog)",
                                      source=s["link"] or s["repo"], valid=True))
    return res


PARSERS = {"harvester": parse_harvester, "osintmail": parse_osintmail, "holehe": parse_holehe,
           "trufflehog": parse_trufflehog}
