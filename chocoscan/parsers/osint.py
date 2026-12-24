"""
Parseurs de l'onglet OSINT :

- harvester  : theHarvester (-f {out}) -> adresses e-mail et sous-domaines du scope
- osintmail  : chocoscan osint-mail -> MX / SPF / DMARC, usurpation possible ?
- holehe     : holehe -> services où une adresse professionnelle est inscrite
- trufflehog : trufflehog github --json -> secrets dans les dépôts publics de l'organisation
- osintip    : chocoscan osint-ip -> pays, ville, fournisseur, ports et CVE vus par Shodan
- osintmeta  : chocoscan osint-meta -> auteurs, logiciels, chemins internes, GPS des documents
- crosslinked: CrossLinked -> noms d'employés (LinkedIn via les moteurs de recherche)
"""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path

from chocoscan import osint
from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult
from chocoscan.workspace import DomUser, Finding

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(errors="replace", encoding="utf-8"))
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
    m = re.search(r"(?<![a-z0-9._%+'-])([a-z0-9._%+'-]+@[a-z0-9.-]+\.[a-z]{2,})", text, re.I)
    email = m.group(1).lower() if m else ""
    sites = sorted({s for s in re.findall(r"^\[\+\]\s+([A-Za-z0-9.-]+\.[a-z]{2,})\s*$", text, re.M)})
    if email and sites:
        res.findings.append(Finding(source="osint", severity="info", title=f"{email} : inscrit sur {len(sites)} service(s)",
                                    detail=", ".join(sites)[:2000]))
    return res


def parse_trufflehog(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    try:
        text = Path(f"{base}.jsonl").read_text(errors="replace", encoding="utf-8")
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


def parse_osintip(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    hosts = [h for h in _json(Path(f"{base}.json")).get("hosts") or [] if isinstance(h, dict) and h.get("ip")]
    kws = osint.osint_keywords(state) if state is not None else set()
    for h in hosts:
        if not h.get("private"):
            h["kind"], h["provider"] = osint.infra_kind(h.get("org", ""), f"{h.get('net_name', '')} {h.get('net_owner', '')}", kws)
        res.osint_infra.append(h)
        vulns = h.get("vulns") or []
        if vulns:
            res.findings.append(Finding(
                source="osint", severity="medium", title=f"{h['ip']} : {len(vulns)} CVE vue(s) par Shodan ({', '.join(h.get('names', [])[:2])})",
                url=f"https://www.shodan.io/host/{h['ip']}",
                detail="Données passives de Shodan InternetDB, à confirmer (version réelle, correctifs) : "
                       + ", ".join(vulns[:40]) + ("\nPorts : " + ", ".join(map(str, h.get("ports", []))) if h.get("ports") else "")))
    cdn = [h for h in hosts if h.get("kind") == "cdn"]
    if cdn:
        res.findings.append(Finding(
            source="osint", severity="info", title=f"{len(cdn)} IP derrière un CDN ({cdn[0].get('provider')})",
            detail="Le vrai serveur est caché derrière le CDN : cherche son IP d'origine (historique DNS, certificats, "
                   "sous-domaines non protégés comme mail. ou ftp.) avant de conclure. Noms : "
                   + ", ".join(n for h in cdn for n in h.get("names", []))[:800]))
    return res


def parse_osintmeta(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    r = _json(Path(f"{base}.json"))
    if not r.get("files"):
        return res
    res.osint_meta = {k: r.get(k) for k in ("files", "authors", "software", "paths", "emails", "gps", "dir", "ts")}
    res.osint_names = [a for a in r.get("authors") or [] if osint.looks_like_person(a)]
    for e in r.get("emails") or []:
        if state is None or osint.email_allowed(state, e):
            res.osint_emails.append({"email": e, "source": "métadonnées"})
    logins = [a for a in r.get("authors") or [] if re.fullmatch(r"[a-z][a-z0-9._-]{2,30}", a)]
    leaks = []
    if res.osint_names or logins:
        leaks.append("Auteurs : " + ", ".join((res.osint_names + logins)[:30]))
    if r.get("paths"):
        leaks.append("Chemins internes : " + ", ".join(r["paths"][:15]))
    if r.get("software"):
        leaks.append("Logiciels : " + ", ".join(r["software"][:15]))
    if leaks:
        res.findings.append(Finding(source="osint", severity="low",
                                    title=f"Métadonnées des documents publiés ({r['files']} fichier(s))",
                                    detail="\n".join(leaks)[:3000]))
    if r.get("gps"):
        res.findings.append(Finding(source="osint", severity="low",
                                    title=f"Coordonnées GPS dans {len(r['gps'])} fichier(s) publié(s)",
                                    detail="\n".join(f"{g['file']} : {g['lat']}, {g['lon']}" for g in r["gps"][:20])))
    for lg in logins:
        res.users.append(DomUser(name=lg, source="métadonnées"))
    return res


def parse_crosslinked(base: Path, console: str, state) -> ParseResult:
    """names.csv de CrossLinked (-o {out} -> {out}.csv) : nom, poste, URL."""
    res = ParseResult()
    try:
        text = Path(f"{base}.csv").read_text(errors="replace", encoding="utf-8")
    except OSError:
        return res
    for row in csv.reader(io.StringIO(text)):
        if not row or row[0].strip().lower() in ("name", "nom"):
            continue
        name = re.sub(r"\s+", " ", row[0]).strip()
        if osint.looks_like_person(name):
            res.osint_names.append(name)
    return res


PARSERS = {"harvester": parse_harvester, "osintmail": parse_osintmail, "holehe": parse_holehe,
           "trufflehog": parse_trufflehog, "osintip": parse_osintip, "osintmeta": parse_osintmeta,
           "crosslinked": parse_crosslinked}
