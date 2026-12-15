"""
Outil intégré de l'onglet OSINT, lancé comme un job (jamais de shell) :

  chocoscan osint-mail --domain D -o OUT
      Messagerie du domaine : MX (Microsoft 365, Google…), SPF et DMARC. Dit si un
      e-mail usurpant le domaine a des chances d'arriver (phishing) : trois requêtes DNS
      publiques avec dig, rien n'est envoyé au client.

  chocoscan osint-ip --hosts H1,H2 -o OUT
      Infrastructure du client : résout les noms, puis pour chaque IP publique le pays,
      la ville et le fournisseur (ipinfo.io, jeton facultatif IPINFO_TOKEN), le bloc réseau
      (RDAP) et les ports / CVE déjà vus par Shodan (InternetDB, sans clé). Rien n'est
      envoyé à la cible : uniquement des bases publiques.

  chocoscan osint-meta --dir DOSSIER -o OUT
      Métadonnées des documents publiés par le client (PDF, Office, images) avec exiftool :
      auteurs, logiciels et versions, chemins internes, adresses, coordonnées GPS.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from chocoscan import winsupport
from chocoscan.osint import DOMAIN_RE, mail_security, parse_exif, split_hosts

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) ChocoScan"


def add_parsers(sub) -> None:
    p = sub.add_parser("osint-mail", help="MX, SPF et DMARC d'un domaine : l'usurpation d'e-mail est-elle possible ?")
    p.add_argument("--domain", required=True)
    p.add_argument("-o", "--out", required=True)
    p.set_defaults(func=cmd_mail)
    p = sub.add_parser("osint-ip", help="Pays, ville, fournisseur et ports publics (Shodan) des IP du client")
    p.add_argument("--hosts", required=True, help="IP ou noms, séparés par des virgules")
    p.add_argument("-o", "--out", required=True)
    p.set_defaults(func=cmd_ip)
    p = sub.add_parser("osint-meta", help="Métadonnées des documents publiés (exiftool) : auteurs, logiciels, GPS")
    p.add_argument("--dir", required=True)
    p.add_argument("-o", "--out", required=True)
    p.set_defaults(func=cmd_meta)


def _txt(line: str) -> str:
    """Une ligne de « dig +short TXT » : chaînes entre guillemets, parfois découpées en morceaux."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', line)
    return "".join(parts) if parts else line.strip()


def dig(name: str, rtype: str, run=subprocess.run) -> list[str]:
    argv = ["dig", "+short", "+time=5", "+tries=2", rtype, name]
    p = run(winsupport.command(argv) or argv, capture_output=True, text=True, timeout=30, encoding="utf-8", errors="replace")
    lines = [ln for ln in p.stdout.splitlines() if ln.strip() and not ln.startswith(";")]
    if rtype == "TXT":
        return [_txt(ln) for ln in lines]
    if rtype == "MX":
        return [ln.split()[-1].rstrip(".") for ln in lines]
    return [ln.strip() for ln in lines]


def cmd_mail(args) -> None:
    domain = args.domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        sys.exit("Domaine invalide")
    if not winsupport.command(["dig"]):
        sys.exit("dig n'est pas installé (paquet dnsutils / bind9-dnsutils)")
    print(f"Messagerie de {domain} (requêtes DNS publiques)", flush=True)
    try:
        mx = dig(domain, "MX")
        txt = dig(domain, "TXT")
        dmarc = dig(f"_dmarc.{domain}", "TXT")
    except (OSError, subprocess.TimeoutExpired) as e:
        sys.exit(f"dig a échoué : {e}")
    r = mail_security(domain, mx, txt, dmarc)
    print(f"MX    : {', '.join(r['mx']) or 'aucun'}" + (f"  ({r['provider']})" if r["provider"] else ""))
    print(f"SPF   : {r['spf'] or 'aucun'}")
    print(f"DMARC : {r['dmarc'] or 'aucun'}")
    if r["spoofable"]:
        print(f"[!] Usurpation probablement possible : {', '.join(r['issues'])}")
        print("    Un e-mail « de » ce domaine a des chances d'arriver en boîte de réception (phishing).")
    else:
        print(f"[+] SPF {r['spf_all']} et DMARC p={r['policy']} : l'usurpation directe du domaine devrait être bloquée")
    r["ts"] = time.time()
    Path(f"{args.out}.json").write_text(json.dumps(r, indent=2), encoding="utf-8")


# ── osint-ip ──────────────────────────────────────────────────────────────────

def get_json(url: str, timeout: float = 15) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read(2_000_000).decode("utf-8", "replace"))
            return data if isinstance(data, dict) else {}
    except (urllib.error.URLError, OSError, ValueError):
        return {}


def resolve(host: str) -> list[str]:
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    out = []
    for info in infos:
        ip = info[4][0]
        if ip not in out:
            out.append(ip)
    return out[:8]


def rdap_net(data: dict) -> dict:
    """Bloc réseau RDAP : nom, plage, pays, propriétaire."""
    owner = ""
    for ent in data.get("entities") or []:
        if not isinstance(ent, dict) or "registrant" not in (ent.get("roles") or []):
            continue
        for item in (ent.get("vcardArray") or [None, []])[1] or []:
            if isinstance(item, list) and len(item) > 3 and item[0] == "fn":
                owner = str(item[3])[:120]
    rng = ""
    if data.get("startAddress") and data.get("endAddress"):
        rng = f"{data['startAddress']} - {data['endAddress']}"
    return {"net_name": str(data.get("name", ""))[:120], "net_range": rng[:100], "net_owner": owner}


def lookup(ip: str, get=get_json) -> dict:
    addr = ipaddress.ip_address(ip)
    if not addr.is_global:
        return {"ip": ip, "private": True, "kind": "privé"}
    token = os.environ.get("IPINFO_TOKEN", "")
    info = get(f"https://ipinfo.io/{ip}/json" + (f"?token={urllib.parse.quote(token)}" if token else ""))
    sh = get(f"https://internetdb.shodan.io/{ip}")
    net = rdap_net(get(f"https://rdap.org/ip/{ip}"))
    org = str(info.get("org", ""))
    asn, _, provider = org.partition(" ")
    return {"ip": ip, "private": False, "country": str(info.get("country", ""))[:4], "region": str(info.get("region", ""))[:80],
            "city": str(info.get("city", ""))[:80], "loc": str(info.get("loc", ""))[:40],
            "asn": asn if asn.startswith("AS") else "", "org": (provider if asn.startswith("AS") else org)[:120],
            "rdns": str(info.get("hostname", ""))[:200], **net,
            "ports": [int(p) for p in sh.get("ports") or [] if isinstance(p, int)][:100],
            "vulns": [str(v)[:30] for v in sh.get("vulns") or []][:200],
            "cpes": [str(c)[:120] for c in sh.get("cpes") or []][:50],
            "tags": [str(t)[:30] for t in sh.get("tags") or []][:20],
            "shodan_names": [str(h)[:200] for h in sh.get("hostnames") or []][:20]}


def cmd_ip(args, get=get_json) -> None:
    try:
        hosts = split_hosts(args.hosts)
    except ValueError as e:
        sys.exit(str(e))
    if not hosts:
        sys.exit("Aucun hôte")
    print(f"Infrastructure : {len(hosts)} hôte(s). Sources publiques : ipinfo.io, RDAP, Shodan InternetDB", flush=True)
    by_ip: dict[str, dict] = {}
    for h in hosts:
        ips = resolve(h)
        if not ips:
            print(f"  {h} : ne se résout pas")
        for ip in ips:
            by_ip.setdefault(ip, {"names": []})["names"].append(h)
    out = []
    for ip, extra in by_ip.items():
        try:
            r = {**lookup(ip.split("%")[0], get), "names": sorted(set(extra["names"]))}   # fe80::1%eth0
        except ValueError:
            continue
        out.append(r)
        if r.get("private"):
            print(f"[-] {ip:<16} adresse privée (réseau interne ou VPN) : {', '.join(r['names'])}")
            continue
        where = ", ".join(x for x in (r["city"], r["region"], r["country"]) if x) or "?"
        print(f"[+] {ip:<16} {where:<32} {r['asn']} {r['org']}  ({', '.join(r['names'])})")
        if r["net_name"]:
            print(f"    bloc {r['net_range']} {r['net_name']} {r['net_owner']}".rstrip())
        if r["ports"]:
            print(f"    Shodan : ports {', '.join(map(str, r['ports']))}" + (f" ; {len(r['vulns'])} CVE" if r["vulns"] else ""))
        time.sleep(0.3)                      # politesse envers les API gratuites
    Path(f"{args.out}.json").write_text(json.dumps({"hosts": out, "ts": time.time()}, indent=2), encoding="utf-8")


# ── osint-meta ────────────────────────────────────────────────────────────────

def cmd_meta(args, run=subprocess.run) -> None:
    d = Path(os.path.expanduser(args.dir))
    if not d.is_dir():
        sys.exit(f"Dossier introuvable : {d}. Télécharge d'abord les documents publics du client dedans "
                 "(recherche « Documents publiés » de l'onglet OSINT).")
    argv = winsupport.command(["exiftool", "-j", "-r", "-q", "-q", "-n", "-charset", "utf8", str(d)])
    if not argv:
        sys.exit("exiftool n'est pas installé (paquet libimage-exiftool-perl)")
    print(f"Métadonnées des documents de {d}", flush=True)
    p = run(argv, capture_output=True, text=True, timeout=600, encoding="utf-8", errors="replace")
    try:
        items = json.loads(p.stdout or "[]")
    except ValueError:
        sys.exit("Sortie d'exiftool illisible")
    r = parse_exif(items if isinstance(items, list) else [])
    print(f"{r['files']} fichier(s)")
    for label, key in (("Auteurs", "authors"), ("Logiciels", "software"), ("Chemins internes", "paths"), ("Adresses", "emails")):
        if r[key]:
            print(f"[+] {label} : {', '.join(r[key][:30])}")
    if r["gps"]:
        print(f"[!] {len(r['gps'])} fichier(s) avec des coordonnées GPS")
    r["dir"] = str(d)
    r["ts"] = time.time()
    Path(f"{args.out}.json").write_text(json.dumps(r, indent=2), encoding="utf-8")
