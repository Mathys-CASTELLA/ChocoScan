"""
Outil intégré de l'onglet OSINT, lancé comme un job (jamais de shell) :

  chocoscan osint-mail --domain D -o OUT
      Messagerie du domaine : MX (Microsoft 365, Google…), SPF et DMARC. Dit si un
      e-mail usurpant le domaine a des chances d'arriver (phishing) : trois requêtes DNS
      publiques avec dig, rien n'est envoyé au client.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from chocoscan.osint import DOMAIN_RE, mail_security


def add_parsers(sub) -> None:
    p = sub.add_parser("osint-mail", help="MX, SPF et DMARC d'un domaine : l'usurpation d'e-mail est-elle possible ?")
    p.add_argument("--domain", required=True)
    p.add_argument("-o", "--out", required=True)
    p.set_defaults(func=cmd_mail)


def _txt(line: str) -> str:
    """Une ligne de « dig +short TXT » : chaînes entre guillemets, parfois découpées en morceaux."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', line)
    return "".join(parts) if parts else line.strip()


def dig(name: str, rtype: str, run=subprocess.run) -> list[str]:
    exe = shutil.which("dig") or "dig"
    p = run([exe, "+short", "+time=5", "+tries=2", rtype, name], capture_output=True, text=True, timeout=30)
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
    if not shutil.which("dig"):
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
    Path(f"{args.out}.json").write_text(json.dumps(r, indent=2))
