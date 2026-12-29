"""
Parseurs de sortie d'outils.

Chaque parseur reçoit (chemin_de_base_du_job, texte_de_la_console, state)
et renvoie un ParseResult que le workspace fusionne.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from chocoscan.workspace import Cred, DomUser, Finding, HostName, Service


@dataclass
class ParseResult:
    services: list[Service] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    # Verdicts de vérification de CVE : (cve, host, port, vulnérable ?)
    verdicts: list[tuple] = field(default_factory=list)
    creds: list[Cred] = field(default_factory=list)          # identifiants / hashes trouvés
    logins: list = field(default_factory=list)               # essais de connexion NetExec (logins.Login)
    cracked: list[tuple] = field(default_factory=list)       # (hash, mot de passe) cassés
    users: list[DomUser] = field(default_factory=list)       # comptes du domaine trouvés
    hostnames: list[HostName] = field(default_factory=list)  # domaine, DC, vhosts (pour /etc/hosts)
    subdomains: list[str] = field(default_factory=list)      # sous-domaines (subfinder)
    endpoints: list[str] = field(default_factory=list)       # URLs collectées (gau, katana) -> endpoints.txt
    captures: list[dict] = field(default_factory=list)       # captures d'écran : url, file (relatif au workspace)
    wifi_networks: list[dict] = field(default_factory=list)  # réseaux Wi-Fi (airodump-ng)
    wifi_captures: list[str] = field(default_factory=list)   # captures Wi-Fi (.cap, .pcapng)
    cloud_tenants: list[dict] = field(default_factory=list)  # tenants Microsoft 365 / Entra ID (cloud-recon)
    cloud_assets: list[dict] = field(default_factory=list)   # buckets / stockages (cloud_enum)
    cloud_identity: dict = field(default_factory=dict)       # compte AWS / tenant Azure vérifié (cloud-whoami)
    osint_emails: list[dict] = field(default_factory=list)   # adresses e-mail de l'organisation (theHarvester)
    osint_mail: dict = field(default_factory=dict)           # MX / SPF / DMARC d'un domaine (osint-mail)
    osint_infra: list[dict] = field(default_factory=list)    # IP du client géolocalisées (osint-ip)
    osint_names: list[str] = field(default_factory=list)     # noms d'employés (CrossLinked, auteurs de documents)
    osint_meta: dict = field(default_factory=dict)           # résumé des métadonnées (osint-meta)
    webapps: list = field(default_factory=list)              # applis web avec version (WhatWeb, httpx, webver)
    ad: dict = field(default_factory=dict)                   # relations Active Directory -> adgraph.json
    problem: str = ""                                        # l'outil n'a rien pu tester (cible éteinte…) : pourquoi


def output(console: str) -> str:
    """La sortie de l'outil seule, sans la première ligne du log (« $ commande lancée »)."""
    return console.partition("\n")[2] if console.startswith("$ ") else console


def get_parser(name: str):
    from chocoscan.parsers import ad, badsecrets, netenum, webenum
    from chocoscan.parsers import (bounty, cloud, cvecheck, dns, ffuf, filecrack, firefoxcrack, gpp, hashcat,
                                   hashes, hydra, johncrack, nmap, osint, pistes, responder, searchsploit, secretsdump,
                                   users, webapps, wifi, wpscan)
    from chocoscan.parsers import defaultcreds
    from chocoscan import importer, logins
    return {**ad.PARSERS, **netenum.PARSERS, **bounty.PARSERS, **wifi.PARSERS, **cloud.PARSERS, **osint.PARSERS, **webenum.PARSERS, "nmap": nmap.parse, "ffuf": ffuf.parse, "searchsploit": searchsploit.parse,
            "cvecheck": cvecheck.parse, "hashes": hashes.parse, "secretsdump": secretsdump.parse,
            "hashcat": hashcat.parse, "users": users.parse, "whatweb": webapps.parse_whatweb,
            "webver": webapps.parse_webver, "badsecrets": badsecrets.parse,
            "filecrack": filecrack.parse, "johncrack": johncrack.parse, "firefoxcrack": firefoxcrack.parse,
            "responder": responder.parse,
            "wpscan": wpscan.parse, "dns": dns.parse, "gpp": gpp.parse, "pistes": pistes.parse, "hydra": hydra.parse,
            "logins": lambda base, console, state: ParseResult(logins=logins.parse(console)),
            "defaultcreds": defaultcreds.parse, importer.TOOL_ID: importer.parse}[name]
