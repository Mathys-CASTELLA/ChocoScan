"""
Parseurs de sortie d'outils.

Chaque parseur reçoit (chemin_de_base_du_job, texte_de_la_console, state)
et renvoie un ParseResult que le workspace fusionne.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from chocoscan.workspace import Finding, Service


@dataclass
class ParseResult:
    services: list[Service] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    # Verdicts de vérification de CVE : (cve, host, port, vulnérable ?)
    verdicts: list[tuple] = field(default_factory=list)


def get_parser(name: str):
    from chocoscan.parsers import cvecheck, ffuf, nmap, searchsploit
    return {"nmap": nmap.parse, "ffuf": ffuf.parse, "searchsploit": searchsploit.parse,
            "cvecheck": cvecheck.parse}[name]
