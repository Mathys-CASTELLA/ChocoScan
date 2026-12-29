"""Parseur Nmap XML (-oX)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from chocoscan.parsers import ParseResult
from chocoscan.workspace import Finding, HostName, Service, serves_domain

HTTP_NAMES = {"http", "https", "http-proxy", "http-alt", "ssl/http", "ssl/https", "ipp", "ssl/ipp"}
# WinRM et la découverte de périphériques de Windows : du HTTP, mais aucune page à trouver
WINDOWS_API_PORTS = {5985, 5986, 47001, 5357, 5358}
# nmap ne reconnaît pas tous les serveurs web : Flask sur le port 5000 sort « upnp? », et une appli sur
# un port rare « unknown ». La réponse brute reste dans servicefp, où « . » s'écrit « \. » et l'espace « \x20 ».
FP_HTTP_RE = re.compile(r'"HTTP/1\\?\.[01]\\x20(\d{3})\b')
FP_SERVER_RE = re.compile(r"\\r\\nServer:\\x20((?:(?!\\r|\\n).){1,200})", re.I)
REDIRECT_RE = re.compile(r"redirect to https?://([A-Za-z0-9.-]+)")
# LDAP d'un contrôleur de domaine : « Domain: htb.local0., Site: … » (nmap ajoute parfois « 0. »)
LDAP_DOMAIN_RE = re.compile(r"Domain: ([A-Za-z0-9.-]+?)(?:0\.)?\.?,")
# rdp-ntlm-info, smb-os-discovery, *-ntlm-info
DNS_DOMAIN_RE = re.compile(r"^[^\S\n]*(?:DNS_Domain_Name|Domain name|Forest name|DNS_Tree_Name):\s*([A-Za-z0-9.-]+)\s*$", re.M)
DNS_HOST_RE = re.compile(r"^[^\S\n]*(?:DNS_Computer_Name|FQDN):\s*([A-Za-z0-9.-]+)\s*$", re.M)
# ssl-cert : « Subject: commonName=dc01.htb.local » et « Subject Alternative Name: DNS:a, DNS:b »
CERT_CN_RE = re.compile(r"Subject: commonName=([A-Za-z0-9.-]+)")
CERT_SAN_RE = re.compile(r"DNS:([A-Za-z0-9.*-]+)")
# Machine seule (box HTB sans domaine : « DNS_Domain_Name: DarkTrust ») : NetBIOS en dernier recours
NETBIOS_HOST_RE = re.compile(r"^[^\S\n]*(?:NetBIOS_Computer_Name|Computer name):\s*([A-Za-z0-9-]+)\s*$", re.M)
# Scripts qui donnent le vrai nom de la machine : un nom sans point y est fiable
NAME_SCRIPTS = ("rdp-ntlm-info", "http-ntlm-info", "smb-os-discovery", "ssl-cert")


def script_names(script_id: str, out: str, ip: str, where: str) -> list[HostName]:
    """Noms d'hôte qu'un script nmap révèle."""
    names = []
    m = REDIRECT_RE.search(out)
    if m:
        names.append(HostName(m.group(1), ip, f"redirection HTTP {where}", "domain"))
    found = []
    if script_id.endswith("ntlm-info") or script_id == "smb-os-discovery":
        found += [HostName(d, ip, f"{script_id} {where}", "domain") for d in DNS_DOMAIN_RE.findall(out)]
        found += [HostName(d, ip, f"{script_id} {where}", "host") for d in DNS_HOST_RE.findall(out)]
    if script_id == "ssl-cert":
        for d in CERT_CN_RE.findall(out) + CERT_SAN_RE.findall(out):
            found.append(HostName(d, ip, f"certificat TLS {where}", "host"))
    if script_id.endswith("ntlm-info") or script_id in NAME_SCRIPTS:
        dotted = [n for n in found if "." in n.name.strip(".")]
        if dotted:
            found = dotted                  # un FQDN existe : « FOREST » seul n'apporte rien
        else:
            # Machine hors domaine (Windows en workgroup) : son nom seul est le seul vhost possible
            if script_id != "ssl-cert" and not found:
                found = [HostName(d, ip, f"{script_id} {where}", "host") for d in NETBIOS_HOST_RE.findall(out)]
            for n in found:
                n.single = True
    return names + found


def is_http(svc: Service, tunnel: str = "") -> bool:
    if svc.port in WINDOWS_API_PORTS and svc.product.startswith("Microsoft HTTPAPI"):
        return False
    return svc.name in HTTP_NAMES or svc.name.startswith(("http", "ssl/http"))


def server_header(servicefp: str) -> tuple[str, str, str]:
    """(produit, version, détails) d'après l'en-tête Server d'une réponse que nmap n'a pas reconnue."""
    m = FP_SERVER_RE.search(servicefp)
    server = re.sub(r"\\(.)", r"\1", m.group(1).replace("\\x20", " ")).strip() if m else ""
    m = re.match(r"([A-Za-z][\w .-]*?)/v?(\d[\w.-]*)\s*(.*)", server)      # Werkzeug/3.1.9 Python/3.13.18
    return (m.group(1), m.group(2), m.group(3)) if m else (server, "", "")


def service_url(svc: Service, host: str, tunnel: str = "") -> str:
    secure = tunnel == "ssl" or "ssl" in svc.name or "https" in svc.name or svc.port == 443
    scheme = "https" if secure else "http"
    default = 443 if secure else 80
    host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{scheme}://{host_part}" + ("" if svc.port == default else f":{svc.port}")


_VULN_RE = re.compile(r"\bVULNERABLE\b")
_NOT_VULN_RE = re.compile(r"\bNOT\s+VULNERABLE\b", re.I)


def _is_vulnerable(output: str) -> bool:
    return bool(output) and bool(_VULN_RE.search(output)) and not _NOT_VULN_RE.search(output)


def parse_xml(xml_text: str, domain: str = "", state=None) -> ParseResult:
    """`state` : sur une cible réseau, seule la machine qui porte le domaine a ses URLs sur ce nom."""
    res = ParseResult()
    root = ET.fromstring(xml_text)
    seen = root.find("runstats/hosts")
    if seen is not None and seen.get("up") == "0" and seen.get("down") != "0":
        res.problem = ("la cible ne répond pas : VPN connecté, machine démarrée ? "
                       "Si elle bloque seulement le ping, relance avec « Sans ping (-Pn) »")
    for host in root.findall("host"):
        addr = next((a for a in (host.find("address[@addrtype='ipv4']"),
                                 host.find("address[@addrtype='ipv6']"),
                                 host.find("address")) if a is not None), None)
        ip = addr.get("addr", "unknown") if addr is not None else "unknown"

        web_host = domain if domain and (state is None or serves_domain(state, ip, domain)) else ip
        for port in host.findall("ports/port"):
            st = port.find("state")
            if st is None or st.get("state") != "open" or not port.get("portid", "").isdecimal():
                continue
            s = port.find("service")
            raw_name = s.get("name", "") if s is not None else ""
            tunnel = s.get("tunnel", "") if s is not None else ""
            answer = s.get("servicefp", "") if s is not None and not s.get("product") else ""
            http = FP_HTTP_RE.search(answer)
            if http and not (raw_name.startswith("https") and http.group(1) == "400"):
                raw_name = "http"           # (une erreur 400 en clair sur 8443, c'est un serveur TLS)
            svc_name = (f"ssl/{raw_name}" if tunnel == "ssl" and raw_name
                        and "ssl" not in raw_name and "https" not in raw_name else raw_name)
            svc = Service(
                host=ip,
                port=int(port.get("portid")),
                protocol=port.get("protocol", "tcp"),
                name=svc_name,
                product=s.get("product", "") if s is not None else "",
                version=s.get("version", "") if s is not None else "",
                extrainfo=s.get("extrainfo", "") if s is not None else "",
                cpe=[c.text.strip() for c in s.findall("cpe") if c.text] if s is not None else [],
            )
            if http:
                svc.product, svc.version, svc.extrainfo = server_header(answer)
            res.services.append(svc)
            if svc.protocol == "tcp" and is_http(svc, tunnel):
                res.urls.append(service_url(svc, web_host, tunnel))

            m = LDAP_DOMAIN_RE.search(svc.extrainfo)
            if m and svc.name.startswith("ldap"):
                res.hostnames.append(HostName(m.group(1), ip, f"LDAP port {svc.port}", "domain"))

            for script in port.findall("script"):
                out = script.get("output", "")
                res.hostnames += script_names(script.get("id", ""), out, ip, f"port {svc.port}")
                if _is_vulnerable(out):
                    res.findings.append(Finding(
                        source="nmap", title=f"{script.get('id')} sur le port {svc.port}",
                        detail=out.strip()[:2000], host=ip, port=svc.port,
                    ))
        for script in host.findall("hostscript/script"):
            out = script.get("output", "")
            res.hostnames += script_names(script.get("id", ""), out, ip, "(hôte)")
            if _is_vulnerable(out):
                res.findings.append(Finding(
                    source="nmap", title=f"{script.get('id')} sur {ip}",
                    detail=out.strip()[:2000], host=ip,
                ))
    return res


def repair_xml(xml_text: str) -> str:
    """
    XML d'un scan arrêté en cours (bouton Arrêter, Ctrl+C) : nmap n'a pas écrit la fin.
    On garde les hôtes complets (jusqu'au dernier </host>) et on referme <nmaprun>.
    """
    cut = xml_text.rfind("</host>")
    if cut != -1:
        return xml_text[:cut + len("</host>")] + "</nmaprun>"
    start = xml_text.find("<nmaprun")
    end = xml_text.find(">", start)
    if start == -1 or end == -1:
        return ""
    return xml_text[:end + 1] + "</nmaprun>"


def parse(base: Path, console: str, state) -> ParseResult:
    xml = Path(f"{base}.xml")
    if not xml.exists():
        return ParseResult()
    text = xml.read_text(encoding="utf-8", errors="replace")
    dom = getattr(state, "domain", "") if state is not None else ""
    try:
        return parse_xml(text, dom, state)
    except ET.ParseError:
        fixed = repair_xml(text)
        if not fixed:
            return ParseResult()            # fichier vide : scan arrêté avant le premier hôte
        try:
            return parse_xml(fixed, dom, state)
        except ET.ParseError:
            return ParseResult()
