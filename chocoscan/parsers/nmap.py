"""Parseur Nmap XML (-oX)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from chocoscan.parsers import ParseResult
from chocoscan.workspace import Finding, Service

HTTP_NAMES = {"http", "https", "http-proxy", "http-alt", "ssl/http", "ssl/https"}
REDIRECT_RE = re.compile(r"redirect to https?://([A-Za-z0-9.-]+)")


def is_http(svc: Service, tunnel: str = "") -> bool:
    return svc.name in HTTP_NAMES or svc.name.startswith(("http", "ssl/http"))


def service_url(svc: Service, host: str, tunnel: str = "") -> str:
    secure = tunnel == "ssl" or "ssl" in svc.name or "https" in svc.name or svc.port == 443
    scheme = "https" if secure else "http"
    default = 443 if secure else 80
    return f"{scheme}://{host}" + ("" if svc.port == default else f":{svc.port}")


def parse_xml(xml_text: str, domain: str = "") -> ParseResult:
    res = ParseResult()
    root = ET.fromstring(xml_text)
    for host in root.findall("host"):
        addr = next((a for a in (host.find("address[@addrtype='ipv4']"),
                                 host.find("address[@addrtype='ipv6']"),
                                 host.find("address")) if a is not None), None)
        ip = addr.get("addr", "unknown") if addr is not None else "unknown"

        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            s = port.find("service")
            svc = Service(
                host=ip,
                port=int(port.get("portid", 0)),
                protocol=port.get("protocol", "tcp"),
                name=s.get("name", "") if s is not None else "",
                product=s.get("product", "") if s is not None else "",
                version=s.get("version", "") if s is not None else "",
                extrainfo=s.get("extrainfo", "") if s is not None else "",
                cpe=[c.text.strip() for c in s.findall("cpe") if c.text] if s is not None else [],
            )
            res.services.append(svc)
            tunnel = s.get("tunnel", "") if s is not None else ""
            if svc.protocol == "tcp" and is_http(svc, tunnel):
                res.urls.append(service_url(svc, domain or ip, tunnel))

            for script in port.findall("script"):
                out = script.get("output", "")
                m = REDIRECT_RE.search(out)
                if m and not re.match(r"^\d+\.\d+\.\d+\.\d+$", m.group(1)):
                    res.findings.append(Finding(
                        source="nmap",
                        title=f"Domaine détecté : {m.group(1)}",
                        detail=f"Ajoute-le à /etc/hosts : {ip} {m.group(1)}",
                    ))
                if "VULNERABLE" in out:
                    res.findings.append(Finding(
                        source="nmap", title=f"{script.get('id')} sur le port {svc.port}",
                        detail=out.strip()[:2000],
                    ))
    return res


def parse(base: Path, console: str, state) -> ParseResult:
    xml = Path(f"{base}.xml")
    if not xml.exists():
        return ParseResult()
    return parse_xml(xml.read_text(encoding="utf-8", errors="replace"), state.domain)
