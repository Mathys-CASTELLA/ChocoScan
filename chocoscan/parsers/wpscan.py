"""Résultat de WPScan (--format json -o {out}.json) : version WordPress, extensions/thèmes
vulnérables (CVE) et comptes énumérés."""

from __future__ import annotations

import json
from pathlib import Path

from chocoscan import webapps as wa
from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult
from chocoscan.workspace import Finding


def parse(base: Path, console: str, state) -> ParseResult:
    f = Path(f"{base}.json")
    if not f.exists():
        return ParseResult()
    try:
        data = json.loads(f.read_text(encoding="utf-8", errors="replace"))
    except ValueError:
        return ParseResult()
    if not isinstance(data, dict):
        return ParseResult()

    url = str(data.get("target_url") or "")
    host, port = wa.host_port(url) if url else ("", None)
    webapps = []
    findings: list[Finding] = []

    ver_block = data.get("version")
    version = ver_block.get("number") if isinstance(ver_block, dict) else None
    if version and url:
        app = wa.make(url, "wordpress", str(version), "wpscan")
        if app and wa.allowed(app.url, state):
            webapps.append(app)

    def add_vulns(vulns, where: str) -> None:
        for v in (vulns or []):
            if not isinstance(v, dict):
                continue
            title = str(v.get("title") or "").strip()
            if not title:
                continue
            cves = (v.get("references") or {}).get("cve") or []
            findings.append(Finding(source="wpscan", title=f"{where} : {title}", url=url,
                                    detail=f"CVE-{cves[0]}" if cves else "", host=host, port=port,
                                    confidence="à vérifier"))

    if isinstance(ver_block, dict):
        add_vulns(ver_block.get("vulnerabilities"), "Cœur WordPress")
    for slug, plugin in (data.get("plugins") or {}).items():
        if isinstance(plugin, dict):
            add_vulns(plugin.get("vulnerabilities"), f"Extension {slug}")
    themes = dict(data.get("themes") or {})
    main = data.get("main_theme")
    if isinstance(main, dict):                      # le thème actif est décrit à part
        themes.setdefault(str(main.get("slug") or "actif"), main)
    for slug, theme in themes.items():
        if isinstance(theme, dict):
            add_vulns(theme.get("vulnerabilities"), f"Thème {slug}")

    users = data.get("users")
    if isinstance(users, dict) and users:
        names = ", ".join(sorted(users.keys())[:30])
        findings.append(Finding(source="wpscan", title=f"{len(users)} compte(s) WordPress énuméré(s)",
                                detail=names, url=url, host=host, port=port, confidence="confirmé"))

    creds = [new_cred(user=str(user), secret=str(hit["password"]), kind="mot de passe", service="wordpress", source="wpscan", valid=True)
             for user, hit in (data.get("password_attack") or {}).items() if isinstance(hit, dict) and hit.get("password")]
    if url and not wa.allowed(url, state):
        findings, creds = [], []
    stopped = str(data.get("scan_aborted") or data.get("update_aborted") or "").partition("\n")[0]
    return ParseResult(webapps=webapps, findings=findings, creds=creds, problem=stopped)
