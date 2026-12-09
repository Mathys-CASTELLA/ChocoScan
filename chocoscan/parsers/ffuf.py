"""Parseur ffuf (-of json)."""

from __future__ import annotations

import json
from pathlib import Path

from chocoscan.parsers import ParseResult
from chocoscan.workspace import Finding


def parse_json(data: dict) -> ParseResult:
    res = ParseResult()
    # Fuzzing de vhost : l'URL ne change pas, c'est l'en-tête Host qui varie
    is_vhost = "Host: FUZZ" in data.get("commandline", "")
    for r in data.get("results", []):
        url = r.get("url", "")
        title = f"{r.get('status')} {url}"
        if is_vhost:
            title = f"vhost {r.get('host', '')} ({r.get('status')}, {r.get('length')} octets)"
        res.findings.append(Finding(
            source="ffuf", title=title, url=url,
            status=r.get("status"), size=r.get("length"),
            detail=f"taille={r.get('length')} mots={r.get('words')}"
            + (f" redirection={r['redirectlocation']}" if r.get("redirectlocation") else ""),
        ))
    return res


def parse(base: Path, console: str, state) -> ParseResult:
    f = Path(f"{base}.json")
    if not f.exists() or f.stat().st_size == 0:
        return ParseResult()
    return parse_json(json.loads(f.read_text(encoding="utf-8", errors="replace")))
