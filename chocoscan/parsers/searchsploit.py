"""Parseur searchsploit -j (JSON sur la sortie standard)."""

from __future__ import annotations

import json
from pathlib import Path

from chocoscan.parsers import ParseResult
from chocoscan.workspace import Finding


def parse_text(console: str) -> ParseResult:
    res = ParseResult()
    start = console.find("{")
    if start < 0:
        return res
    try:
        data, _ = json.JSONDecoder().raw_decode(console[start:])
    except json.JSONDecodeError:
        return res
    query = data.get("SEARCH", "")
    for e in data.get("RESULTS_EXPLOIT", []):
        res.findings.append(Finding(
            source="searchsploit",
            title=e.get("Title", ""),
            detail=f"recherche « {query} » · EDB-{e.get('EDB-ID')} · {e.get('Type', '')}/{e.get('Platform', '')}"
                   f" · searchsploit -m {e.get('EDB-ID')}",
            url=f"https://www.exploit-db.com/exploits/{e.get('EDB-ID')}",
        ))
    return res


def parse(base: Path, console: str, state) -> ParseResult:
    return parse_text(console)
