"""Parseur searchsploit -j (JSON sur la sortie standard)."""

from __future__ import annotations

import json
from pathlib import Path

from chocoscan import versions
from chocoscan.parsers import ParseResult
from chocoscan.workspace import Finding


def parse_text(console: str) -> ParseResult:
    res = ParseResult()
    text = console or ""
    if text.startswith("$ "):
        text = text.partition("\n")[2]
    data = None
    pos = text.find("{")
    decoder = json.JSONDecoder()
    while pos >= 0:
        try:
            obj, _ = decoder.raw_decode(text[pos:])
            if isinstance(obj, dict):
                data = obj
                break
        except json.JSONDecodeError:
            pass
        pos = text.find("{", pos + 1)
    if data is None:
        return res
    query = data.get("SEARCH", "")
    for e in data.get("RESULTS_EXPLOIT") or []:
        if not isinstance(e, dict) or not versions.fits(str(query), str(e.get("Title") or "")):
            continue
        edb = str(e.get("EDB-ID") or "").strip()
        res.findings.append(Finding(
            source="searchsploit",
            title=e.get("Title", ""),
            detail=f"recherche « {query} » · EDB-{edb} · {e.get('Type', '')}/{e.get('Platform', '')}"
                   f" · searchsploit -m {edb}",
            url=f"https://www.exploit-db.com/exploits/{edb}",
            edb_id=edb,
            poc_path=str(e.get("Path") or "").strip(),
        ))
    return res


def parse(base: Path, console: str, state) -> ParseResult:
    return parse_text(console)
