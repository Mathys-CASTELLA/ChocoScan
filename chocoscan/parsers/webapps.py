"""
Applications web avec version (voir chocoscan/webapps.py) :

- whatweb : sortie console de WhatWeb -> HTTPServer[nginx/1.18.0], WordPress[6.4.2]…
- webver  : chocoscan webver -o {out}.json (JSON Lines) -> Langflow 1.2.0, LiteLLM 1.60.0…
"""

from __future__ import annotations

import json
from pathlib import Path

from chocoscan import webapps as wa
from chocoscan.parsers import ParseResult


def _scoped(apps, state):
    return [a for a in apps if wa.allowed(a.url, state)]


def parse_whatweb(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    res.webapps = _scoped(wa.from_whatweb(console), state)
    return res


def parse_webver(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    rows = []
    f = Path(f"{base}.json")
    if f.exists():
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if isinstance(r, dict):
                rows.append(r)
    res.webapps = _scoped(wa.from_webver(rows), state)
    return res
