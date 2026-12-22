"""Verdict d'une commande de vérification de CVE (voir checks.yaml, champ check)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from chocoscan.parsers import ParseResult


def parse(base: Path, console: str, state) -> ParseResult:
    meta_file = Path(f"{base}.check.json")
    if not meta_file.exists():
        return ParseResult()
    meta = json.loads(meta_file.read_text(encoding="utf-8", errors="replace"))
    body = console.split("\n", 1)[1] if console.startswith("$ ") and "\n" in console else ("" if console.startswith("$ ") else console)
    found = re.search(meta["confirm"], body, re.I | re.M) is not None
    return ParseResult(verdicts=[(meta["cve"], meta["host"], meta["port"], found)])
