"""Résultat de hashcat (-o {out}.cracked --outfile-format 1,2) -> mots de passe trouvés."""

from __future__ import annotations

from pathlib import Path

from chocoscan.hashes import match_cracked
from chocoscan.parsers import ParseResult


def parse(base: Path, console: str, state) -> ParseResult:
    out = Path(f"{base}.cracked")
    if not out.exists():
        return ParseResult()
    lines = [l for l in out.read_text(errors="replace", encoding="utf-8").splitlines() if l]
    return ParseResult(cracked=match_cracked(lines, state.creds))
