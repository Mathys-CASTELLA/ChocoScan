"""Résultat de hashcat (-o {out}.cracked --outfile-format 1,2) -> mots de passe trouvés."""

from __future__ import annotations

import re
from pathlib import Path

from chocoscan.hashes import match_cracked
from chocoscan.parsers import ParseResult


_HEX_RE = re.compile(r"\$HEX\[((?:[0-9a-fA-F]{2})*)\]")


def plain(password: str) -> str:
    """hashcat écrit $HEX[…] un mot de passe qui contient « : » ou autre chose que de l'ASCII."""
    m = _HEX_RE.fullmatch(password)
    if not m:
        return password
    raw = bytes.fromhex(m.group(1))
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def parse(base: Path, console: str, state) -> ParseResult:
    out = Path(f"{base}.cracked")
    if not out.exists():
        return ParseResult()
    lines = [l for l in out.read_text(errors="replace", encoding="utf-8").splitlines() if l]
    return ParseResult(cracked=[(h, plain(pwd)) for h, pwd in match_cracked(lines, state.creds)])
