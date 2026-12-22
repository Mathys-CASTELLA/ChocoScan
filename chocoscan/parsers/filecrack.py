"""Résultat de « chocoscan crack-file » : une ligne CHOCOSCAN_CRACKED:<type>:<fichier>:<mot de passe>."""

from __future__ import annotations

from pathlib import Path

from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult

MARK = "CHOCOSCAN_CRACKED:"


def parse(base: Path, console: str, state) -> ParseResult:
    for line in console.splitlines():
        if not line.startswith(MARK):
            continue
        rest = line[len(MARK):]
        parts = rest.split(":", 2)
        if len(parts) != 3:
            continue
        kind, filename, password = parts
        if not password:
            continue
        cred = new_cred(user="", secret=password, kind="mot de passe", service=filename,
                         source=f"cassé ({kind}, john)")
        return ParseResult(creds=[cred])
    return ParseResult()
