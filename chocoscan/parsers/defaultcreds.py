"""Résultat de « chocoscan default-creds-http » : une ligne
CHOCOSCAN_DEFAULTCREDS:<app>:<user>:<password>:<url>."""

from __future__ import annotations

from pathlib import Path

from chocoscan.defaultcreds import MARK
from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult


def parse(base: Path, console: str, state) -> ParseResult:
    for line in console.splitlines():
        if not line.startswith(MARK):
            continue
        rest = line[len(MARK):]
        parts = rest.split(":", 3)
        if len(parts) != 4:
            continue
        app, user, password, url = parts
        cred = new_cred(user=user, secret=password, kind="mot de passe", service=f"{app} ({url})",
                         source="mots de passe par défaut (HTTP)")
        return ParseResult(creds=[cred])
    return ParseResult()
