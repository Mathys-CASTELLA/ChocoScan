"""Résultat de « chocoscan firefox-crack » : CHOCOSCAN_FIREFOX_CRACKED:<key4.db ou key3.db>:<mot de passe>."""

from __future__ import annotations

from pathlib import Path

from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult

MARK = "CHOCOSCAN_FIREFOX_CRACKED:"


def parse(base: Path, console: str, state) -> ParseResult:
    for line in console.splitlines():
        if not line.startswith(MARK):
            continue
        rest = line[len(MARK):]
        filename, sep, password = rest.partition(":")
        if not sep or not password:
            continue
        cred = new_cred(user="", secret=password, kind="mot de passe", service="firefox",
                        source=f"cassé (Primary Password, {filename})")
        return ParseResult(creds=[cred])
    return ParseResult()
