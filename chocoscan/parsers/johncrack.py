"""Résultat de « chocoscan crack-hash » (john) : lignes CHOCOSCAN_CRACKED_HASH:<hash>:<mdp>.

Réutilise `hashes.apply_cracked` (comme le parseur hashcat) : il retrouve tout
seul l'identifiant « hash » correspondant et ajoute le mot de passe trouvé.
"""

from __future__ import annotations

from pathlib import Path

from chocoscan.hashes import match_cracked
from chocoscan.parsers import ParseResult

MARK = "CHOCOSCAN_CRACKED_HASH:"


def parse(base: Path, console: str, state) -> ParseResult:
    lines = [line[len(MARK):] for line in console.splitlines() if line.startswith(MARK)]
    return ParseResult(cracked=[(h, pwd) for h, pwd in match_cracked(lines, state.creds) if pwd])
