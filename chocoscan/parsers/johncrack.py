"""Résultat de « chocoscan crack-hash » (john) : lignes CHOCOSCAN_CRACKED_HASH:<hash>:<mdp>.

Réutilise `hashes.apply_cracked` (comme le parseur hashcat) : il retrouve tout
seul l'identifiant « hash » correspondant et ajoute le mot de passe trouvé.
"""

from __future__ import annotations

from pathlib import Path

from chocoscan.parsers import ParseResult

MARK = "CHOCOSCAN_CRACKED_HASH:"


def parse(base: Path, console: str, state) -> ParseResult:
    cracked = []
    for line in console.splitlines():
        if not line.startswith(MARK):
            continue
        rest = line[len(MARK):]
        h, _, password = rest.rpartition(":")
        if h and password:
            cracked.append((h, password))
    return ParseResult(cracked=cracked)
