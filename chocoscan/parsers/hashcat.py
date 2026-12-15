"""Résultat de hashcat (-o {out}.cracked --outfile-format 1,2) -> mots de passe trouvés."""

from __future__ import annotations

from pathlib import Path

from chocoscan.hashes import normalize
from chocoscan.parsers import ParseResult


def parse(base: Path, console: str, state) -> ParseResult:
    out = Path(f"{base}.cracked")
    if not out.exists():
        return ParseResult()
    lines = [l for l in out.read_text(errors="replace", encoding="utf-8").splitlines() if l]
    cracked = []
    # Le hash peut contenir des « : » : on cherche les hashes connus en préfixe de la ligne.
    known = {normalize(c.secret, c.kind).lower() for c in state.creds if "hash" in c.kind}
    for line in lines:
        low = line.lower()
        for h in known:
            if low.startswith(h + ":"):
                cracked.append((h, line[len(h) + 1:]))
                break
    return ParseResult(cracked=cracked)
