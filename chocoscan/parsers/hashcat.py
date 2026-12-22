"""Résultat de hashcat (-o {out}.cracked --outfile-format 1,2) -> mots de passe trouvés."""

from __future__ import annotations

from pathlib import Path

from chocoscan.hashes import normalize
from chocoscan.parsers import ParseResult


def _wpa_prefix(h: str) -> str:
    """Hashcat -m 22000 écrit `<mic_or_pmkid>:<ap>:<sta>:<essid>:<pass>` plutôt que `WPA*01*...`."""
    parts = h.split("*")
    if len(parts) >= 6 and parts[0].lower() == "wpa" and parts[1] in ("01", "02"):
        mic, ap, sta, essid_hex = parts[2], parts[3], parts[4], parts[5]
        try:
            essid = bytes.fromhex(essid_hex).decode("utf-8", errors="replace")
        except ValueError:
            essid = essid_hex
        return f"{mic}:{ap}:{sta}:{essid}".lower()
    return ""


def parse(base: Path, console: str, state) -> ParseResult:
    out = Path(f"{base}.cracked")
    if not out.exists():
        return ParseResult()
    lines = [l for l in out.read_text(errors="replace", encoding="utf-8").splitlines() if l]
    cracked = []
    # Le hash peut contenir des « : » : on cherche les hashes connus en préfixe de la ligne.
    prefixes: dict[str, str] = {}
    for c in state.creds:
        if "hash" not in c.kind:
            continue
        h = normalize(c.secret, c.kind).lower()
        if not h:
            continue
        prefixes[h] = h
        wpa_p = _wpa_prefix(h)
        if wpa_p:
            prefixes[wpa_p] = h
    ordered = sorted(prefixes.keys(), key=len, reverse=True)
    for line in lines:
        low = line.lower()
        for pref in ordered:
            if low.startswith(pref + ":"):
                cracked.append((prefixes[pref], line[len(pref) + 1:]))
                break
    return ParseResult(cracked=cracked)
