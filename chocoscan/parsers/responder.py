"""Hashes NetNTLMv2 capturés par Responder (console : « [+] ... Hash : user::DOM:... »)."""

from __future__ import annotations

import re
from pathlib import Path

from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult

# user::DOMAIN:challenge(16 hex):hmac(32 hex):blob(hex) -> format NetNTLMv2 (hashcat -m 5600)
# Le compte n'est cherché qu'au début d'un mot : un nom long envoyé par un client ne fige pas la lecture
HASH_RE = re.compile(r"(?<![^\s:])([^\s:]+::[^\s:]*:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+)\b")


def parse(base: Path, console: str, state) -> ParseResult:
    seen: set[str] = set()
    creds = []
    for m in HASH_RE.finditer(console):
        h = m.group(1)
        if h in seen:
            continue
        seen.add(h)
        user = h.split("::", 1)[0]
        creds.append(new_cred(user=user, secret=h, kind="hash NetNTLMv2", service="ntlm", source="Responder"))
        if len(creds) >= 500:
            break
    return ParseResult(creds=creds)
