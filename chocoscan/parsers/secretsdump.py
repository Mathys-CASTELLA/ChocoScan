"""Hashes NTLM de impacket-secretsdump (SAM / NTDS) -> onglet Identifiants."""

from __future__ import annotations

import re
from pathlib import Path

from chocoscan.hashes import EMPTY_NT, new_cred
from chocoscan.parsers import ParseResult, output

# DOMAINE\user:RID:LM:NT:::   ou   user:RID:LM:NT:::
LINE = re.compile(r"^(?:[^\\:\n]+\\)?([^\\:\n]+):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::", re.M)


def parse(base: Path, console: str, state) -> ParseResult:
    creds = []
    for m in LINE.finditer(output(console)):
        user, nt = m.group(1), m.group(4).lower()
        creds.append(new_cred(user=user, secret=nt, kind="hash NTLM", service="smb",
                              source="secretsdump", note="mot de passe vide" if nt == EMPTY_NT else ""))
        if len(creds) >= 2000:
            break
    return ParseResult(creds=creds)
