"""smb-grab : lignes « [GPP] cpassword déchiffré (...) : user=... password=... » -> Identifiants."""

from __future__ import annotations

import re
from pathlib import Path

from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult

LINE = re.compile(r"^\[GPP\] cpassword déchiffré \(([^)]*)\) : user=(\S*) password=(.*)$")


def parse(base: Path, console: str, state) -> ParseResult:
    creds = []
    for line in console.splitlines():
        m = LINE.match(line.strip())
        if not m:
            continue
        file_, user, password = m.groups()
        creds.append(new_cred(user=user, secret=password, kind="mot de passe",
                              source=f"GPP cpassword ({file_})" if file_ else "GPP cpassword"))
    return ParseResult(creds=creds)
