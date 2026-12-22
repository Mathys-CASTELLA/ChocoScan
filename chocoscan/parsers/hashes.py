"""Hashes Kerberos (impacket-GetNPUsers / GetUserSPNs) -> onglet Identifiants."""

from __future__ import annotations

import re
from pathlib import Path

from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult
from chocoscan.workspace import DomUser

ASREP = re.compile(r"^\$krb5asrep\$\d+\$([^@:$]+)(?:@[^:]*:|\$[^$]+\$)")
TGS = re.compile(r"^\$krb5tgs\$\d+\$\*?([^$*]+)\$")
NO_PREAUTH = re.compile(r"User (\S+) doesn't have UF_DONT_REQUIRE_PREAUTH set")   # compte qui existe


def parse(base: Path, console: str, state) -> ParseResult:
    out = Path(f"{base}.hashes")
    text = out.read_text(errors="replace", encoding="utf-8") if out.exists() else ""
    lines = {l.strip() for l in (text + "\n" + console).splitlines() if l.strip().startswith("$krb5")}
    creds = []
    for line in sorted(lines)[:500]:
        m = ASREP.match(line)
        if m:
            creds.append(new_cred(user=m.group(1), secret=line, kind="hash AS-REP", service="kerberos",
                                  source="AS-REP roasting"))
            continue
        m = TGS.match(line)
        if m:
            creds.append(new_cred(user=m.group(1), secret=line, kind="hash Kerberoast", service="kerberos",
                                  source="Kerberoasting"))
    users = [DomUser(name=m.group(1), source="AS-REP roasting") for m in NO_PREAUTH.finditer(console)]
    users += [DomUser(name=c.user, source=c.source) for c in creds]
    return ParseResult(creds=creds, users=users)
