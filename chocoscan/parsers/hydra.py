"""Résultat de hydra (SSH, FTP, MySQL, PostgreSQL, MSSQL, VNC, Redis…) : une ligne
« [port][service] host: H   login: U   password: P » par identifiant trouvé (sans « login: »
pour VNC et Redis, sans « password: » quand il est vide)."""

from __future__ import annotations

import re
from pathlib import Path

from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult

HIT = re.compile(r"^\[(\d+)\]\[([\w-]+)\]\s+host:[ \t]*(\S+)(?:[ \t]+login:[ \t]*(\S*))?(?:[ \t]+password:[ \t]*(.*?))?[ \t\r]*$", re.M)


def parse(base: Path, console: str, state) -> ParseResult:
    creds, seen = [], set()
    for m in HIT.finditer(console or ""):
        _port, service, host, user, password = m.groups()
        if user is None and password is None:
            continue
        user, password = user or "", password or ""
        key = (service, host, user, password)
        if key in seen:
            continue
        seen.add(key)
        creds.append(new_cred(user=user, secret=password, kind="mot de passe", service=f"{service} ({host})",
                               source="hydra (mots de passe par défaut)"))
    return ParseResult(creds=creds)
