"""Résultat de hydra (SSH, FTP, MySQL, PostgreSQL, MSSQL, VNC, Redis…) : une ligne
« [port][service] host: H   login: U   password: P » par identifiant trouvé (sans « login: »
pour VNC et Redis, sans « password: » quand il est vide)."""

from __future__ import annotations

import re
from pathlib import Path

from chocoscan import logins
from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult
from chocoscan.workspace import Finding

HIT = re.compile(r"^\[(\d+)\]\[([\w-]+)\]\s+host:[ \t]*(\S+)(?:[ \t]+login:[ \t]*(\S*))?(?:[ \t]+password:(.*)|[ \t\r]*)$", re.M)
# « [!] The server 10.10.10.5 does not require password. » : hydra s'arrête en erreur, c'est pourtant une trouvaille
OPEN = re.compile(r"^\[!\] The server (\S+) does not require password", re.M)
ANONYMOUS = {"", "anonymous", "ftp"}           # tout le monde entre avec : rien à réutiliser ailleurs


def parse(base: Path, console: str, state) -> ParseResult:
    console = console or ""
    creds, seen = [], set()
    source = "hydra (mots de passe par défaut)" if "_defaultcreds_" in console.partition("\n")[0] else "hydra"
    for m in HIT.finditer(console):
        _port, service, host, user, password = m.groups()
        if user is None and password is None:
            continue
        user, password = user or "", (password or "").strip(" \t\r")
        key = (service, host, user, password)
        if key in seen:
            continue
        seen.add(key)
        cred = new_cred(user=user, secret=password, kind="mot de passe", service=f"{service} ({host})", source=source)
        if user.lower() not in ANONYMOUS and password:
            cred.valid = True
            if service in ("ssh", "ftp", "mssql"):         # services suivis dans « Où il marche » (logins.py)
                cred.access = {logins.key(service, host, getattr(state, "target", "")): "ok"}
        creds.append(cred)
    findings = [Finding(source="redis", title=f"Redis sans mot de passe sur {host}", target=host, severity="high",
                        detail="hydra : « does not require password »")
                for host in dict.fromkeys(OPEN.findall(console))]
    return ParseResult(creds=creds, findings=findings)
