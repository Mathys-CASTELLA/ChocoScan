"""
smb-grab et `chocoscan secrets` -> Identifiants et hosts : lignes « [GPP] cpassword déchiffré (...) :
user=... password=... », « [SECRET] {json} » (mot de passe lu dans un fichier rapatrié) et
« [HOTE] nom » (nom d'hôte mentionné dans ces fichiers).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from chocoscan.docsecrets import HOST_TAG, TAG
from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult
from chocoscan.parsers.ffuf import domain_ip
from chocoscan.workspace import HostName

# Le compte peut contenir des espaces : « Administrator (built-in) » est le nom que Windows écrit lui-même
LINE = re.compile(r"^\[GPP\] cpassword déchiffré \((.*?)\) : user=(.*?) password=(.*)$")


def _secret(data: str) -> list:
    try:
        hit = json.loads(data)
        user, secret, kind, file_ = (str(hit.get(k) or "") for k in ("user", "secret", "kind", "file"))
    except (ValueError, AttributeError):
        return []
    if not secret or kind not in ("mot de passe", "hash"):
        return []
    return [new_cred(user=user, secret=secret, kind=kind, source=f"fichier rapatrié ({file_})")]


def parse(base: Path, console: str, state) -> ParseResult:
    creds, hosts, ip = [], [], domain_ip(state)
    for line in console.splitlines():
        line = line.strip()
        if line.startswith(HOST_TAG):
            hosts.append(HostName(line[len(HOST_TAG):].strip(), ip, "lu dans un fichier rapatrié", "host"))
            continue
        if line.startswith(TAG):
            creds += _secret(line[len(TAG):])
            continue
        m = LINE.match(line)
        if not m:
            continue
        file_, user, password = m.groups()
        creds.append(new_cred(user=user, secret=password, kind="mot de passe",
                              source=f"GPP cpassword ({file_})" if file_ else "GPP cpassword"))
    return ParseResult(creds=creds, hostnames=hosts)
