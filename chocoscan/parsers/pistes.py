"""
file-scan -> résultats, Identifiants et hosts : lignes « [PISTE] {json} » (résultat à regarder), « [SECRET] {json} »
(mot de passe ou hash, avec le service où il a été vu) et « [HOTE] nom ».
"""

from __future__ import annotations

import json
from pathlib import Path

from chocoscan.docsecrets import HOST_TAG, TAG
from chocoscan.filescan import HINT_TAG, SOURCE
from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult
from chocoscan.parsers.ffuf import domain_ip
from chocoscan.workspace import Finding, HostName

SEVERITIES = ("info", "low", "medium", "high")
MAX_FINDINGS = 300


def _load(data: str) -> dict:
    try:
        obj = json.loads(data)
    except (ValueError, RecursionError):
        return {}
    return {k: v for k, v in obj.items() if isinstance(v, str)} if isinstance(obj, dict) else {}


def parse(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    for line in console.splitlines():
        line = line.strip()
        if line.startswith(HOST_TAG):
            res.hostnames.append(HostName(line[len(HOST_TAG):].strip(), domain_ip(state), "lu dans un fichier analysé", "host"))
        elif line.startswith(TAG):
            hit = _load(line[len(TAG):])
            if hit.get("secret") and hit.get("kind") in ("mot de passe", "hash"):
                where = hit.get("file", "") + (f", vers {hit['host']}" if hit.get("host") else "")
                res.creds.append(new_cred(user=hit.get("user", ""), secret=hit["secret"], kind=hit["kind"],
                                          service=hit.get("service", ""), source=f"fichier analysé ({where})"))
        elif line.startswith(HINT_TAG) and len(res.findings) < MAX_FINDINGS:
            hint = _load(line[len(HINT_TAG):])
            if hint.get("title"):
                severity = hint.get("severity", "")
                name = hint.get("target", "")
                res.findings.append(Finding(source=SOURCE, title=f"{name} : {hint['title']}" if name else hint["title"],
                                            detail=hint.get("detail", ""), target=name,
                                            severity=severity if severity in SEVERITIES else "info"))
    return res
