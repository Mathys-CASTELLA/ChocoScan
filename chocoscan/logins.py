"""
Où un identifiant marche : lecture des réponses de NetExec, rangées dans `Cred.access`.

Un refus ne rend jamais un identifiant invalide : il peut servir ailleurs (site web, su…).
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass

from chocoscan.adpaths import account
from chocoscan.journal import add_entry
from chocoscan.workspace import Cred

# protocole  hôte  port  nom  [+] domaine\utilisateur:secret (Pwn3d!)
# [^\S\n] : des blancs sans retour à la ligne (avec \s, des milliers de lignes vides figeaient la lecture)
_LINE = re.compile(r"^[^\S\n]*(SMB|WINRM|LDAPS?|MSSQL|RDP|SSH|FTP|WMI)[^\S\n]+(\S+)[^\S\n]+\d+[^\S\n].*?\[([+-])\] "
                   r"([^:\n\[]*):(.*)$", re.M)
# Ce que NetExec ajoute après le secret quand il réussit (une suite de blancs n'est essayée que depuis son début)
_TAIL = re.compile(r"(?<!\s)(?:\s+\((?:Guest|Pwn3d!)\))*"
                   r"(?:\s+(?=\S| - )(?:With UAC - )?(?:Linux|Windows|Network Devices)?(?: - Shell access!)?)?"
                   r"(?:\s+- Anonymous Login!)?\s*$")
_TO_CHANGE = re.compile(r"PASSWORD_(?:EXPIRED|MUST_CHANGE)")
_GOOD_SECRET = re.compile(r"LOGON_TYPE_NOT_GRANTED|INVALID_(?:LOGON_HOURS|WORKSTATION)"
                          r"|ACCESS_DENIED|INSUFFICIENT_ACCESS")
_LOCKED = re.compile(r"LOCKED")
_REFUSED = re.compile(r"LOGON_FAILURE|WRONG_PASSWORD|PREAUTH_FAILED|Login failed|Response:\s*530|denied", re.I)
_NT_HASH = re.compile(r"(?i)(?:[0-9a-f]{32}:)?([0-9a-f]{32})")

NTLM = "hash NTLM"
PASSWORD = "mot de passe"
WORKS = ("admin", "ok")
# Mêmes comptes Windows que SMB : s'il refuse, les essayer ajoute des échecs au compteur de verrouillage
SAME_ACCOUNTS = {"winrm", "ldap", "mssql", "rdp", "wmi"}


@dataclass
class Login:
    proto: str
    host: str
    user: str
    rest: str           # secret, suivi de ce que NetExec ajoute
    success: bool
    by_hash: bool = False


def parse(console: str) -> list[Login]:
    by_hash = bool(re.search(r"^\$ .*\s-H\s", console, re.M))
    out = []
    for proto, host, sign, user, rest in _LINE.findall(console):
        if account(user):
            out.append(Login(proto.lower().replace("ldaps", "ldap"), host, user.strip(), rest.rstrip("\r"),
                             sign == "+", by_hash))
    return out


def _nt(secret: str) -> str:
    m = _NT_HASH.fullmatch(secret.strip())
    return m.group(1).lower() if m else ""


def _tail(login: Login, cred: Cred) -> str | None:
    """Ce qui suit le secret si la ligne parle de cet identifiant, sinon None."""
    if account(cred.user) != account(login.user) or not cred.secret:
        return None
    if cred.kind == NTLM:
        head = login.rest.split(" ", 1)[0]
        return login.rest[len(head):] if _nt(cred.secret) and _nt(head) == _nt(cred.secret) else None
    if cred.kind != PASSWORD or login.by_hash or not login.rest.startswith(cred.secret):
        return None
    tail = login.rest[len(cred.secret):]
    return tail if not tail or tail[0] == " " else None


def status(login: Login, tail: str) -> str:
    """admin | ok | partial | change | no | locked, ou "" quand la réponse ne prouve rien."""
    if login.success:
        if "(Guest)" in tail:
            return "no"                         # le serveur accepte n'importe quel mot de passe
        if login.proto in ("winrm", "rdp"):     # « Pwn3d! » y veut dire « session possible », pas « administrateur »
            return "ok" if "Pwn3d" in tail else "partial"
        return "admin" if "Pwn3d" in tail else "ok"
    if _LOCKED.search(tail):
        return "locked"
    if _TO_CHANGE.search(tail):
        return "change"
    if _GOOD_SECRET.search(tail):
        return "partial"
    return "no" if not tail.strip() or _REFUSED.search(tail) else ""


def key(proto: str, host: str, target: str) -> str:
    return proto if host == target else f"{proto}@{host}"


def merge(state, logins: list[Login]) -> list[str]:
    """Note où chaque identifiant marche ; renvoie les accès ouverts (« john (ssh) »)."""
    opened: list[str] = []
    owners: dict[str, list[Cred]] = {}
    for c in state.creds:
        owners.setdefault(account(c.user), []).append(c)
    for lg in logins:
        # Le secret le plus long d'abord : « abc » ne doit pas prendre la ligne de « abc def »
        matches = [(c, t) for c in owners.get(account(lg.user), ()) if (t := _tail(lg, c)) is not None]
        matches.sort(key=lambda m: -len(m[0].secret))
        if matches:
            cred, tail = matches[0]
        elif lg.success:
            secret = _TAIL.sub("", lg.rest)
            tail = lg.rest[len(secret):]
            if not secret or set(secret) == {"*"} or status(lg, tail) == "no":      # masqué par nxc.conf, ou invité
                continue
            cred = Cred(id=uuid.uuid4().hex[:8], user=lg.user.split("\\")[-1], secret=secret,
                        kind=NTLM if lg.by_hash else PASSWORD, source="NetExec")
            state.creds.append(cred)
            owners.setdefault(account(cred.user), []).append(cred)
        else:
            continue
        result = status(lg, tail)
        if not result:
            continue
        where = key(lg.proto, lg.host, state.target)
        if result in WORKS and cred.access.get(where) not in WORKS:
            opened.append(f"{cred.user} ({where}{', administrateur' if result == 'admin' else ''})")
        cred.access[where] = result
        if result in (*WORKS, "partial", "change"):
            cred.valid = True
    if opened:
        add_entry(state, "cred", "Identifiant valide : " + ", ".join(opened[:10]), phase="access")
    return opened


def reusable(state) -> bool:
    return any(c.kind in (PASSWORD, NTLM) and c.user and c.secret and c.valid is not False for c in state.creds)


def works_on(cred: Cred) -> list[str]:
    return [where for where, result in cred.access.items() if result in WORKS]


def to_test(state, kind: str, proto: str, cred_id: str = "") -> list[Cred]:
    """Identifiants à essayer sur ce service. `cred_id` : celui-là seulement, même s'il a déjà été essayé."""
    creds = [c for c in state.creds if c.kind == kind and c.user and c.secret]
    if cred_id:
        return [c for c in creds if c.id == cred_id]
    windows = proto in SAME_ACCOUNTS or proto == "smb"
    return [c for c in creds
            if c.valid is not False and proto not in c.access
            and not (windows and c.access.get("smb") in ("no", "locked"))]
