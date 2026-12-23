"""
SNMP (snmpwalk) et NFS (showmount) : ce qu'il y a à retenir d'une longue sortie — système, processus
avec un mot de passe dans leurs arguments, comptes Windows, ports en écoute, autres réseaux, partages.
"""

from __future__ import annotations

import re
from pathlib import Path

from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult
from chocoscan.workspace import DomUser, Finding

MAX_ROWS = 200_000

_LINE = re.compile(r"^((?:iso|\.?1)(?:\.\d+)+|[A-Za-z0-9-]+::\S+) = (?:([A-Za-z0-9-]+): )?(.*)$")
# Noms affichés quand les MIB sont installées -> OID
_NAMES = {
    "SNMPv2-MIB::sysDescr": "1.3.6.1.2.1.1.1", "SNMPv2-MIB::sysContact": "1.3.6.1.2.1.1.4",
    "SNMPv2-MIB::sysName": "1.3.6.1.2.1.1.5", "SNMPv2-MIB::sysLocation": "1.3.6.1.2.1.1.6",
    "HOST-RESOURCES-MIB::hrSWRunName": "1.3.6.1.2.1.25.4.2.1.2",
    "HOST-RESOURCES-MIB::hrSWRunPath": "1.3.6.1.2.1.25.4.2.1.4",
    "HOST-RESOURCES-MIB::hrSWRunParameters": "1.3.6.1.2.1.25.4.2.1.5",
    "TCP-MIB::tcpConnState": "1.3.6.1.2.1.6.13.1.1", "IP-MIB::ipAdEntAddr": "1.3.6.1.2.1.4.20.1.1",
    "SNMPv2-SMI::enterprises": "1.3.6.1.4.1", "SNMPv2-SMI::mib-2": "1.3.6.1.2.1",
}
_SYSTEM = {"1.3.6.1.2.1.1.1.0": "Système", "1.3.6.1.2.1.1.4.0": "Contact", "1.3.6.1.2.1.1.5.0": "Nom",
           "1.3.6.1.2.1.1.6.0": "Lieu"}
_RUN_NAME, _RUN_PATH, _RUN_ARGS = (f"1.3.6.1.2.1.25.4.2.1.{n}." for n in (2, 4, 5))
_TCP = "1.3.6.1.2.1.6.13.1.1."
_ADDR = "1.3.6.1.2.1.4.20.1.1."
_WIN_USERS = "1.3.6.1.4.1.77.1.2.25.1.1."
_EXTEND = "1.3.6.1.4.1.8072.1.3.2."

# Un secret passé en argument : la forme dit où il commence
_USER_PASS = re.compile(r"(?:^|\s)(?:-u|--user(?:name)?)[ =]+([\w.@\\-]+)\s+(?:.*?\s)?"
                        r"(?:-p|--pass(?:word|wd)?)[ =]+['\"]?([^\s'\"]+)")
_PASS = re.compile(r"(?:--pass(?:word|wd)?[ =]+|sshpass\s+-p\s*)['\"]?([^\s'\"]+)")
_URL = re.compile(r"\b\w+://([^\s/:@'\"]+):([^\s/@'\"]+)@")
_HINT = re.compile(r"(?i)pass(?:w(?:or)?d)?\b|secret|token|api[_-]?key|sshpass|\s-u\s+\S+\s.*-p\s|://[^\s/]+:[^\s/]+@")


def walk(console: str) -> dict[str, str]:
    """OID -> valeur ; une chaîne peut continuer sur plusieurs lignes."""
    rows: dict[str, str] = {}
    last = None
    for line in console.splitlines():
        m = _LINE.match(line)
        if not m:
            if last and len(rows[last]) < 4000:
                rows[last] += "\n" + line
            continue
        oid = m.group(1)
        if "::" in oid:
            name, _, rest = oid.partition(".")
            oid = _NAMES.get(name, name) + (f".{rest}" if rest else "")
        else:
            oid = re.sub(r"^(?:iso|\.1)\b", "1", oid)
        if len(rows) >= MAX_ROWS:
            break
        rows[oid], last = m.group(3), oid
    return {k: v.strip().strip('"') for k, v in rows.items()}


def _secrets(line: str) -> list[tuple[str, str]]:
    out = [(u, p) for u, p in _USER_PASS.findall(line) if not p.isdigit()]
    out += _URL.findall(line)
    out += [("", p) for p in _PASS.findall(line) if p not in {s for _, s in out} and not p.startswith("-")]
    return [(u, p) for u, p in out if not re.fullmatch(r"[$%{<*].*", p)]     # variable ou valeur masquée


def parse_snmp(base: Path, console: str, state) -> ParseResult:
    rows = walk(console)
    host = state.target
    res = ParseResult()

    def note(title: str, detail: str, severity: str = "info"):
        res.findings.append(Finding(source="snmp", title=title[:200], detail=detail[:4000], host=host, port=161,
                                    severity=severity))

    system = [f"{label} : {rows[oid]}" for oid, label in _SYSTEM.items() if rows.get(oid)]
    if system:
        note("Informations système", "\n".join(system))

    seen, creds = set(), set()
    for oid, args in rows.items():
        if not oid.startswith(_RUN_ARGS) or not args:
            continue
        pid = oid.rsplit(".", 1)[-1]
        program = rows.get(_RUN_PATH + pid) or rows.get(_RUN_NAME + pid, "")
        line = f"{program} {args}".strip()
        if not _HINT.search(line) or line in seen or len(seen) >= 50:
            continue
        seen.add(line)
        note(f"Mot de passe possible dans un processus : {program.rsplit('/', 1)[-1] or pid}", line, "high")
        for user, secret in _secrets(line):
            if (user, secret) not in creds:
                creds.add((user, secret))
                res.creds.append(new_cred(user=user, secret=secret, kind="mot de passe",
                                          source="SNMP (arguments d'un processus)"))

    users = [v for k, v in rows.items() if k.startswith(_WIN_USERS) and v]
    res.users = [DomUser(name=u, source="snmp") for u in users[:5000]]
    if users:
        note(f"{len(users)} compte(s) Windows", ", ".join(users[:200]), "low")

    listen: dict[int, set[str]] = {}
    for oid, value in rows.items():
        if oid.startswith(_TCP) and (value.startswith("listen") or value == "2"):
            parts = oid[len(_TCP):].split(".")
            if len(parts) >= 10:
                listen.setdefault(int(parts[4]), set()).add(".".join(parts[:4]))
    local = sorted(p for p, addrs in listen.items() if all(a.startswith("127.") for a in addrs))
    if listen:
        note("Ports TCP en écoute : " + ", ".join(map(str, sorted(listen))),
             f"Seulement en local (à atteindre par un tunnel) : {', '.join(map(str, local))}" if local else "",
             "low" if local else "info")

    others = sorted({v for k, v in rows.items()
                     if k.startswith(_ADDR) and v and v != host and not v.startswith(("127.", "169.254."))})
    if others:
        note("Autres adresses de la machine : " + ", ".join(others[:20]), "Un réseau interne à explorer ?", "low")

    extend = [v for k, v in rows.items() if k.startswith(_EXTEND) and re.search(r"[A-Za-z/]{3}", v)]
    if extend:
        note("Commandes ajoutées à SNMP (extend)", "\n".join(dict.fromkeys(extend))[:4000], "medium")
    return res


_EXPORT = re.compile(r"^(/.*?)\s+((?:[^\s,]+,)*[^\s,]+|\(everyone\))\s*$")


def parse_showmount(base: Path, console: str, state) -> ParseResult:
    findings, listing = [], False
    for line in console.splitlines():
        if line.startswith("Export list for"):
            listing = True
            continue
        m = _EXPORT.match(line) if listing else None
        if m:
            path, who = m.group(1), m.group(2)
            everyone = who in ("*", "(everyone)")
            findings.append(Finding(source="nfs", title=f"Partage NFS : {path}", target=path, host=state.target,
                                    port=2049, severity="high" if everyone else "medium",
                                    detail="Ouvert à tous" if everyone else f"Limité à : {who}"))
    return ParseResult(findings=findings[:200])


PARSERS = {"snmp": parse_snmp, "showmount": parse_showmount}
