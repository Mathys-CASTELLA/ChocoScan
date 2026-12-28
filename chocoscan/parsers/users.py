"""
Comptes du domaine trouvés par kerbrute, rpcclient, nxc (--users, --rid-brute)
et enum4linux-ng -> liste d'utilisateurs de la cible (users.txt).
"""

from __future__ import annotations

import re
from pathlib import Path

from chocoscan.parsers import ParseResult
from chocoscan.workspace import DomUser

KERBRUTE = re.compile(r"VALID USERNAME:\s+([^@\s]+)@")
RPC_USER = re.compile(r"^user:\[([^\]\n]+)\]\s+rid:\[", re.M)
RPC_DISP = re.compile(r"(?<!\S)Account:\s*(\S+)\s+Name:(?:(?!Account:).)*?Desc:\s*(.*)$", re.M)
RID_BRUTE = re.compile(r"(?<!\d)\d+:\s+[^\\\s]+\\([^\s(\\]+)\s+\(SidTypeUser\)")
NXC_OLD = re.compile(r"\\([^\s\\]+)\s+badpwdcount:\s*\d+(?:\s+desc:\s*(.*))?")
NXC_ROW = re.compile(r"^\S+\s+\S+\s+\d+\s+\S+\s+(\S+)\s+(?:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d|<never>)\s+\d+\s*(.*)$")
E4L_USER = re.compile(r"^\s*username:\s*(\S+)\s*$")
E4L_DESC = re.compile(r"^\s*description:\s*(.*)$")


def clean_desc(d: str | None) -> str:
    d = (d or "").strip().strip("'\"")
    return "" if d.lower() in ("(null)", "null", "none", "") else d


def parse(base: Path, console: str, state) -> ParseResult:
    found: dict[str, DomUser] = {}

    def add(name: str, source: str, desc: str | None = None):
        name = name.strip()
        if not name or name.startswith(("[", "-")):
            return
        u = found.setdefault(name.lower(), DomUser(name=name, source=source))
        if clean_desc(desc) and not u.desc:
            u.desc = clean_desc(desc)

    for m in KERBRUTE.finditer(console):
        add(m.group(1), "kerbrute")
    for m in RPC_USER.finditer(console):
        add(m.group(1), "rpcclient")
    for m in RPC_DISP.finditer(console):
        add(m.group(1), "rpcclient", m.group(2))
    for m in RID_BRUTE.finditer(console):
        add(m.group(1), "nxc --rid-brute")
    for m in NXC_OLD.finditer(console):
        add(m.group(1), "nxc --users", m.group(2))
    in_table, last = False, None
    for line in console.splitlines():
        if "-Username-" in line:
            in_table = True
            continue
        if in_table:
            m = NXC_ROW.match(line.strip())
            if m:
                add(m.group(1), "nxc --users", m.group(2))
        m = E4L_USER.match(line)
        if m:
            last = m.group(1)
            add(last, "enum4linux-ng")
            continue
        m = E4L_DESC.match(line)
        if m and last:
            add(last, "enum4linux-ng", m.group(1))
            last = None
    return ParseResult(users=list(found.values())[:5000])
