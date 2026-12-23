"""Parseur de la sortie `dig` : transfert de zone (AXFR), reverse (PTR), ANY.

Les noms d'hôte trouvés alimentent /etc/hosts et le fuzzing de vhosts. Sur une box comme
Cronos, c'est le transfert de zone qui révèle `admin.cronos.htb`, et le reverse (`dig -x`)
qui donne le domaine `cronos.htb` à partir de la seule IP — deux portes d'entrée que
ChocoScan laissait fermées faute d'analyser cette sortie.
"""

from __future__ import annotations

import re
from pathlib import Path

from chocoscan.parsers import ParseResult
from chocoscan.workspace import HostName

# Lignes d'enregistrement : « nom.  TTL  IN  TYPE  valeur »
RECORD_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9._-]+)\.?\s+(?:\d+\s+)?IN\s+(?P<type>A|AAAA|CNAME|NS|PTR|MX|SRV|SOA)\s+(?P<value>.+?)\s*$",
    re.M,
)
# Un nom de lab plausible : au moins deux étiquettes, pas une IP, pas .in-addr.arpa
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9_-]{1,63}\.)+[A-Za-z]{2,63}$")


def _clean(name: str) -> str:
    return name.strip().rstrip(".").lower()


def _plausible(name: str) -> bool:
    return bool(HOST_RE.match(name)) and not name.endswith(".in-addr.arpa") and not name.endswith(".arpa")


def parse(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    ip = getattr(state, "target", "") or ""
    seen: set[str] = set()
    apex = ""

    def add(name: str, kind: str, why: str) -> None:
        name = _clean(name)
        if not _plausible(name) or name in seen:
            return
        seen.add(name)
        res.hostnames.append(HostName(name, ip, why, kind))

    for m in RECORD_RE.finditer(console or ""):
        owner, rtype, value = _clean(m.group("name")), m.group("type"), m.group("value").strip()
        # L'apex de la zone : propriétaire d'un SOA/NS, c'est le domaine (kind « domain »).
        if rtype in ("SOA", "NS") and not apex and _plausible(owner):
            apex = owner
        # Noms à gauche (owner d'un A/CNAME/MX…) et cibles à droite (PTR, CNAME, NS, MX, SRV).
        if rtype in ("A", "AAAA", "CNAME", "MX", "SRV", "NS", "SOA"):
            add(owner, "host", f"DNS {rtype} (dig)")
        if rtype in ("PTR", "CNAME", "NS"):
            add(value.split()[-1], "host", f"DNS {rtype} (dig)")
        elif rtype == "MX":
            add(value.split()[-1], "host", "DNS MX (dig)")
        elif rtype == "SRV":
            add(value.split()[-1], "host", "DNS SRV (dig)")

    # Le domaine : l'apex du SOA, sinon le suffixe commun des noms trouvés (ex. cronos.htb
    # déduit de admin.cronos.htb via un reverse PTR, quand il n'y a pas eu de transfert de zone).
    if not apex and seen:
        apex = _common_suffix(seen)
    if apex and _plausible(apex):
        # Reclasse l'apex en « domain » (et l'ajoute s'il n'était pas un enregistrement lui-même).
        for h in res.hostnames:
            if h.name == apex:
                h.kind = "domain"
                break
        else:
            res.hostnames.insert(0, HostName(apex, ip, "domaine DNS (dig)", "domain"))
    return res


def _common_suffix(names: set[str]) -> str:
    """Le domaine parent partagé par tous les noms (les deux dernières étiquettes au moins)."""
    parts = [n.split(".") for n in names]
    tails = {".".join(p[-2:]) for p in parts if len(p) >= 2}
    return next(iter(tails)) if len(tails) == 1 else ""
