"""
Une cible par machine.

Un scan de réseau (10.10.110.0/24) range tout dans une seule cible : les ports, les URLs et les
CVE de quinze machines s'y mélangent. Ici, chaque machine trouvée devient sa propre cible avec ce
qui la concerne. Elle entre dans la même mission et passe par la même machine que le réseau
(donc par le même tunnel). La cible d'origine ne perd rien.

Les hôtes que « Rechercher un pivot » a vus depuis une machine s'ajoutent de la même façon,
atteints en passant par elle.
"""

from __future__ import annotations

import ipaddress
import threading
from collections import Counter
from dataclasses import replace

from chocoscan import journal, mission, pivot
from chocoscan.workspace import (State, Workspace, host_in_scope, merge_hostnames, merge_results, merge_webapps,
                                 serves_domain, url_host)

MAX_NAME = 64                   # NAME_RE
_creating = threading.Lock()    # deux clics de suite ne créent pas les cibles en double


def _network(target: str):
    """Le réseau visé, None pour une seule adresse ou un nom."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return None
    return net if net.num_addresses > 1 else None


def propose(base: str, network: str, ip: str, taken) -> str:
    """Nom de la nouvelle cible : celui du réseau et ce qui y distingue la machine (dante-10, dante-8-10)."""
    net, addr = ipaddress.ip_network(network, strict=False), ipaddress.ip_address(ip)
    if addr.version == 4:
        fixed = min(net.prefixlen // 8, 3) if addr in net else 0
        tail = "-".join(str(addr).split(".")[fixed:])
    else:
        tail = str(addr).replace(":", "-")
    taken = {t.lower() for t in taken}          # sous Windows, « Choco-10 » et « choco-10 » sont un seul dossier
    n = 1
    while True:
        end = f"-{tail}" + (f"-{n}" if n > 1 else "")
        name = base[:MAX_NAME - len(end)] + end
        if name.lower() not in taken:
            return name
        n += 1


class _Map:
    """À quelle machine du réseau appartient une adresse, un nom ou un résultat."""

    def __init__(self, st: State):
        self.ips = {s.host for s in st.services}
        self.names: dict[str, str] = {}
        for h in st.hostnames:                  # un domaine vu sur dix membres : le premier le porte (serves_domain)
            self.names.setdefault(h.name.lower(), h.ip)

    def of(self, host: str | None) -> str:
        return host if host in self.ips else self.names.get((host or "").lower(), "")

    def of_finding(self, f) -> str:
        # nuclei note « 10.0.0.5:22 » sans http://, et Redis ou NFS ne remplissent que `target`
        return self.of(f.host) or self.of(url_host(f.url) or url_host(f"//{f.url}")) or self.of(f.target)


def found(ws: Workspace, states: dict[str, State] | None = None) -> list[dict]:
    """Machines trouvées par cette cible. `target` : la cible qui existe déjà pour elle, "" sinon."""
    states = mission.load_all() if states is None else states
    st = states.get(ws.name) or ws.load()
    taken = set(states) | set(Workspace.list_all())
    items = []

    def add(ip: str, why: str, via: str, base: str, network: str, target: str = "") -> None:
        name = target or propose(base, network, ip, taken)
        taken.add(name)
        items.append({"ip": ip, "name": name, "why": why, "via": via, "target": target})

    if _network(st.target):
        where = _Map(st)
        # La même machine : atteinte pareil, ou déjà dans la mission. La même adresse derrière un autre pivot en est une autre.
        near = {where.of(o.target) or o.target: n for n, o in states.items()
                if n != ws.name and (o.via == st.via or (st.mission and o.mission == st.mission))}
        ports = Counter(where.of(s.host) for s in st.services)
        for ip in sorted(filter(_is_ip, ports), key=_order):
            if ip != st.lhost and host_in_scope(ip, st.scope, st.exclude):
                names = [h.name for h in st.hostnames if h.ip == ip and h.kind == "host"]
                add(ip, " · ".join([f"{ports[ip]} port(s) ouvert(s)", *names[:2]]), st.via, ws.name, st.target, near.get(ip, ""))
    for t in mission.attack_path({**states, ws.name: st}, ws.name, pivot.load_map(ws))["seen"]:
        if host_in_scope(t["ip"], [t["ip"]], st.exclude):
            add(t["ip"], t["why"], ws.name, "interne", "0.0.0.0/0")
    return items


def without_target(ws: Workspace, st: State) -> int:
    """Machines d'un réseau scanné qui n'ont pas encore leur cible (0 pour une cible d'une seule machine)."""
    if not st.services or not _network(st.target):
        return 0
    return sum(1 for m in found(ws) if not m["target"] and m["via"] != ws.name)


def create(ws: Workspace, ips: list[str]) -> list[str]:
    """Crée une cible pour chacune de ces machines ; celles qui en ont déjà une sont laissées telles quelles."""
    with _creating:
        st = ws.load()
        items = {m["ip"]: m for m in found(ws)}
        for ip in ips:
            if ip not in items:
                raise ValueError(f"Machine inconnue dans cette cible : {ip[:60]}")
        todo = [items[ip] for ip in dict.fromkeys(ips) if not items[ip]["target"]]
        if not todo:
            return []
        group = st.mission or ws.name
        for m in todo:
            _create_one(ws, st, m, group)
        names = [m["name"] for m in todo]

        def note(s: State) -> None:
            s.mission = s.mission or group
            journal.add_entry(s, "note", f"{len(names)} cible(s) créée(s), une par machine : {', '.join(names)}")
        ws.update(note)
        return names


def _create_one(ws: Workspace, st: State, m: dict, group: str) -> None:
    ip, where, scanned = m["ip"], _Map(st), m["via"] != ws.name
    names = [h for h in st.hostnames if h.ip == ip]
    # Un nom déjà dans le scope du réseau le reste ici ; les autres sont proposés dans la fiche, comme après un scan
    scope = [ip] + [h.name for h in names if where.of(h.name) == ip and host_in_scope(h.name, st.scope, st.exclude)]
    child = Workspace(m["name"])
    child.create(ip, st.domain if scanned and serves_domain(st, ip) else "", list(dict.fromkeys(scope)),
                 st.mode, st.exclude, st.header)

    def fill(s: State) -> None:
        s.mission, s.via = group, m["via"]
        s.rate_limit, s.quests_on = st.rate_limit, st.quests_on
        if not scanned:
            return
        s.lhost = st.lhost
        before = journal.snapshot(s)
        merge_hostnames(s, names)
        merge_webapps(s, [replace(a) for a in st.webapps if where.of(a.host) == ip])
        merge_results(s, services=[replace(x) for x in st.services if where.of(x.host) == ip],
                      urls=[u for u in st.urls if where.of(url_host(u)) == ip],
                      # La console du scan reste dans la cible réseau : le lien n'ouvrirait rien ici
                      findings=[replace(f, job="") for f in st.findings if where.of_finding(f) == ip])
        if st.cve_lookup.get("status") == "ok":           # déjà cherchées pour tout le réseau, et recopiées
            s.cve_lookup = dict(st.cve_lookup)
        for kind, text, detail in journal.changes(before, s):
            journal.add_entry(s, kind, f"{text} (scan du réseau {ws.name})", detail=detail, phase="recon")
    child.update(fill)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _order(ip: str) -> tuple:
    addr = ipaddress.ip_address(ip)
    return addr.version, int(addr)
