"""
/etc/hosts : quels noms trouvés pendant les scans manquent, et la ligne à ajouter.

ChocoScan lit le fichier mais ne l'écrit jamais (il faudrait sudo) : il donne
la commande à copier.
"""

from __future__ import annotations

import os
from pathlib import Path

from chocoscan.workspace import State, host_in_scope

WINDOWS = os.name == "nt"
HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts") if WINDOWS else Path("/etc/hosts")


def read_hosts(path: Path | None = None) -> dict[str, set[str]]:
    """nom (minuscules) -> IPs, d'après le fichier hosts."""
    out: dict[str, set[str]] = {}
    try:
        text = (path or HOSTS_PATH).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) < 2:
            continue
        for name in parts[1:]:
            out.setdefault(name.lower(), set()).add(parts[0])
    return out


def best_domain(state: State) -> str:
    """Le domaine à proposer : celui de l'AD s'il y en a un, sinon celui du site."""
    domains = [h for h in state.hostnames if h.kind == "domain"]
    ad = [h for h in domains if not h.source.startswith("redirection")]
    pick = (ad or domains or [None])[0]
    return pick.name if pick else ""


def check(state: State, path: Path | None = None) -> dict:
    """État de chaque nom trouvé dans /etc/hosts, et la commande pour ajouter ceux qui manquent."""
    known = read_hosts(path)
    names = []
    for h in state.hostnames:
        ips = known.get(h.name.lower(), set())
        status = "ok" if h.ip in ips else ("autre-ip" if ips else "manquant")
        names.append({"name": h.name, "ip": h.ip, "source": h.source, "kind": h.kind,
                      "status": status, "current": sorted(ips),
                      "in_scope": host_in_scope(h.name, state.scope, state.exclude)})

    # Une ligne par IP, domaine en premier (convention : « IP domaine dc01.domaine … »)
    missing: dict[str, list[str]] = {}
    for n in sorted(names, key=lambda n: (n["kind"] != "domain", n["name"].count("."), n["name"])):
        if n["status"] != "ok":
            missing.setdefault(n["ip"], []).append(n["name"])
    lines = [f"{ip} {' '.join(dict.fromkeys(ns))}" for ip, ns in missing.items()]
    if WINDOWS:
        command = "\n".join(f'Add-Content -Path "{HOSTS_PATH}" -Value "{line}"' for line in lines)
    else:
        command = "\n".join(f'echo "{line}" | sudo tee -a {HOSTS_PATH}' for line in lines)
    wrong = [n for n in names if n["status"] == "autre-ip"]
    return {
        "path": str(HOSTS_PATH),
        "names": names,
        "missing": sum(len(v) for v in missing.values()),
        "lines": lines,
        "command": command,
        "stale": [f"{n['name']} pointe vers {', '.join(n['current'])} au lieu de {n['ip']}" for n in wrong],
        "domain": best_domain(state),
        "scope_missing": scope_candidates(state),
        "admin": "PowerShell en administrateur" if WINDOWS else "sudo",
    }


def scope_candidates(state: State) -> list[str]:
    """
    Noms trouvés sur une IP du scope mais absents du scope : le repeater et les outils
    refuseraient « Host: darktrust ». Un nom vu sur une IP hors scope n'est jamais proposé.
    """
    out = []
    for h in state.hostnames:
        if (host_in_scope(h.ip, state.scope, state.exclude)
                and not host_in_scope(h.name, state.scope, state.exclude)
                and not (state.exclude and host_in_scope(h.name, state.exclude))):
            out.append(h.name)
    return list(dict.fromkeys(out))


def add_to_scope(state: State, names=None) -> list[str]:
    """Ajoute au scope les noms proposés (tous, ou ceux demandés parmi eux). Renvoie ceux ajoutés."""
    allowed = scope_candidates(state)
    pick = [n for n in allowed if names is None or n in {x.lower() for x in names}]
    state.scope += [n for n in pick if n not in state.scope]
    return pick
