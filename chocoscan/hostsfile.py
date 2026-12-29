"""
/etc/hosts : quels noms trouvés pendant les scans manquent, et leur ajout au fichier.

apply() écrit directement si on en a le droit, sinon passe par « sudo cp » : sans mot de
passe si sudo le permet, sinon avec celui tapé dans l'interface (utilisé une fois, jamais
gardé). La commande à copier reste donnée en secours.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

from chocoscan.workspace import HostName, State, home_dir, host_in_scope

WINDOWS = os.name == "nt"
HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts") if WINDOWS else Path("/etc/hosts")
MARK = "# ChocoScan"
NAMES_PER_LINE = 9          # Windows ignore les noms au-delà du neuvième
SUDO_TIMEOUT = 30
# Le pilote automatique écrit sans qu'on relise les noms : une box pourrait se dire
# « github.com ». Il s'en tient donc aux domaines de lab, qui n'existent pas sur Internet.
LAB_TLDS = {"htb", "thm", "vl", "local", "lan", "lab", "corp", "internal", "home", "test", "loc", "intra", "intranet"}
_lock = threading.Lock()


class HostsError(Exception):
    """Écriture impossible (le message est affiché tel quel)."""


class NeedPassword(HostsError):
    """sudo demande un mot de passe, ou refuse celui donné."""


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


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def merge_text(text: str, wanted: dict[str, list[str]]) -> str:
    """
    Contenu du fichier avec chaque nom de `wanted` (nom -> IPs) sur ses IPs, et seulement là :
    les anciennes lignes (box redémarrée avec une autre IP) perdent ce nom. Le reste du fichier,
    dont les lignes 127.0.0.1 / ::1, n'est pas touché.
    """
    by_ip: dict[str, list[str]] = {}
    for name, ips in wanted.items():
        for ip in ips:
            by_ip.setdefault(ip, []).append(name)
    kept = []
    text = text.replace("\r\n", "\n").removesuffix("\n")
    for raw in text.split("\n") if text else []:
        body, _, comment = raw.partition("#")
        parts = body.split()
        if len(parts) < 2 or _is_loopback(parts[0]):
            kept.append(raw)
            continue
        ip, names = parts[0], parts[1:]
        left = [n for n in names if n.lower() not in wanted]
        if raw.rstrip().endswith(MARK) and ip in by_ip:      # nos lignes : regroupées par IP
            by_ip[ip] += left
        elif left == names:
            kept.append(raw)
        elif left:
            kept.append(f"{ip} {' '.join(left)}" + (f"  #{comment}" if comment else ""))
    for ip, names in by_ip.items():
        names = list(dict.fromkeys(names))
        kept += [f"{ip} {' '.join(names[i:i + NAMES_PER_LINE])}  {MARK}"
                 for i in range(0, len(names), NAMES_PER_LINE)]
    return "\n".join(kept) + "\n"


def _sudo_copy(src: Path, dest: Path, password: str | None) -> None:
    if not shutil.which("sudo"):
        raise HostsError(f"Pas le droit d'écrire {dest} et sudo n'est pas installé")
    # Le contenu passe par un fichier et jamais par stdin : si sudo ne demandait finalement
    # rien, le mot de passe se retrouverait dans /etc/hosts. -k : sudo ne le garde pas en cache.
    argv = ["sudo", *(["-n"] if password is None else ["-k", "-S"]), "cp", str(src), str(dest)]
    try:
        p = subprocess.run(argv, input="" if password is None else password + "\n", text=True,
                           capture_output=True, timeout=SUDO_TIMEOUT, env={**os.environ, "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        raise HostsError("sudo ne répond pas")
    except OSError as e:
        raise HostsError(f"sudo impossible à lancer : {e}")
    if p.returncode == 0:
        return
    err = p.stderr.lower()
    if "sudoers" in err or "not allowed" in err:
        raise HostsError("Ton utilisateur n'a pas le droit d'utiliser sudo pour ça")
    if password is None:
        raise NeedPassword("sudo demande ton mot de passe")
    if "try again" in err or "incorrect" in err:
        raise NeedPassword("Mot de passe refusé par sudo")
    raise HostsError(f"sudo a échoué : {(p.stderr.strip().splitlines() or ['?'])[-1][:200]}")


def _write(path: Path, old: bytes, new: bytes, password: str | None) -> None:
    backup = home_dir() / "hosts.bak"
    backup.parent.mkdir(parents=True, exist_ok=True)
    backup.write_bytes(old)
    try:
        path.write_bytes(new)
        return
    except PermissionError:
        if WINDOWS:
            raise HostsError("Relance ChocoScan dans un PowerShell administrateur, ou copie la commande")
    with tempfile.TemporaryDirectory() as tmp:          # dossier en 0700 : personne ne peut l'échanger
        src = Path(tmp) / "hosts"
        src.write_bytes(new)
        _sudo_copy(src, path, password)


def apply(state: State, password: str | None = None, *, auto: bool = False) -> list[str]:
    """
    Met les noms manquants dans le fichier hosts et renvoie ceux ajoutés ou corrigés.
    auto=True (pilote automatique) : seulement les noms de lab vus sur une IP du scope.
    """
    path = HOSTS_PATH
    with _lock:
        r = check(state, path)
        wanted: dict[str, list[str]] = {}
        # La cible d'abord : si un nom a plusieurs IPs, c'est la première ligne qui compte
        for n in sorted(r["names"], key=lambda n: (n["ip"] != state.target, n["kind"] != "domain",
                                                   n["name"].count("."), n["name"])):
            if n["name"] in r["protected"]:
                continue
            if auto and not (host_in_scope(n["ip"], state.scope, state.exclude)
                             and ("." not in n["name"] or n["name"].rsplit(".", 1)[1] in LAB_TLDS)):
                continue
            wanted.setdefault(n["name"], []).append(n["ip"])
        todo = {n["name"] for n in r["names"] if n["status"] != "ok"}
        wanted = {name: ips for name, ips in wanted.items() if name in todo}
        if not wanted:
            return []
        try:
            old = path.read_bytes() if path.exists() else b""
            # surrogateescape : un commentaire dans un autre encodage ressort octet pour octet
            text = merge_text(old.decode("utf-8", "surrogateescape"), wanted)
            if b"\r\n" in old or (WINDOWS and not old):
                text = text.replace("\n", "\r\n")
            _write(path, old, text.encode("utf-8", "surrogateescape"), password)
        except OSError as e:
            raise HostsError(f"Écriture de {path} impossible : {e.strerror or e}")
        return list(wanted)


def redirect_ports(host: HostName) -> set[int]:
    """Les ports de l'IP dont le site renvoie vers ce nom (vu par nmap)."""
    return {int(port) for port in re.findall(r"redirection HTTP port (\d+)", host.source)}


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
    # Nom de ta propre machine (127.0.1.1 kali) : jamais déplacé vers une cible
    protected = {n["name"] for n in wrong if any(_is_loopback(ip) for ip in n["current"])}
    return {
        "path": str(HOSTS_PATH),
        "names": names,
        "missing": sum(len(v) for v in missing.values()),
        "lines": lines,
        "command": command,
        "stale": [f"{n['name']} pointe vers {', '.join(n['current'])} au lieu de {n['ip']}" for n in wrong],
        "protected": sorted(protected),
        "fixable": len({n["name"] for n in names if n["status"] != "ok"} - protected),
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
