"""
Pivot réseau : atteindre ce qui n'est joignable que depuis la machine compromise.

Le cas qui a motivé ce module (vu sur un vrai test) : le shell obtenu tourne dans un
conteneur Docker, et la vraie cible est l'hôte, en 172.17.0.1 — injoignable depuis le
VPN. ChocoScan savait déjà **lancer** chisel, ligolo-ng, sshuttle ou un SSH -D (onglet
Pivot), mais rien ne reliait le tunnel au reste de l'outil : il fallait sortir et taper
ses proxychains à la main.

Ce module ajoute trois choses, toutes au-dessus de l'existant :

1. **L'état du tunnel.** Les jobs de pivot en cours deviennent des « tunnels » décrits
   (outil, port SOCKS, sous-réseaux routés, par quel shell ça passe). L'état « debout »
   n'est pas deviné : on teste vraiment la poignée de main SOCKS5 sur le port local.
2. **Router les autres outils à travers le tunnel.** `proxychains_conf()` écrit une
   configuration proxychains dans le workspace (on ne touche jamais au
   /etc/proxychains.conf de la machine) et `through_tunnel()` préfixe la commande d'un
   outil pour qu'elle sorte par le tunnel. Le scan, le Repeater et la vérification des
   CVE peuvent ainsi viser une IP interne. Les scans SYN (`-sS`) et UDP ne passent pas
   par un SOCKS : c'est signalé et corrigé en `-sT -Pn` plutôt que de mentir.
3. **La carte du réseau interne vu du point compromis.** `network_commands()` donne des
   commandes de **lecture** à envoyer dans le shell (ip a, ip route, arp, /proc/net/…,
   ipconfig / route print côté Windows) et `parse_network()` relit leur sortie pour en
   tirer les interfaces, les sous-réseaux, les voisins ARP et les ports en écoute, avec
   pour chacun un verdict : joignable depuis ton VPN, ou derrière le pivot.

Rien n'est lancé ni envoyé ici : le module décrit, parse et prépare des commandes. Le
moteur de jobs reste seul à parler aux processus, et les commandes proposées à la cible
ne font que lire.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from pathlib import Path

from chocoscan import filecache
from chocoscan.mission import way_in

# Outils de l'onglet Pivot qui montent un tunnel (tools.yaml, phase « pivot »).
# `socks` : l'outil expose un proxy SOCKS local. `tun` : il monte une interface
# (ligolo, sshuttle) et les autres outils sortent alors sans proxychains.
PIVOT_TOOLS: dict[str, dict] = {
    "chisel-server": {"kind": "socks", "label": "Chisel", "port_var": "socks_port",
                      "ready": ("Reverse tunnelling enabled", "tun: proxy", "session")},
    "ligolo-proxy": {"kind": "tun", "label": "Ligolo-ng", "port_var": "ligolo_port",
                     "ready": ("Agent joined", "Listening on")},
    "sshuttle": {"kind": "tun", "label": "sshuttle", "port_var": "",
                 "ready": ("Connected to server", "c : Connected")},
    "ssh-socks": {"kind": "socks", "label": "SSH -D", "port_var": "socks_port", "ready": ()},
    "neoreg-connect": {"kind": "socks", "label": "Neo-reGeorg", "port_var": "socks_port",
                       "ready": ("Starting socks server",)},
}

DEFAULT_SOCKS_PORT = 1080
PROBE_TIMEOUT = 1.5
MAX_TEXT = 4 * 1024 * 1024          # sortie de console analysée d'un coup
MAX_ROWS = 500                      # au-delà, c'est du bruit

# Scans qui ne traversent pas un proxy SOCKS (paquets bruts, pas des connexions TCP).
RAW_SCAN_ARGS = ("-sS", "-sU", "-sA", "-sN", "-sF", "-sX", "-sY", "-O", "--traceroute", "-PE", "-PP")

# Phases dont les outils visent la cible : eux seuls gagnent à sortir par le tunnel.
# L'OSINT, le cloud et le Wi-Fi ont besoin d'Internet ou de la carte locale, pas du pivot.
ROUTED_PHASES = ("recon", "enum", "ad", "exploits", "access", "post")
# Outils qui tournent côté attaquant et qu'il ne faut jamais préfixer : ils écoutent
# (listener, serveur HTTP de linpeas) ou montent le tunnel lui-même.
NOT_ROUTED = frozenset({"listener", "serve-peas", "chocoprivesc", *PIVOT_TOOLS})


def should_route(tool_id: str, phase: str) -> bool:
    """Vrai si cet outil gagne à sortir par le tunnel quand le routage est actif."""
    return str(phase) in ROUTED_PHASES and str(tool_id) not in NOT_ROUTED


# ── État du tunnel, au-dessus des jobs de pivot ───────────────────────────────

def is_pivot_job(job: dict) -> bool:
    return isinstance(job, dict) and job.get("tool") in PIVOT_TOOLS


def job_socks_port(job: dict) -> int | None:
    """Port SOCKS local d'un job de pivot, lu dans ses arguments (`ssh -D 1080`, chisel…)."""
    argv = [str(a) for a in (job.get("argv") or [])]
    is_neoreg = job.get("tool") == "neoreg-connect"
    for i, arg in enumerate(argv):
        if arg == "-D" and i + 1 < len(argv) and argv[i + 1].isdigit():
            return int(argv[i + 1])
        m = re.search(r"R:(\d{2,5}):socks", arg)      # chisel : R:1080:socks
        if m:
            return int(m.group(1))
        m = re.fullmatch(r"--socks5?[=:](\d{2,5})", arg)
        if m:
            return int(m.group(1))
        # neoreg : -p PORT (écoute locale) ; chisel-server utilise aussi -p, mais pour son
        # propre port de contrôle, pas un SOCKS — on ne lit -p que sur un job neoreg-connect.
        if is_neoreg and arg == "-p" and i + 1 < len(argv) and argv[i + 1].isdigit():
            return int(argv[i + 1])
    return None


def socks_alive(port: int, host: str = "127.0.0.1", timeout: float = PROBE_TIMEOUT) -> bool:
    """Teste vraiment la poignée de main SOCKS5 sur le port local (pas juste « le port est pris »).

    Un `nc -lvnp` ou un vieux job mort laissent parfois le port occupé : on envoie donc
    le message de négociation SOCKS5 et on vérifie la réponse.
    """
    try:
        port = int(port)
    except (TypeError, ValueError):
        return False
    if not 0 < port < 65536:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"\x05\x01\x00")            # SOCKS5, 1 méthode, « pas d'authentification »
            reply = s.recv(2)
        return len(reply) == 2 and reply[0] == 0x05 and reply[1] != 0xFF
    except (OSError, socket.timeout):
        return False


def tunnels(ws, jobs) -> dict:
    """Décrit les tunnels du workspace : jobs de pivot, port SOCKS, état réel, routage actif.

    Renvoie `{"tunnels": [...], "active": job_id, "up": n, "route_tools": bool,
    "subnets": [...], "socks": {"host": h, "port": p} | None}`.
    """
    meta = load_meta(ws)
    out: list[dict] = []
    for job in sorted((j for j in jobs if is_pivot_job(j)),
                      key=lambda j: float(j.get("started") or 0), reverse=True):
        jid = str(job.get("id") or "")
        spec = PIVOT_TOOLS[job["tool"]]
        port = job_socks_port(job) or (meta["ports"].get(jid) or 0)
        running = job.get("status") == "running"
        alive = bool(running and port and socks_alive(port))
        out.append({
            "id": jid,
            "workspace": ws.name,
            "tool": job.get("tool", ""),
            "label": spec["label"],
            "kind": spec["kind"],
            "name": meta["names"].get(jid) or f"{spec['label']} ({job.get('id', '')[:17]})",
            "socks_port": port or None,
            "running": running,
            "status": job.get("status", ""),
            # Un tunnel TUN (ligolo, sshuttle) n'a pas de SOCKS à sonder : le job qui
            # tourne est le seul signe qu'on a, et c'est dit tel quel dans l'interface.
            "up": alive or (running and spec["kind"] == "tun"),
            "probed": spec["kind"] == "socks",
            "command": job.get("command", ""),
            "shell": meta["shells"].get(jid, ""),
            "started": float(job.get("started") or 0),
        })

    active = meta["active"] if any(t["id"] == meta["active"] and t["up"] for t in out) else \
        next((t["id"] for t in out if t["up"]), "")
    if active != meta["active"]:
        meta = update_meta(ws, lambda _: {"active": active})
    for t in out:
        t["active"] = t["id"] == active

    cur = next((t for t in out if t["active"]), None)
    socks = {"host": "127.0.0.1", "port": cur["socks_port"]} if cur and cur["socks_port"] else None
    return {
        "tunnels": out,
        "active": active,
        "up": sum(1 for t in out if t["up"]),
        "route_tools": bool(meta["route_tools"] and (socks or (cur and cur["kind"] == "tun"))),
        "route_requested": bool(meta["route_tools"]),
        "kind": cur["kind"] if cur else "",
        "subnets": meta["subnets"],
        "socks": socks,
    }


def view(ws, list_jobs) -> dict:
    """Par où sortent les outils lancés sur cette cible : `tunnels()`, plus `via` et `owner`.

    Une machine interne (`via` : la cible par laquelle on l'atteint) qui n'a pas de tunnel à elle sort
    par celui de cette machine, ou de la suivante sur le chemin : `owner` dit à quelle cible il est.
    En direct elle ne répondrait pas, donc le routage y est actif sauf s'il a été décoché.
    `list_jobs` donne les jobs d'une cible.
    """
    own = tunnels(ws, list_jobs(ws))
    path = way_in(ws)
    out = {**own, "via": path[0].name if path else "", "owner": ws.name if own["up"] else ""}
    if own["up"] or not path:
        return out
    routed = not load_meta(ws)["direct"]
    for parent in path:
        theirs = tunnels(parent, list_jobs(parent))
        if theirs["up"]:
            return {**out, "owner": parent.name, "tunnels": own["tunnels"] + theirs["tunnels"],
                    **{k: theirs[k] for k in ("active", "up", "kind", "socks")}, "route_requested": routed,
                    "route_tools": bool(routed and (theirs["socks"] or theirs["kind"] == "tun"))}
    return {**out, "route_requested": routed}


def active_socks(ws, list_jobs) -> dict | None:
    """`{host, port}` du SOCKS à utiliser maintenant, ou None (pas de tunnel SOCKS debout)."""
    now = view(ws, list_jobs)
    return now["socks"] if now["route_tools"] else None


def direct_note(pv: dict) -> str:
    """À dire quand un outil part en direct alors qu'il devrait passer par un tunnel (vide sinon)."""
    if pv["route_tools"] or not pv["route_requested"]:
        return ""
    if pv["via"]:
        return (f"Cette machine s'atteint en passant par « {pv['via']} », mais aucun tunnel n'y est debout : "
                "les outils partent en direct.")
    return "Le routage est coché dans l'onglet Pivot, mais aucun tunnel n'est debout : les outils partent en direct."


# ── Mémoire du workspace (pivot.json) ─────────────────────────────────────────

def _path(ws) -> Path:
    return ws.dir / "pivot.json"


def load_meta(ws) -> dict:
    try:
        data = json.loads(filecache.read_text(_path(ws)))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    dicts = {k: (data.get(k) if isinstance(data.get(k), dict) else {}) for k in ("names", "ports", "shells")}
    return {
        "names": {str(k): str(v)[:60] for k, v in dicts["names"].items()},
        "ports": {str(k): int(v) for k, v in dicts["ports"].items() if str(v).isdigit()},
        "shells": {str(k): str(v)[:60] for k, v in dicts["shells"].items()},
        "active": str(data.get("active") or ""),
        "route_tools": bool(data.get("route_tools")),
        "direct": bool(data.get("direct")),           # routage décoché exprès sur une machine interne
        "subnets": [s for s in (data.get("subnets") or []) if isinstance(s, str)][:50],
        "map": data.get("map") if isinstance(data.get("map"), dict) else {},
    }


def update_meta(ws, change) -> dict:
    """`change(meta)` rend les clés à remplacer."""
    return filecache.update_json(_path(ws), lambda: load_meta(ws), change)


def set_active(ws, jobs, job_id: str) -> dict:
    """Choisit le tunnel par lequel sortent les outils."""
    job_id = str(job_id or "")
    view = tunnels(ws, jobs)
    if job_id and job_id not in {t["id"] for t in view["tunnels"]}:
        raise ValueError("Tunnel inconnu")
    update_meta(ws, lambda _: {"active": job_id})
    return tunnels(ws, jobs)


def set_route_tools(ws, jobs, on: bool) -> dict:
    """Active (ou coupe) le routage des autres outils à travers le tunnel."""
    update_meta(ws, lambda _: {"route_tools": bool(on), "direct": not on})
    return tunnels(ws, jobs)


def set_socks_port(ws, jobs, job_id: str, port: int) -> dict:
    """Port SOCKS d'un tunnel quand il n'est pas lisible dans la commande (chisel côté cible)."""
    port = int(port)
    if not 0 < port < 65536:
        raise ValueError("Port invalide")
    update_meta(ws, lambda meta: {"ports": {**meta["ports"], str(job_id): port}})
    return tunnels(ws, jobs)


def set_subnets(ws, jobs, subnets: list[str]) -> dict:
    """Sous-réseaux internes routés par le tunnel (affichés, et proposés aux scans)."""
    clean: list[str] = []
    for s in subnets or []:
        net = parse_net(s)
        if net and str(net) not in clean:
            clean.append(str(net))
    update_meta(ws, lambda _: {"subnets": clean[:50]})
    return tunnels(ws, jobs)


# ── Router les autres outils ──────────────────────────────────────────────────

def proxychains_conf(ws, host: str, port: int) -> Path:
    """Écrit la conf proxychains du workspace (jamais le /etc/proxychains.conf de la machine)."""
    port = int(port)
    if not 0 < port < 65536:
        raise ValueError("Port SOCKS invalide")
    ipaddress.ip_address(host)              # refuse tout ce qui n'est pas une IP
    path = ws.dir / "proxychains.conf"
    path.write_text(
        "# Écrit par ChocoScan : tunnel du workspace, ne pas modifier à la main.\n"
        "strict_chain\nproxy_dns\nremote_dns_subnet 224\n"
        "tcp_read_time_out 15000\ntcp_connect_time_out 8000\n"
        f"[ProxyList]\nsocks5 {host} {port}\n",
        encoding="utf-8")
    return path


def proxychains_binary(which=None) -> str:
    """Nom du binaire proxychains présent sur la machine (proxychains4 d'abord)."""
    import shutil
    which = which or shutil.which
    for name in ("proxychains4", "proxychains"):
        if which(name):
            return name
    return ""


def scan_warnings(argv: list[str]) -> list[str]:
    """Avertissements quand une commande ne peut pas passer par un SOCKS telle quelle."""
    args = [str(a) for a in argv]
    out = []
    bad = [a for a in args if a in RAW_SCAN_ARGS]
    if bad:
        out.append("Un proxy SOCKS ne transporte que des connexions TCP : "
                   f"{', '.join(bad)} ne passera pas. ChocoScan scanne en -sT -Pn à travers le tunnel.")
    if "-sU" in args:
        out.append("L'UDP ne traverse pas un SOCKS : lance ce scan depuis la machine compromise.")
    return out


def fix_nmap_args(argv: list[str]) -> list[str]:
    """Remplace les scans en paquets bruts par un scan de connexion (le seul qui passe)."""
    args = [str(a) for a in argv]
    if not args or "nmap" not in Path(args[0]).name:
        return args
    out = [a for a in args if a not in RAW_SCAN_ARGS]
    if "-sT" not in out:
        out.insert(1, "-sT")
    if "-Pn" not in out:
        out.insert(1, "-Pn")              # le ping ICMP ne passe pas non plus
    return out


def through_tunnel(ws, argv: list[str], socks: dict | None, *, kind: str = "socks",
                   which=None) -> tuple[list[str], list[str]]:
    """Commande à lancer pour sortir par le tunnel, et les avertissements à montrer.

    - tunnel SOCKS : préfixe `proxychains4 -q -f <conf du workspace>` et corrige les
      scans en paquets bruts ;
    - tunnel TUN (ligolo, sshuttle) : rien à préfixer, les routes font le travail ;
    - pas de tunnel, ou proxychains absent : la commande est renvoyée telle quelle avec
      un avertissement, jamais silencieusement non routée.
    """
    args = [str(a) for a in (argv or [])]
    if not args:
        return args, []
    if kind == "tun":
        return args, []
    if not socks:
        return args, ["Aucun tunnel SOCKS debout : la commande part en direct."]
    binary = proxychains_binary(which)
    if not binary:
        return args, ["proxychains n'est pas installé : impossible de router cette commande "
                      "(apt install proxychains4). La commande part en direct."]
    warnings = scan_warnings(args)
    conf = proxychains_conf(ws, socks.get("host", "127.0.0.1"), socks.get("port", DEFAULT_SOCKS_PORT))
    return [binary, "-q", "-f", str(conf), *fix_nmap_args(args)], warnings


# ── Carte du réseau interne vu du point compromis ─────────────────────────────

def network_commands(os_name: str = "linux") -> list[dict]:
    """Commandes de **lecture** à envoyer dans le shell pour cartographier l'interne.

    Leur sortie se recolle dans `parse_network` (ou se lit directement dans la console).
    """
    if str(os_name).lower().startswith("win"):
        return [
            {"label": "Interfaces et routes",
             "cmd": "ipconfig /all & route print",
             "why": "Adresses, masques, passerelles : les sous-réseaux que voit la machine."},
            {"label": "Voisins (ARP)",
             "cmd": "arp -a",
             "why": "Machines avec qui elle a parlé : des hôtes internes vivants, sans scanner."},
            {"label": "Connexions et ports",
             "cmd": "netstat -ano",
             "why": "Services internes écoutés et connexions sortantes (vers quoi elle parle)."},
            {"label": "Serveurs DNS et domaine",
             "cmd": "nslookup . 2>nul & echo --- & net config workstation",
             "why": "Le DNS interne et le domaine : souvent le DC, donc une cible de pivot."},
        ]
    return [
        {"label": "Interfaces et routes",
         "cmd": "(ip -br a; echo ---; ip route) 2>/dev/null || (ifconfig -a; echo ---; netstat -rn)",
         "why": "Adresses et sous-réseaux vus par la machine : le point de départ du pivot."},
        {"label": "Voisins (ARP)",
         "cmd": "(ip neigh; echo ---; arp -an) 2>/dev/null; cat /proc/net/arp 2>/dev/null",
         "why": "Hôtes internes déjà vivants, découverts sans envoyer un seul paquet de scan."},
        {"label": "Ports en écoute",
         "cmd": "(ss -tulpn || netstat -tulpn) 2>/dev/null | head -n 60",
         "why": "Services que la machine expose en interne (souvent pas visibles du VPN)."},
        {"label": "Suis-je dans un conteneur ?",
         "cmd": "ls -la /.dockerenv 2>/dev/null; grep -qaE 'docker|kubepods|containerd' /proc/1/cgroup && echo '[!] conteneur'; "
                "(ip route | grep default) 2>/dev/null; getent hosts host.docker.internal 2>/dev/null",
         "why": "Dans un conteneur, la passerelle par défaut (souvent 172.17.0.1) EST l'hôte : "
                "la vraie cible, injoignable depuis ton VPN."},
        {"label": "Résolution interne",
         "cmd": "cat /etc/resolv.conf /etc/hosts 2>/dev/null",
         "why": "DNS interne et noms d'hôtes codés en dur : des cibles de plus, avec leur nom."},
        {"label": "Qui parle à qui",
         "cmd": "(ss -tn state established || netstat -tn) 2>/dev/null | head -n 40",
         "why": "Connexions établies : les machines internes avec qui elle travaille (BDD, API)."},
    ]


def search_commands(os_name: str = "linux") -> list[str]:
    """Les lectures de « Rechercher un pivot », une par ligne : cmd.exe et PowerShell les acceptent."""
    if str(os_name).lower().startswith("win"):
        return ["ipconfig /all", "route print", "arp -a", "netstat -ano"]
    return [c["cmd"] for c in network_commands("linux")]


# ── Balayage actif du sous-réseau interne (ping sweep + scan de ports léger) ──

# `network_commands` ne fait que relire ce que la machine sait déjà (ARP, connexions en
# cours) : un conteneur voisin sur le même pont Docker qui n'a jamais parlé à la cible
# n'y apparaît pas. Le balayage ci-dessous ouvre une vraie connexion TCP vers chaque hôte
# du sous-réseau : inutile d'avoir `ping` (souvent absent, ou sans le privilège ICMP requis
# dans un conteneur non privilégié) ni `nmap` (souvent pas installé et pas moyen de le
# télécharger sans accès Internet depuis la cible). Python3 (déjà requis ailleurs dans
# ChocoScan, ex. le dump SQLite) fait le plus gros du travail ; la variante bash en secours
# n'a besoin que de coreutils (xargs, timeout), déjà présents avec bash sur la plupart des
# distributions. Comme les commandes de lecture du reste du module, rien n'est écrit sur la
# cible : chaque hôte ne reçoit que des tentatives de connexion TCP, jamais de paquet brut.
DEFAULT_SWEEP_PORTS = [
    21, 22, 23, 25, 80, 110, 135, 139, 443, 445,                  # admin / fichiers
    1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017,             # bases de données
    2375, 2376, 6443, 10250,                                      # API Docker et Kubernetes : root direct si ouverte
    3000, 3389, 5000, 5900, 5985, 5986, 8000, 8080, 8081, 8443, 9000, 9090,  # web / RDP / WinRM / VNC
]
MAX_SWEEP_HOSTS = 1024        # un /22 : au-delà ce n'est plus un balayage « léger »
MAX_SWEEP_PORTS = 40          # au-delà la commande devient illisible et trop lente par hôte
SWEEP_TIMEOUT = 0.3           # secondes par connexion : large pour un LAN ou un pont docker


def _sweep_ports(ports: list[int] | None) -> list[int]:
    out: list[int] = []
    for p in ports or DEFAULT_SWEEP_PORTS:
        try:
            p = int(p)
        except (TypeError, ValueError):
            continue
        if 0 < p < 65536 and p not in out:
            out.append(p)
    if not out:
        raise ValueError("Aucun port valide")
    return out[:MAX_SWEEP_PORTS]


def sweep_commands(subnet: str, os_name: str = "linux", ports: list[int] | None = None) -> list[dict]:
    """Commandes d'un balayage actif (ping sweep + scan de ports léger), sans outil externe.

    Ouvre une vraie connexion TCP sur chaque port de `ports` pour chaque hôte de `subnet` :
    ça suffit à repérer un voisin vivant, même un conteneur qui n'a encore jamais parlé à la
    cible (donc absent de l'ARP), et ce qu'il écoute — utile pour retrouver d'autres
    conteneurs sur le même pont Docker, ou une API Docker/Kubernetes exposée (root direct).
    `subnet` est limité à 1024 adresses (un /22) : au-delà ce n'est plus un balayage léger et
    ça devient long pour peu de gain ; restreins-le d'après ce que `parse_network` a déjà
    trouvé (passerelle, sous-réseau du pont).
    """
    net = parse_net(subnet)
    if net is None or net.version != 4:
        raise ValueError("Sous-réseau IPv4 invalide (ex : 172.17.0.0/24)")
    if net.num_addresses > MAX_SWEEP_HOSTS:
        raise ValueError(f"Sous-réseau trop grand pour un balayage léger ({net.num_addresses} adresses, "
                          f"{MAX_SWEEP_HOSTS} max) : restreins-le (ex : 172.17.0.0/24).")
    pp = _sweep_ports(ports)
    hosts = [str(ip) for ip in net.hosts()] or [str(net.network_address)]
    port_csv = ",".join(str(p) for p in pp)

    if str(os_name).lower().startswith("win"):
        host_list = ",".join(f"'{ip}'" for ip in hosts)
        cmd = (
            f"foreach ($ip in @({host_list})) {{\n"
            f"  $open = @()\n"
            f"  foreach ($p in {port_csv}) {{\n"
            "    if (Test-NetConnection -ComputerName $ip -Port $p -WarningAction SilentlyContinue "
            "-InformationLevel Quiet) { $open += $p }\n"
            "  }\n"
            "  if ($open.Count -gt 0) { \"UP $ip $($open -join ',')\" }\n"
            "}"
        )
        return [{"label": "Balayage actif (PowerShell)", "cmd": cmd,
                 "why": f"Teste {len(hosts)} hôte(s) x {len(pp)} port(s) par connexion TCP directe, sans nmap. "
                        "Chaque « Test-NetConnection » a son propre coût : sur plus d'une trentaine d'hôtes, "
                        "restreins le sous-réseau (un /28, ou moins) pour que ça reste rapide."}]

    host_list = " ".join(hosts)
    py_cmd = (
        "python3 -c \"\n"
        "import socket\n"
        "from concurrent.futures import ThreadPoolExecutor\n"
        f"hosts = '{host_list}'.split()\n"
        f"ports = [{port_csv}]\n"
        "def probe(ip):\n"
        "    op = []\n"
        "    for p in ports:\n"
        "        try:\n"
        f"            socket.create_connection((ip, p), timeout={SWEEP_TIMEOUT}).close()\n"
        "            op.append(p)\n"
        "        except OSError:\n"
        "            pass\n"
        "    if op:\n"
        "        print('UP', ip, ','.join(map(str, op)))\n"
        "with ThreadPoolExecutor(max_workers=64) as ex:\n"
        "    list(ex.map(probe, hosts))\n"
        "\""
    )
    bash_cmd = (
        f"printf '%s\\n' {host_list} | xargs -P 64 -I{{}} bash -c '\n"
        "  ip=\"{}\"; op=\"\"\n"
        f"  for p in {' '.join(str(p) for p in pp)}; do\n"
        f"    timeout {SWEEP_TIMEOUT} bash -c \"echo >/dev/tcp/$ip/$p\" 2>/dev/null && op=\"$op,$p\"\n"
        "  done\n"
        '  [ -n "$op" ] && echo "UP $ip ${op#,}"\n'
        "'"
    )
    return [
        {"label": "Balayage actif (Python3)", "cmd": py_cmd,
         "why": f"Teste {len(hosts)} hôte(s) x {len(pp)} port(s) par connexion TCP directe, en parallèle : "
                "pas besoin de `ping` (souvent sans privilège ICMP dans un conteneur) ni de nmap. Repère "
                "les conteneurs voisins sur le même pont Docker, même s'ils n'ont encore jamais parlé à cette machine."},
        {"label": "Balayage actif (bash, sans Python)", "cmd": bash_cmd,
         "why": "Même balayage, si python3 n'est pas installé : `/dev/tcp` de bash fait la connexion, "
                "`xargs -P` la parallélise. Nécessite bash, xargs et timeout (coreutils)."},
    ]


_RE_SWEEP_UP = re.compile(r"^UP\s+((?:\d{1,3}\.){3}\d{1,3})\s+([\d,]+)\s*$", re.M)


def parse_sweep(text: str) -> list[dict]:
    """Relit la sortie d'un balayage actif (`sweep_commands`) : hôtes vivants et ports ouverts.

    Ne lève jamais : une ligne illisible est ignorée, comme `parse_network`. Renvoie
    `[{"ip": ..., "ports": [...]}]`, triés par IP, au plus `MAX_ROWS` hôtes.
    """
    text = str(text or "")[:MAX_TEXT]
    found: dict[str, list[int]] = {}
    for ip, ports in _RE_SWEEP_UP.findall(text):
        ip = _valid_ip(ip)
        if not ip:
            continue
        bucket = found.setdefault(ip, [])
        for p in ports.split(","):
            if p.isdigit() and 0 < int(p) <= 65535 and int(p) not in bucket:
                bucket.append(int(p))
        if len(found) >= MAX_ROWS:
            break
    return [{"ip": ip, "ports": sorted(ports)}
            for ip, ports in sorted(found.items(), key=lambda kv: ipaddress.ip_address(kv[0]))]


_IP = r"(?:\d{1,3}\.){3}\d{1,3}"
_SP = r"[^\S\n]"                 # un blanc, sans passer à la ligne suivante
_RE_BRIEF = re.compile(rf"^(\S+){_SP}+\S+{_SP}+((?:{_IP}/\d{{1,2}}{_SP}*)+)", re.M)          # ip -br a
_RE_INET = re.compile(rf"\binet\s+({_IP})(?:/(\d{{1,2}})|\s+netmask\s+({_IP}))", re.I)
_RE_WIN_IP = re.compile(rf"IP(?:v4)?[^:\n]{{0,80}}:\s*({_IP})[^\n]*(?:\r?\n[^\n]*?(?:Mask|masque)[^:\n]*:\s*({_IP}))?", re.I)
_RE_ROUTE = re.compile(rf"^({_IP}/\d{{1,2}}|default)\s+(?:via\s+({_IP})\s+)?dev\s+(\S+)", re.M)
_RE_WIN_ROUTE = re.compile(rf"^{_SP}*({_IP}){_SP}+({_IP}){_SP}+(?:({_IP})|On-link){_SP}+({_IP})", re.M)
_RE_NEIGH = re.compile(rf"^({_IP}){_SP}+dev{_SP}+(\S+)(?:.*?{_SP}lladdr{_SP}+([0-9a-f:]{{17}}))?", re.M | re.I)
_RE_ARP = re.compile(rf"\(?({_IP})\)?\s+at\s+([0-9a-f:]{{17}})", re.I)
_RE_ARP_WIN = re.compile(rf"^{_SP}*({_IP}){_SP}+([0-9a-f]{{2}}(?:-[0-9a-f]{{2}}){{5}}){_SP}+(\w+)", re.M | re.I)
_RE_SS_LISTEN = re.compile(r"^(tcp|udp)\s+\S*LISTEN\S*\s+\S+\s+\S+\s+(\S+):(\d{1,5})", re.M | re.I)
_RE_NETSTAT_LISTEN = re.compile(r"^(tcp|udp)\S*\s+\d+\s+\d+\s+(\S+):(\d{1,5})\s+\S+\s+(?:LISTEN|LISTENING)", re.M | re.I)
_RE_NETSTAT_WIN_LISTEN = re.compile(rf"^{_SP}*(tcp|udp){_SP}+(\S+):(\d{{1,5}}){_SP}+\S+{_SP}+LISTENING\b", re.M | re.I)
_RE_ESTAB = re.compile(rf"({_IP}):(\d{{1,5}})\s+({_IP}):(\d{{1,5}})")
_RE_DNS = re.compile(rf"^{_SP}*nameserver{_SP}+({_IP})", re.M)
_RE_HOSTS = re.compile(rf"^{_SP}*({_IP}){_SP}+([^\s#][^\n#]*)", re.M)
# Nom d'hôte plausible, et de quoi écarter les lignes d'ARP / netstat / routes, qui ont
# elles aussi la forme « IP  quelque chose » sans être des entrées de /etc/hosts.
_HOSTNAME = re.compile(r"(?=.*[A-Za-z])[A-Za-z0-9][A-Za-z0-9.\-]{2,253}")
_NOT_HOSTS_LINE = re.compile(
    r"\bdev\b|lladdr|\bether\b|\bat\s+[0-9a-f:]{17}|LISTEN|ESTAB|TIME_WAIT|On-link|"
    r"\b(?:tcp|udp)\d?\b|[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}", re.I)
_HOST_STOP = frozenset({
    "dev", "lladdr", "ether", "reachable", "stale", "delay", "probe", "permanent", "router",
    "scope", "link", "proto", "kernel", "src", "via", "metric", "default", "dynamic", "static",
    "tcp", "udp", "listen", "listening", "established", "mask", "address", "interface", "type",
})
_DEAD_NEIGH = re.compile(r"\b(FAILED|INCOMPLETE)\b", re.I)
# De vraies sorties, pas le mot « docker » : un hôte qui a Docker (docker0) ou l'écho de la commande ne comptent pas
_CONTAINER = re.compile(r"^\[!\]\s*conteneur|^-\S{9}.*\s/\.dockerenv\s*$|^\d+:[^:\n]*:/(?:docker|kubepods)\b", re.M)


def _valid_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(str(ip or "").strip()))
    except ValueError:
        return ""


def parse_net(text: str):
    """`ipaddress.IPv4Network` d'un « 172.17.0.0/16 » ou « 172.17.0.5/16 », sinon None."""
    try:
        return ipaddress.ip_network(str(text or "").strip(), strict=False)
    except (ValueError, TypeError):
        return None


def _net_of(ip: str, prefix) -> str:
    try:
        return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    except (ValueError, TypeError):
        return ""


def _mask_bits(mask: str) -> int | None:
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except (ValueError, TypeError):
        return None


def classify_subnet(net: str, reachable: list[str] | None = None) -> dict:
    """Dit si un sous-réseau est déjà joignable depuis ta machine, et à quoi il ressemble."""
    n = parse_net(net)
    if n is None:
        return {"subnet": str(net), "kind": "inconnu", "note": "", "pivot": False}
    known = [parse_net(x) for x in (reachable or [])]
    direct = any(k is not None and k.version == n.version and (n.subnet_of(k) or k.subnet_of(n)) for k in known if k)
    docker = n.version == 4 and n.network_address in ipaddress.ip_network("172.16.0.0/12") and n.prefixlen <= 16
    if n.network_address.is_loopback:
        kind, note = "local", "La machine elle-même."
    elif docker:
        kind, note = "conteneur", ("Plage Docker : la passerelle de ce réseau (souvent .1) est l'hôte "
                                   "du conteneur, donc une cible à part entière.")
    elif n.network_address.is_private:
        kind, note = "interne", "Réseau privé vu depuis la cible."
    else:
        kind, note = "public", "Adresses publiques."
    return {"subnet": str(n), "kind": kind, "note": note,
            "reachable": direct, "pivot": not direct and kind in ("interne", "conteneur")}


def parse_network(text: str, reachable: list[str] | None = None) -> dict:
    """Relit la sortie des commandes de `network_commands` et en tire la carte interne.

    Renvoie `{interfaces, subnets, neighbors, listening, established, dns, hosts,
    container, gateways, targets, summary}`. Ne lève jamais : une ligne illisible est
    ignorée. `reachable` : les réseaux déjà joignables depuis ta machine (tes propres
    interfaces), pour dire ce qui a besoin d'un pivot.
    """
    text = str(text or "")[:MAX_TEXT]
    ifaces: dict[str, dict] = {}
    subnets: list[str] = []
    gateways: list[dict] = []

    def add_subnet(net: str) -> None:
        if net and net not in subnets and not net.startswith("127."):
            subnets.append(net)

    # ip -br a : « eth0  UP  172.17.0.2/16 »
    for iface, addrs in _RE_BRIEF.findall(text):
        if iface.lower() in ("state", "lo"):
            continue
        for addr in re.findall(rf"{_IP}/\d{{1,2}}", addrs):
            ip, _, pref = addr.partition("/")
            ip = _valid_ip(ip)
            if not ip:
                continue
            ifaces.setdefault(iface, {"iface": iface, "ips": []})
            ifaces[iface]["ips"].append(ip)
            add_subnet(_net_of(ip, pref))

    # ifconfig / ip addr complet
    for ip, pref, mask in _RE_INET.findall(text):
        ip = _valid_ip(ip)
        bits = int(pref) if pref else _mask_bits(mask) if mask else None
        if ip and bits is not None:
            add_subnet(_net_of(ip, bits))

    # ipconfig (Windows)
    for ip, mask in _RE_WIN_IP.findall(text):
        ip = _valid_ip(ip)
        bits = _mask_bits(mask) if mask else 24
        if ip and bits is not None:
            add_subnet(_net_of(ip, bits))

    # Routes : « default via 172.17.0.1 dev eth0 », « 10.0.0.0/8 via … »
    for dest, via, iface in _RE_ROUTE.findall(text):
        if dest != "default":
            add_subnet(str(parse_net(dest) or ""))
        via_ok = _valid_ip(via) if via else ""
        if via_ok:
            gateways.append({"ip": via_ok, "iface": iface, "default": dest == "default"})
    for dest, mask, via, _iface in _RE_WIN_ROUTE.findall(text):
        bits = _mask_bits(mask)
        dest_ok = _valid_ip(dest)
        via_ok = _valid_ip(via) if via else ""
        if bits is not None and dest_ok and dest_ok != "0.0.0.0":
            add_subnet(_net_of(dest_ok, bits))
        elif dest_ok == "0.0.0.0" and via_ok:
            gateways.append({"ip": via_ok, "iface": "", "default": True})

    # Voisins ARP : des hôtes internes vivants, sans scanner
    neighbors: dict[str, dict] = {}
    # Une entrée FAILED / INCOMPLETE n'est pas une machine vivante : l'ARP a échoué.
    live_lines = "\n".join(l for l in text.splitlines() if not _DEAD_NEIGH.search(l))
    for ip, iface, mac in _RE_NEIGH.findall(live_lines):
        ip = _valid_ip(ip)
        if ip:
            neighbors[ip] = {"ip": ip, "iface": iface, "mac": (mac or "").lower(), "source": "arp"}
    for ip, mac in _RE_ARP.findall(text):
        ip = _valid_ip(ip)
        if ip:
            neighbors.setdefault(ip, {"ip": ip, "iface": "", "mac": mac.lower(), "source": "arp"})
    for ip, mac, _kind in _RE_ARP_WIN.findall(text):
        ip = _valid_ip(ip)
        if ip:
            neighbors.setdefault(ip, {"ip": ip, "iface": "", "mac": mac.lower().replace("-", ":"), "source": "arp"})

    # Ports en écoute sur la machine compromise (souvent invisibles du VPN)
    listening: list[dict] = []
    seen_listen: set[tuple[str, int]] = set()
    for proto, addr, port in _RE_SS_LISTEN.findall(text) + _RE_NETSTAT_LISTEN.findall(text) + _RE_NETSTAT_WIN_LISTEN.findall(text):
        if not port.isdigit() or not (0 < int(port) <= 65535):
            continue
        key = (addr.strip("[]"), int(port))
        if key in seen_listen:
            continue
        seen_listen.add(key)
        listening.append({"proto": proto.lower(), "address": key[0], "port": key[1],
                          "local_only": key[0].startswith("127.") or key[0] == "::1"})

    # Connexions établies : avec qui la machine travaille (BDD, API internes)
    established: list[dict] = []
    for line in text.splitlines():
        if re.search(r"\bLISTEN(?:ING)?\b", line, re.I):
            continue
        for lip, lport, rip, rport in _RE_ESTAB.findall(line):
            lip_ok, rip_ok = _valid_ip(lip), _valid_ip(rip)
            if not lip_ok or not rip_ok or rip_ok.startswith("127.") or rip_ok in ("0.0.0.0", "::"):
                continue
            if not (0 < int(rport) <= 65535) or len(established) >= MAX_ROWS:
                continue
            established.append({"local": f"{lip_ok}:{lport}", "remote": rip_ok, "port": int(rport)})
            neighbors.setdefault(rip_ok, {"ip": rip_ok, "iface": "", "mac": "", "source": "connexion"})

    dns = list(dict.fromkeys(ip for ip in (_valid_ip(x) for x in _RE_DNS.findall(text)) if ip))
    # /etc/hosts : « 10.0.0.5  db.interne.lan ». On exige de vrais noms d'hôte, sinon une
    # ligne d'ARP ou de netstat passerait pour une entrée de hosts.
    hosts = []
    host_lines = "\n".join(l for l in text.splitlines() if not _NOT_HOSTS_LINE.search(l))
    for ip, names in _RE_HOSTS.findall(host_lines):
        ip = _valid_ip(ip)
        found = [n for n in names.split() if _HOSTNAME.fullmatch(n) and n.lower() not in _HOST_STOP]
        if ip and found and not ip.startswith("127.") and ip not in [h["ip"] for h in hosts]:
            hosts.append({"ip": ip, "names": found})
    hosts = hosts[:MAX_ROWS]
    container = bool(_CONTAINER.search(text))

    classified = [classify_subnet(s, reachable) for s in subnets[:MAX_ROWS]]

    # Cibles : ce qui mérite un scan à travers le tunnel, la passerelle du conteneur d'abord
    targets: list[dict] = []
    gw_ips = {g["ip"] for g in gateways}
    for g in gateways:
        if g["default"] and g["ip"] not in (t["ip"] for t in targets):
            cls = classify_subnet(_net_of(g["ip"], 24), reachable)
            targets.append({"ip": g["ip"], "why": "Passerelle par défaut"
                            + (" : l'hôte du conteneur, la vraie machine derrière ce shell"
                               if container else " du réseau interne"),
                            "priority": 0 if container else 1, "reachable": cls.get("reachable", False)})
    for n in sorted(neighbors.values(), key=lambda x: ipaddress.ip_address(x["ip"])):
        if n["ip"] in (t["ip"] for t in targets):
            continue
        targets.append({"ip": n["ip"],
                        "why": ("Voisin ARP (machine vivante)" if n["source"] == "arp"
                                else "Connexion établie depuis la cible"),
                        "priority": 2 if n["ip"] in gw_ips else 3,
                        "reachable": any(classify_subnet(_net_of(n["ip"], 24), reachable).get("reachable")
                                         for _ in (0,))})
    for h in hosts:
        if h["ip"] not in (t["ip"] for t in targets):
            targets.append({"ip": h["ip"], "why": f"Nom codé en dur : {', '.join(h['names'][:3])}",
                            "priority": 4, "reachable": False})
    targets.sort(key=lambda t: (t["priority"], ipaddress.ip_address(t["ip"])))

    pivot_nets = [c["subnet"] for c in classified if c["pivot"]]
    summary = ", ".join(filter(None, [
        f"{len(classified)} sous-réseau(x)" if classified else "",
        f"{len(pivot_nets)} à atteindre par pivot" if pivot_nets else "",
        f"{len(neighbors)} hôte(s) interne(s)" if neighbors else "",
        f"{len(listening)} port(s) en écoute" if listening else "",
        "conteneur détecté" if container else "",
    ])) or "rien de reconnu dans cette sortie"

    return {
        "interfaces": list(ifaces.values()),
        "subnets": classified,
        "gateways": gateways,
        "neighbors": list(neighbors.values())[:MAX_ROWS],
        "listening": listening[:MAX_ROWS],
        "established": established,
        "dns": dns,
        "hosts": hosts,
        "container": container,
        "targets": targets[:MAX_ROWS],
        "pivot_subnets": pivot_nets,
        "summary": summary,
    }


def save_map(ws, data: dict) -> dict:
    """Range la carte dans pivot.json : elle survit au rechargement de la page."""
    update_meta(ws, lambda _: {"map": data})
    return data


def load_map(ws) -> dict:
    return load_meta(ws)["map"]


_EMPTY_MAP = {"interfaces": [], "subnets": [], "gateways": [], "neighbors": [], "listening": [],
              "established": [], "dns": [], "hosts": [], "container": False, "targets": [],
              "pivot_subnets": [], "summary": ""}


def merge_sweep(ws, text: str, reachable: list[str] | None = None) -> dict:
    """Ajoute à la carte du workspace les hôtes trouvés par un balayage actif (`parse_sweep`).

    Se fusionne avec la carte déjà là (passerelles, voisins ARP…) plutôt que de l'écraser, et
    en amorce une vide s'il n'y en avait pas encore : le balayage actif peut se lancer seul,
    sans être passé d'abord par « Analyser ». Un hôte retrouvé par les deux méthodes garde une
    seule entrée, avec le port ouvert en plus.
    """
    hosts = parse_sweep(text)
    data = {**_EMPTY_MAP, **(load_map(ws) or {})}
    targets = {t["ip"]: dict(t) for t in data.get("targets", [])}
    for host in hosts:
        ports = ", ".join(str(p) for p in host["ports"])
        cls = classify_subnet(_net_of(host["ip"], 24), reachable)
        targets[host["ip"]] = {"ip": host["ip"], "why": f"Balayage actif : port(s) {ports} ouvert(s)",
                               "priority": 1, "reachable": cls.get("reachable", False), "source": "sweep"}
    data["targets"] = sorted(targets.values(),
                             key=lambda t: (t.get("priority", 9), ipaddress.ip_address(t["ip"])))[:MAX_ROWS]
    if hosts:
        extra = f"{len(hosts)} hôte(s) trouvé(s) par balayage actif"
        base = data.get("summary") or ""
        data["summary"] = f"{base}, {extra}" if base and base != "rien de reconnu dans cette sortie" else extra
    save_map(ws, data)
    return data
