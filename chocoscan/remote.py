"""Suivi des scans depuis un autre appareil (téléphone, tablette) sur le réseau local.

Démarre à la demande un second serveur uvicorn sur 0.0.0.0:<port> partageant
exactement la même application FastAPI (et donc les mêmes jobs, la console
WebSocket en direct et les workspaces) sans redémarrer la session locale.

Une session déjà suivie à distance peut à son tour donner un QR code. Et quand
ChocoScan tourne dans une VM en NAT, seul le PC qui l'héberge peut la joindre :
`windows_relay` donne la commande qui fait passer le téléphone par ce PC.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import re
import secrets
import socket
import subprocess
from pathlib import Path
from typing import Any

# Interfaces virtuelles / conteneurs rarement joignables depuis un téléphone
_SKIP_IFACE_PREFIXES = ("lo", "docker", "br-", "veth", "virbr", "cni", "podman", "kube", "flannel", "cali")
_LAN_IFACE_PREFIXES = ("wlan", "wlp", "wlx", "eth", "enp", "ens", "eno", "en0", "en1")
_PRIV_VPN_PREFIXES = ("tailscale", "wg", "zt")


def _classify_iface(iface: str, ip: str) -> tuple[int, str, str]:
    """Renvoie (priorité, kind, libellé lisible) pour trier les IP utiles au téléphone."""
    addr = ipaddress.ip_address(ip)
    low = iface.lower()
    if low.startswith(_PRIV_VPN_PREFIXES) or addr in ipaddress.ip_network("100.64.0.0/10"):
        return (1, "vpn", f"VPN privé ({iface})")
    if low.startswith("tun") or low.startswith("tap"):
        return (3, "lab", f"VPN lab ({iface})")
    if low.startswith(_LAN_IFACE_PREFIXES) or addr.is_private:
        return (0, "lan", f"Réseau local ({iface})")
    return (2, "other", f"Réseau ({iface})")


def detect_lan_ips() -> list[dict[str, str]]:
    """Détecte les IPv4 joignables sur le réseau local / VPN privé (LAN en priorité)."""
    candidates: list[tuple[int, dict[str, str]]] = []
    seen: set[str] = set()

    try:
        out = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"],
            capture_output=True, text=True, timeout=2, encoding="utf-8", errors="replace",
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        out = ""

    for iface, ip in re.findall(r"^\d+:\s+(\S+)\s+inet\s+([\d.]+)", out, re.M):
        if ip in seen or iface.lower().startswith(_SKIP_IFACE_PREFIXES):
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_link_local or addr.is_unspecified:
            continue
        seen.add(ip)
        prio, kind, label = _classify_iface(iface, ip)
        candidates.append((prio, {"ip": ip, "iface": iface, "kind": kind, "label": label}))

    if not candidates:
        # Repli portable (macOS / Windows / sans commande `ip`) : aucun paquet envoyé
        for probe in (("10.255.255.255", 1), ("8.8.8.8", 80)):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.connect(probe)
                    ip = s.getsockname()[0]
                addr = ipaddress.ip_address(ip)
                if not addr.is_loopback and not addr.is_link_local and ip not in seen:
                    seen.add(ip)
                    candidates.append((0, {"ip": ip, "iface": "default", "kind": "lan", "label": "Réseau local"}))
                    break
            except OSError:
                continue

    candidates.sort(key=lambda item: (item[0], item[1]["iface"], item[1]["ip"]))
    return [item[1] for item in candidates]


# ── Machine virtuelle en NAT ─────────────────────────────────────────────────

# La passerelle d'un NAT est jouée par l'hyperviseur : son adresse MAC le trahit. En mode pont, la
# passerelle est la vraie box, et le téléphone peut joindre la VM.
_NAT_MACS = (("00:50:56:", "VMware"), ("00:15:5d:", "Hyper-V ou WSL"),
             ("52:54:00:12:35:", "VirtualBox"), ("52:55:0a:00:02:", "VirtualBox"))
_PROC = Path("/proc/net")
_VENDOR = Path("/sys/class/dmi/id/sys_vendor")


def nat_hypervisor() -> str:
    """Nom de l'hyperviseur si cette machine est une VM derrière son NAT, sinon une chaîne vide."""
    try:
        routes = [line.split() for line in (_PROC / "route").read_text().splitlines()[1:]]
        raw = next(r[2] for r in routes if len(r) > 7 and r[1] == r[7] == "00000000" and r[2] != "00000000")
        gateway = ".".join(str(b) for b in reversed(bytes.fromhex(raw)))
        arp = [line.split() for line in (_PROC / "arp").read_text().splitlines()[1:]]
    except (OSError, ValueError, StopIteration):
        return ""
    mac = next((a[3].lower() for a in arp if len(a) > 3 and a[0] == gateway), "")
    for prefix, name in _NAT_MACS:
        if mac.startswith(prefix):
            return name
    if gateway == "10.0.2.2":
        return "VirtualBox"
    if mac in ("", "00:00:00:00:00:00") and gateway.endswith(".2"):       # pas encore vue : le .2 de VMware
        try:
            return "VMware" if "vmware" in _VENDOR.read_text().lower() else ""
        except OSError:
            return ""
    return ""


ORIGIN_RE = re.compile(r"(https?)://([A-Za-z0-9][A-Za-z0-9.-]{0,120})(?::(\d{1,5}))?")

# L'adresse du PC sur le réseau de la maison : la carte active qui a une passerelle (pas celles des VM)
_PS_LAN_IP = ("$ip=@((Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | "
              "Sort-Object { $_.NetIPv4Interface.InterfaceMetric } | Select-Object -First 1).IPv4Address.IPAddress)[0]")


def _elevated(command: str) -> str:
    """Lance `command` dans un PowerShell administrateur : Windows demande une confirmation."""
    return f'Start-Process powershell -Verb RunAs -Wait -ErrorAction Stop -ArgumentList "-NoProfile -Command {command}"'


def windows_relay(host: str, port: int, fragment: str) -> str:
    """
    Commande PowerShell à coller sur le PC qui voit la VM : ce qui arrive sur son adresse du réseau
    local part vers `host`, le pare-feu laisse passer ce port pour ce réseau seulement, et la page
    s'ouvre à la nouvelle adresse, celle que le téléphone peut joindre.
    """
    relay = (f"netsh interface portproxy add v4tov4 listenaddress=$ip listenport={port} connectaddress={host} connectport={port}; "
             "Remove-NetFirewallRule -DisplayName ChocoScan -ErrorAction SilentlyContinue; "
             "New-NetFirewallRule -DisplayName ChocoScan -Direction Inbound -Action Allow -Protocol TCP "
             f"-LocalPort {port} -RemoteAddress LocalSubnet")
    return (f"{_PS_LAN_IP}; if ($ip) {{ try {{ {_elevated(relay)}; "
            f"Start-Process \"http://${{ip}}:{port}/#{fragment}&qr\" }} catch {{ \"Relais annulé : $_\" }} }} "
            "else { 'Aucun réseau trouvé sur ce PC' }")


def windows_unrelay(port: int) -> str:
    """Retire le relais et la règle de pare-feu."""
    return (f"{_PS_LAN_IP}; " + _elevated(
        f"netsh interface portproxy delete v4tov4 listenaddress=$ip listenport={port}; Remove-NetFirewallRule -DisplayName ChocoScan"))


def _fragment(token: str, workspace: str) -> str:
    return f"t={token}" + (f"&ws={workspace}" if workspace else "")


def share(origin: str, token: str, workspace: str = "") -> dict:
    """QR code et relais Windows pour une adresse choisie (celle de la page ouverte, le plus souvent)."""
    m = ORIGIN_RE.fullmatch(origin.strip().rstrip("/"))
    port = int(m.group(3) or (443 if m.group(1) == "https" else 80)) if m else 0
    if not 1 <= port <= 65535:
        raise ValueError("Adresse invalide (exemple : 192.168.1.20:8001)")
    fragment = _fragment(token, workspace)
    url = f"{m.group(0)}/#{fragment}"
    return {"url": url, "qr_svg": qr_svg(url), "relay": windows_relay(m.group(2), port, fragment),
            "unrelay": windows_unrelay(port)}


def find_free_port(preferred: int = 8001, host: str = "0.0.0.0") -> int:
    """Renvoie le premier port TCP libre à partir de `preferred`."""
    start = max(1024, min(65000, int(preferred)))
    for port in range(start, min(65535, start + 50)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((host, port))
                return port
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


# ── Générateur QR Code pur Python (ISO/IEC 18004, mode Byte, niveau L, v1-v10) ──
# Permet de scanner directement l'URL avec son téléphone sans dépendance externe.

_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]

# (version): (total_codewords, ecc_per_block, num_blocks_g1, data_per_block_g1, num_blocks_g2, data_per_block_g2, align_pos)
# Niveau de correction L (7 %) — largement suffisant à l'écran, matrice compacte.
_QR_SPEC: dict[int, tuple[int, int, int, int, int, int, tuple[int, ...]]] = {
    1:  (26,  7,  1, 19, 0, 0,  ()),
    2:  (44,  10, 1, 34, 0, 0,  (6, 18)),
    3:  (70,  15, 1, 55, 0, 0,  (6, 22)),
    4:  (100, 20, 1, 80, 0, 0,  (6, 26)),
    5:  (134, 26, 1, 108, 0, 0, (6, 30)),
    6:  (172, 18, 2, 68, 0, 0,  (6, 34)),
    7:  (196, 20, 2, 78, 0, 0,  (6, 22, 38)),
    8:  (242, 24, 2, 97, 0, 0,  (6, 24, 42)),
    9:  (292, 30, 2, 116, 0, 0, (6, 26, 46)),
    10: (346, 18, 2, 68, 2, 69, (6, 28, 50)),
}


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_encode(data: list[int], n_ecc: int) -> list[int]:
    gen = [1]
    for i in range(n_ecc):
        nxt = [0] * (len(gen) + 1)
        factor = _GF_EXP[i]
        for j, coeff in enumerate(gen):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, factor)
        gen = nxt
    rem = list(data) + [0] * n_ecc
    for i in range(len(data)):
        coef = rem[i]
        if coef != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], coef)
    return rem[len(data):]


def _bch_format(data5: int) -> int:
    d = data5 << 10
    g = 0b10100110111
    for i in range(14, 9, -1):
        if d & (1 << i):
            d ^= g << (i - 10)
    return ((data5 << 10) | d) ^ 0b101010000010010


def _bch_version(ver: int) -> int:
    d = ver << 12
    g = 0b1111100100101
    for i in range(17, 11, -1):
        if d & (1 << i):
            d ^= g << (i - 12)
    return (ver << 12) | d


def qr_matrix(text: str) -> list[list[bool]]:
    """Construit la matrice booléenne (True = module sombre) d'un QR Code ISO 18004."""
    payload = text.encode("utf-8")
    n_bytes = len(payload)

    ver = None
    for v, (_, _, b1, d1, b2, d2, _) in _QR_SPEC.items():
        cap_bytes = b1 * d1 + b2 * d2
        header_bits = 4 + (8 if v <= 9 else 16)
        if header_bits + n_bytes * 8 <= cap_bytes * 8:
            ver = v
            break
    if ver is None:
        raise ValueError("Texte trop long pour le QR Code intégré")

    _, ecc_len, b1, d1, b2, d2, align = _QR_SPEC[ver]
    total_data = b1 * d1 + b2 * d2

    # Encodage flux binaire : indicateur mode Byte (0100), longueur, octets, terminateur et padding
    bits: list[int] = []

    def push_bits(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push_bits(0b0100, 4)
    push_bits(n_bytes, 8 if ver <= 9 else 16)
    for byte in payload:
        push_bits(byte, 8)
    push_bits(0, min(4, total_data * 8 - len(bits)))
    while len(bits) % 8:
        bits.append(0)

    data_cw = [
        int("".join(str(b) for b in bits[i:i + 8]), 2)
        for i in range(0, len(bits), 8)
    ]
    pad_seq = (0xEC, 0x11)
    idx = 0
    while len(data_cw) < total_data:
        data_cw.append(pad_seq[idx & 1])
        idx += 1

    # Découpage en blocs + Reed-Solomon + entrelacement
    blocks: list[list[int]] = []
    eccs: list[list[int]] = []
    pos = 0
    for count, size in ((b1, d1), (b2, d2)):
        for _ in range(count):
            blk = data_cw[pos:pos + size]
            pos += size
            blocks.append(blk)
            eccs.append(_rs_encode(blk, ecc_len))

    codewords: list[int] = []
    max_data = max(len(b) for b in blocks)
    for i in range(max_data):
        for blk in blocks:
            if i < len(blk):
                codewords.append(blk[i])
    for i in range(ecc_len):
        for ec in eccs:
            codewords.append(ec[i])

    # Placement des motifs fonctionnels
    dim = 17 + 4 * ver
    grid: list[list[bool | None]] = [[None] * dim for _ in range(dim)]
    reserved = [[False] * dim for _ in range(dim)]

    def set_fn(r: int, c: int, dark: bool) -> None:
        if 0 <= r < dim and 0 <= c < dim:
            grid[r][c] = dark
            reserved[r][c] = True

    def place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                if 0 <= dr <= 6 and 0 <= dc <= 6:
                    dark = (
                        dr in (0, 6) or dc in (0, 6)
                        or (2 <= dr <= 4 and 2 <= dc <= 4)
                    )
                else:
                    dark = False
                set_fn(top + dr, left + dc, dark)

    place_finder(0, 0)
    place_finder(0, dim - 7)
    place_finder(dim - 7, 0)

    # Motifs d'alignement
    for r0 in align:
        for c0 in align:
            if reserved[r0][c0]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    set_fn(r0 + dr, c0 + dc, dark)

    # Lignes de synchronisation (timing)
    for i in range(8, dim - 8):
        if not reserved[6][i]:
            set_fn(6, i, i % 2 == 0)
        if not reserved[i][6]:
            set_fn(i, 6, i % 2 == 0)

    # Module sombre fixe + réservation des zones de format et version
    set_fn(4 * ver + 9, 8, True)
    for i in range(9):
        if i != 6:
            reserved[8][i] = True
            reserved[i][8] = True
    for i in range(8):
        reserved[8][dim - 1 - i] = True
        reserved[dim - 1 - i][8] = True

    if ver >= 7:
        vbits = _bch_version(ver)
        for i in range(18):
            dark = bool((vbits >> i) & 1)
            r = i // 3
            c = dim - 11 + (i % 3)
            set_fn(r, c, dark)
            set_fn(c, r, dark)

    # Placement des bits de données en zigzag de droite à gauche
    all_bits: list[bool] = []
    for cw in codewords:
        for shift in range(7, -1, -1):
            all_bits.append(bool((cw >> shift) & 1))

    bit_i = 0
    col = dim - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(dim - 1, -1, -1) if upward else range(dim)
        for row in rows:
            for dc in (0, -1):
                c = col + dc
                if not reserved[row][c]:
                    grid[row][c] = all_bits[bit_i] if bit_i < len(all_bits) else False
                    bit_i += 1
        upward = not upward
        col -= 2

    # Choix du meilleur masque (pénalité minimale)
    masks = (
        lambda r, c: (r + c) % 2 == 0,
        lambda r, c: r % 2 == 0,
        lambda r, c: c % 3 == 0,
        lambda r, c: (r + c) % 3 == 0,
        lambda r, c: (r // 2 + c // 3) % 2 == 0,
        lambda r, c: (r * c) % 2 + (r * c) % 3 == 0,
        lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0,
        lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0,
    )

    def apply_mask(mid: int) -> list[list[bool]]:
        fn = masks[mid]
        mat = [
            [bool(grid[r][c]) ^ (fn(r, c) if not reserved[r][c] else False) for c in range(dim)]
            for r in range(dim)
        ]
        # Niveau L -> 2 bits = 01
        fmt = _bch_format((0b01 << 3) | mid)
        coords1 = [
            (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
            (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
        ]
        coords2 = [
            (dim - 1, 8), (dim - 2, 8), (dim - 3, 8), (dim - 4, 8),
            (dim - 5, 8), (dim - 6, 8), (dim - 7, 8),
            (8, dim - 8), (8, dim - 7), (8, dim - 6), (8, dim - 5),
            (8, dim - 4), (8, dim - 3), (8, dim - 2), (8, dim - 1),
        ]
        for i in range(15):
            dark = bool((fmt >> (14 - i)) & 1)
            r1, c1 = coords1[i]
            r2, c2 = coords2[i]
            mat[r1][c1] = dark
            mat[r2][c2] = dark
        return mat

    def penalty(mat: list[list[bool]]) -> int:
        score = 0
        # Règle 1 : suites horizontales et verticales de 5+ modules identiques
        for line in mat + [[mat[r][c] for r in range(dim)] for c in range(dim)]:
            run = 1
            for i in range(1, dim):
                if line[i] == line[i - 1]:
                    run += 1
                else:
                    if run >= 5:
                        score += 3 + (run - 5)
                    run = 1
            if run >= 5:
                score += 3 + (run - 5)
        # Règle 2 : blocs 2x2 identiques
        for r in range(dim - 1):
            for c in range(dim - 1):
                v = mat[r][c]
                if v == mat[r][c + 1] == mat[r + 1][c] == mat[r + 1][c + 1]:
                    score += 3
        # Règle 4 : équilibre clair/sombre
        dark_count = sum(cell for row in mat for cell in row)
        pct = dark_count * 100 / (dim * dim)
        score += int(abs(pct - 50) // 5) * 10
        return score

    best_mat = min((apply_mask(m) for m in range(8)), key=penalty)
    return best_mat


def qr_svg(text: str, quiet: int = 3) -> str:
    """Renvoie un SVG autonome du QR Code (fond blanc, modules noirs, scannable partout)."""
    mat = qr_matrix(text)
    dim = len(mat)
    size = dim + 2 * quiet
    paths: list[str] = []
    for r, row in enumerate(mat):
        c = 0
        while c < dim:
            if row[c]:
                start = c
                while c < dim and row[c]:
                    c += 1
                paths.append(f"M{start + quiet},{r + quiet}h{c - start}v1h-{c - start}z")
            else:
                c += 1
    d = "".join(paths)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" '
        f'shape-rendering="crispEdges" role="img" aria-label="QR code d\'accès distant">'
        f'<rect width="{size}" height="{size}" fill="#ffffff"/>'
        f'<path d="{d}" fill="#0b0e14"/></svg>'
    )


def same_token(candidate: str, token: str) -> bool:
    """Comparaison à temps constant, en octets : sur du texte, compare_digest lève une erreur au premier accent."""
    return secrets.compare_digest(candidate.encode("utf-8", "surrogatepass"), token.encode("utf-8"))


class RemoteFollower:
    """Pilote un accès réseau local temporaire (0.0.0.0) dans le même processus ChocoScan."""

    def __init__(self, main_host: str = "127.0.0.1", main_port: int = 8000, main_token: str = ""):
        self.main_host = main_host
        self.main_port = int(main_port)
        self.main_token = main_token
        self.already_exposed = main_host in ("0.0.0.0", "::")
        self.active = self.already_exposed
        self.host = "0.0.0.0"
        self.port: int | None = self.main_port if self.already_exposed else None
        self.token: str | None = None
        self.read_only = False
        self._server: Any = None
        self._task: asyncio.Task | None = None
        self._lock = asyncio.Lock()

    def _sync_alive(self) -> None:
        if not self.already_exposed and self.active and (self._task is None or self._task.done()):
            self.active = False
            self.token = None
            self.read_only = False
            self.port = None
            self._server = None
            self._task = None

    def is_remote_token(self, candidate: str) -> bool:
        self._sync_alive()
        return bool(self.active and self.token and candidate and same_token(candidate, self.token))

    def shared_token(self) -> str:
        """Jeton à donner à un autre appareil. Vide tant que l'accès réseau est coupé."""
        self._sync_alive()
        if self.already_exposed:
            return self.token or self.main_token
        return (self.token or "") if self.active else ""

    async def start(self, app: Any, *, port: int | None = None, read_only: bool = False) -> dict:
        async with self._lock:
            self.read_only = bool(read_only)
            if self.already_exposed:
                self.active = True
                self.port = self.main_port
                if self.read_only and not self.token:
                    self.token = secrets.token_urlsafe(24)
                return self.status()

            if self.active and self._task and not self._task.done():
                return self.status()

            import uvicorn

            target_port = int(port) if port else find_free_port(self.main_port + 1, self.host)
            cfg = uvicorn.Config(
                app,
                host=self.host,
                port=target_port,
                lifespan="off",
                log_level="warning",
            )
            server = uvicorn.Server(cfg)
            # Ctrl+C reste à la fenêtre principale : sans cela ce second serveur prendrait les signaux
            server.install_signal_handlers = lambda: None            # anciennes versions d'uvicorn
            server.capture_signals = contextlib.nullcontext          # versions récentes
            task = asyncio.create_task(server.serve())

            # Attend que le socket soit réellement en écoute (ou que le démarrage échoue)
            for _ in range(150):
                if server.started:
                    break
                if task.done():
                    exc = task.exception() if not task.cancelled() else None
                    raise RuntimeError(f"Impossible d'ouvrir le port {target_port} : {exc or 'arrêt immédiat'}")
                await asyncio.sleep(0.02)

            if not server.started:
                server.should_exit = True
                task.cancel()
                raise RuntimeError(f"Délai dépassé lors de l'ouverture du port {target_port}")

            self._server = server
            self._task = task
            self.port = target_port
            self.token = secrets.token_urlsafe(24)
            self.active = True
            return self.status()

    async def stop(self) -> dict:
        async with self._lock:
            if self.already_exposed:
                return self.status()
            server, task = self._server, self._task
            self._server = None
            self._task = None
            self.token = None
            self.read_only = False
            self.active = False
            self.port = None
            if server is not None:
                server.should_exit = True
            if task is not None and not task.done():
                try:
                    await asyncio.wait_for(task, timeout=3.0)
                except (asyncio.TimeoutError, asyncio.CancelledError):
                    task.cancel()
            return self.status()

    def status(self, workspace: str = "") -> dict:
        """`workspace` : cible à ouvrir sur l'autre appareil."""
        self._sync_alive()
        ips = detect_lan_ips()
        port = self.port if self.port is not None else find_free_port(self.main_port + 1, self.host)
        active_token = self.shared_token()
        urls = []
        if self.active and active_token:
            for item in ips:
                url = f"http://{item['ip']}:{port}/#{_fragment(active_token, workspace)}"
                urls.append({
                    **item,
                    "url": url,
                    "qr_svg": qr_svg(url),
                })
        return {
            "active": self.active,
            "already_exposed": self.already_exposed,
            "host": self.host,
            "port": port,
            "read_only": self.read_only,
            "command": f"chocoscan gui --host 0.0.0.0 --port {port} --no-browser",
            "nat": nat_hypervisor(),
            "ips": ips,
            "urls": urls,
            "primary_url": urls[0]["url"] if urls else "",
        }
