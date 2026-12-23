"""
Décalage d'horloge avec le contrôleur de domaine.

Kerberos refuse une authentification si l'horloge du poste diffère de plus de 5
minutes de celle du contrôleur de domaine (erreur KRB_AP_ERR_SKEW, très courante
sur les box HTB/AD : VM pas synchronisée en NTP). Plutôt que de changer l'heure
système (droits root, impact sur toute la machine), ChocoScan mesure l'écart une
fois (requête NTP UDP/123 vers le DC, que Windows sert par défaut avec le service
W32Time) et le réinjecte seulement dans les outils AD du workspace via libfaketime
(LD_PRELOAD), sans toucher à l'horloge réelle.
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import time
from pathlib import Path

NTP_EPOCH_DELTA = 2208988800          # secondes entre 1900 (epoch NTP) et 1970 (epoch Unix)
MAX_SKEW_OK = 300                     # 5 minutes : seuil Kerberos par défaut (maxclockskew)
# Kali : libfaketime est fourni par le paquet "faketime", sous des chemins qui varient par archi
LIBFAKETIME_PATHS = (
    "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1",
    "/usr/lib/aarch64-linux-gnu/faketime/libfaketime.so.1",
    "/usr/lib/arm-linux-gnueabihf/faketime/libfaketime.so.1",
    "/usr/lib/faketime/libfaketime.so.1",
    "/usr/lib64/faketime/libfaketime.so.1",
)


def ntp_offset(host: str, port: int = 123, timeout: float = 5.0) -> tuple[float, float]:
    """(écart en secondes, aller-retour) avec un serveur NTP (UDP/123). Lève OSError si ça ne répond pas."""
    packet = b"\x1b" + 47 * b"\0"         # requête client NTPv3 minimale, aucune authentification
    t1 = time.time()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(packet, (host, port))
        resp, _ = s.recvfrom(1024)
    t4 = time.time()
    if len(resp) < 48:
        raise ValueError("réponse NTP trop courte")
    t2_int, t2_frac = struct.unpack("!II", resp[32:40])     # Receive Timestamp (le DC a reçu notre requête)
    t3_int, t3_frac = struct.unpack("!II", resp[40:48])     # Transmit Timestamp (le DC a répondu)
    t2 = (t2_int - NTP_EPOCH_DELTA) + t2_frac / 2 ** 32
    t3 = (t3_int - NTP_EPOCH_DELTA) + t3_frac / 2 ** 32
    offset = ((t2 - t1) + (t3 - t4)) / 2
    rtt = (t4 - t1) - (t3 - t2)
    return offset, rtt


def libfaketime_path() -> str | None:
    """Chemin de la bibliothèque (pas juste le binaire « faketime » : il faut la .so pour LD_PRELOAD)."""
    for p in LIBFAKETIME_PATHS:
        if Path(p).is_file():
            return p
    return None


def _meta_path(ws) -> Path:
    return ws.dir / "clockskew.json"


def load(ws) -> dict:
    try:
        data = json.loads(_meta_path(ws).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    return {"offset": float(data.get("offset") or 0.0), "checked": float(data.get("checked") or 0.0),
            "dc": str(data.get("dc") or "")}


def save(ws, offset: float, dc: str) -> dict:
    ws.dir.mkdir(parents=True, exist_ok=True)
    p = _meta_path(ws)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps({"offset": offset, "checked": time.time(), "dc": dc}), encoding="utf-8")
    tmp.replace(p)
    return load(ws)


def clear(ws) -> dict:
    p = _meta_path(ws)
    if p.exists():
        p.unlink()
    return load(ws)


def faketime_env(ws) -> dict[str, str]:
    """LD_PRELOAD/FAKETIME à injecter dans les outils AD, si un écart notable a été mesuré."""
    meta = load(ws)
    offset = meta["offset"]
    if abs(offset) < 2:                 # rien à corriger : pas la peine de charger libfaketime pour rien
        return {}
    lib = libfaketime_path()
    if not lib:
        return {}
    sign = "+" if offset >= 0 else "-"
    return {"LD_PRELOAD": lib, "FAKETIME": f"{sign}{abs(offset):.0f}s", "FAKETIME_DONT_FAKE_MONOTONIC": "1"}


# ── Outil intégré « chocoscan clock-check » ──────────────────────────────────

MARK = "CHOCOSCAN_CLOCK_OFFSET"


def add_parsers(sub) -> None:
    p = sub.add_parser("clock-check", help="Mesure l'écart d'horloge avec le contrôleur de domaine (NTP, UDP/123)")
    p.add_argument("--dc", required=True, help="IP ou nom du contrôleur de domaine")
    p.add_argument("--port", type=int, default=123, help=argparse.SUPPRESS)   # port NTP (123 en pratique)
    p.add_argument("--dir", required=True, dest="ws_dir", help="dossier du workspace")
    p.set_defaults(func=cmd_clock_check)


def cmd_clock_check(args) -> None:
    from chocoscan.webtools import load_workspace

    ws, _state = load_workspace(args.ws_dir)
    print(f"$ requête NTP (UDP/{args.port}) vers {args.dc}", flush=True)
    try:
        offset, rtt = ntp_offset(args.dc, args.port)
    except (OSError, ValueError) as e:
        sys.exit(f"Pas de réponse NTP de {args.dc} : {e} "
                 "(le service W32Time du DC n'écoute peut-être pas, ou le port 123/UDP est filtré)")
    save(ws, offset, args.dc)
    direction = "en retard" if offset > 0 else "en avance"      # offset = heure du DC - heure locale
    print(f"Horloge locale {direction} de {abs(offset):.1f} s par rapport à {args.dc} "
          f"(aller-retour {rtt * 1000:.0f} ms)", flush=True)
    if abs(offset) > MAX_SKEW_OK:
        print(f"Écart au-delà des {MAX_SKEW_OK // 60} minutes tolérées par Kerberos "
              "(KRB_AP_ERR_SKEW probable sans correction).", flush=True)
        if libfaketime_path():
            print("Correction appliquée : les outils AD de ce workspace tourneront avec l'heure corrigée "
                  "(libfaketime), sans toucher à l'horloge système.", flush=True)
        else:
            print("Installe « faketime » pour que ChocoScan corrige l'heure des outils AD automatiquement "
                  "(sinon : synchronise l'horloge toi-même, ex. `sudo ntpdate -u <dc>`).", flush=True)
    print(f"{MARK}:{offset:.3f}:{args.dc}", flush=True)
