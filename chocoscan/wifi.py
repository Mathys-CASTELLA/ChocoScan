"""
Wi-Fi : scope des réseaux autorisés, garde-fous et lecture des fichiers d'airodump-ng.

Le scope Wi-Fi est une liste de BSSID (adresse MAC du point d'accès) et/ou d'ESSID
(nom du réseau). Un outil qui vise un réseau ({bssid}, {essid}) est refusé si ce
réseau n'y est pas : on n'attaque que ce que la lettre de mission autorise.
"""

from __future__ import annotations

import csv
import io
import re
from pathlib import Path

MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
MAX_SCOPE = 50
MAX_NETWORKS = 300


def norm_mac(value: str) -> str:
    return value.strip().replace("-", ":").upper()


def is_mac(value: str) -> bool:
    return bool(MAC_RE.match(norm_mac(value)))


def is_unicast(mac: str) -> bool:
    """Adresse d'un appareil précis : ni broadcast (FF:FF:…) ni multicast (bit de poids faible du 1er octet)."""
    return is_mac(mac) and not int(norm_mac(mac)[:2], 16) & 1


def validate_scope_entry(value: str) -> str:
    v = value.strip()
    if is_mac(v):
        mac = norm_mac(v)
        if not is_unicast(mac):
            raise ValueError(f"Scope Wi-Fi : {v} n'est pas l'adresse d'un point d'accès")
        return mac
    if not v or len(v.encode()) > 32 or any(ord(c) < 32 for c in v):
        raise ValueError(f"Scope Wi-Fi : {v!r} n'est ni un BSSID (AA:BB:CC:DD:EE:FF) ni un ESSID (32 octets max)")
    return v


def validate_scope(entries: list[str]) -> list[str]:
    out = []
    for e in entries:
        if e.strip():
            v = validate_scope_entry(e)
            if v not in out:
                out.append(v)
    if len(out) > MAX_SCOPE:
        raise ValueError(f"Scope Wi-Fi : {MAX_SCOPE} réseaux au plus")
    return out


def essid_of(state, bssid: str) -> str:
    b = norm_mac(bssid)
    return next((n.get("essid", "") for n in state.wifi_networks if n.get("bssid") == b), "")


def bssid_allowed(state, bssid: str) -> bool:
    if not is_mac(bssid):
        return False
    b = norm_mac(bssid)
    essid = essid_of(state, b)
    return any(e == b or (essid and e == essid) for e in state.wifi_scope)


def essid_allowed(state, essid: str) -> bool:
    return bool(essid) and (essid in state.wifi_scope or any(
        n.get("essid") == essid and n.get("bssid") in state.wifi_scope for n in state.wifi_networks))


def check_values(tool_vars: set[str], values: dict, state) -> None:
    """Refuse (PermissionError / ValueError) un outil Wi-Fi qui sortirait du scope ou viserait tout le monde."""
    for key in ("wifi_iface", "mon_iface"):
        if key in tool_vars and not IFACE_RE.match(str(values.get(key, ""))):
            raise ValueError("Interface Wi-Fi invalide (ex : wlan0, wlan0mon)")
    if "bssid" in tool_vars:
        bssid = str(values.get("bssid", ""))
        if not is_mac(bssid):
            raise ValueError("BSSID invalide : choisis un réseau du tableau (AA:BB:CC:DD:EE:FF)")
        if not bssid_allowed(state, bssid):
            raise PermissionError(f"{norm_mac(bssid)} n'est pas dans le scope Wi-Fi : ajoute-le d'abord (BSSID ou ESSID autorisé)")
    if "essid" in tool_vars:
        essid = str(values.get("essid", ""))
        if not essid.strip():
            raise ValueError("Aucun réseau choisi : choisis-en un dans le tableau des réseaux (ou tape son ESSID)")
        if not essid_allowed(state, essid):
            raise PermissionError(f"Réseau « {essid} » hors du scope Wi-Fi")
    if "client" in tool_vars and not is_unicast(str(values.get("client", ""))):
        raise ValueError("Client : l'adresse MAC d'un appareil connecté (jamais FF:FF:FF:FF:FF:FF, "
                         "ChocoScan ne déconnecte pas tout le réseau)")
    if "channel" in tool_vars:
        ch = str(values.get("channel", ""))
        if not ch.isdigit() or not 1 <= int(ch) <= 233:
            raise ValueError("Canal invalide (1 à 14 en 2,4 GHz, 36 à 177 en 5 GHz)")
    if "deauth_count" in tool_vars:
        n = str(values.get("deauth_count", ""))
        if not n.isdigit() or not 1 <= int(n) <= 20:
            raise ValueError("Désauthentification : entre 1 et 20 paquets (0 = sans fin, refusé)")


# ── airodump-ng : fichier CSV ─────────────────────────────────────────────────

def parse_airodump_csv(text: str) -> list[dict]:
    """Réseaux (et leurs clients) d'un CSV d'airodump-ng."""
    networks: dict[str, dict] = {}
    section = None
    for row in csv.reader(io.StringIO(text.replace("\0", ""))):
        cells = [c.strip() for c in row]
        if not any(cells):
            continue
        if cells[0] == "BSSID":
            section = "ap"
            continue
        if cells[0] == "Station MAC":
            section = "sta"
            continue
        if section == "ap" and len(cells) >= 14 and is_mac(cells[0]):
            bssid = norm_mac(cells[0])
            networks[bssid] = {
                "bssid": bssid, "channel": cells[3], "privacy": cells[5], "cipher": cells[6],
                "auth": cells[7], "power": _int(cells[8]), "beacons": _int(cells[9]),
                "essid": cells[13][:32], "clients": [], "last_seen": cells[2]}
        elif section == "sta" and len(cells) >= 6 and is_mac(cells[0]):
            ap = norm_mac(cells[5]) if is_mac(cells[5]) else ""
            if ap in networks and len(networks[ap]["clients"]) < 50:
                networks[ap]["clients"].append({"mac": norm_mac(cells[0]), "power": _int(cells[3]),
                                                "packets": _int(cells[4])})
    return sorted(networks.values(), key=lambda n: n["power"] if n["power"] < 0 else -999, reverse=True)[:MAX_NETWORKS]


def _int(v: str) -> int:
    try:
        return int(v)
    except ValueError:
        return 0


def merge_networks(state, networks: list[dict]) -> int:
    """Met à jour le tableau des réseaux (même BSSID = mise à jour). Renvoie le nombre de nouveaux."""
    known = {n["bssid"]: n for n in state.wifi_networks}
    new = 0
    for n in networks:
        old = known.get(n["bssid"])
        if old is None:
            new += 1
        elif not n.get("essid"):
            n = {**n, "essid": old.get("essid", "")}     # ESSID caché : on garde celui déjà vu
        known[n["bssid"]] = n
    state.wifi_networks = sorted(known.values(), key=lambda n: n.get("power", 0) if n.get("power", 0) < 0 else -999,
                                 reverse=True)[:MAX_NETWORKS]
    return new


def latest_csv(jobs_dir: Path) -> Path | None:
    files = [p for p in jobs_dir.glob("*-airodump-*.csv") if not p.name.endswith(".kismet.csv")]
    return max(files, key=lambda p: p.stat().st_mtime, default=None)


# ── Hash WPA (hcxpcapngtool, format hashcat 22000) ───────────────────────────

WPA_LINE = re.compile(r"^WPA\*0[12]\*[0-9a-fA-F]+\*([0-9a-fA-F]{12})\*[0-9a-fA-F]{12}\*([0-9a-fA-F]*)\*")


def wpa_essid(line: str) -> tuple[str, str]:
    """(BSSID, ESSID) d'une ligne WPA*01* (PMKID) ou WPA*02* (handshake)."""
    m = WPA_LINE.match(line.strip())
    if not m:
        return "", ""
    mac = ":".join(m.group(1)[i:i + 2] for i in range(0, 12, 2)).upper()
    try:
        essid = bytes.fromhex(m.group(2)).decode("utf-8", errors="replace")
    except ValueError:
        essid = ""
    return mac, essid


def band(channel: str) -> str:
    """Canal au format hcxdumptool : 6 -> 6a (2,4 GHz), 36 -> 36b (5 GHz)."""
    return f"{channel}{'a' if int(channel) <= 14 else 'b'}"
