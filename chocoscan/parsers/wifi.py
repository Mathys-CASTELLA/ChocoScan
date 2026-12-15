"""Wi-Fi : réseaux d'airodump-ng, captures, hashes WPA (hashcat 22000) et clés trouvées (WPS, aircrack-ng)."""

from __future__ import annotations

import re
from pathlib import Path

from chocoscan import wifi
from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult

# reaver : « [+] WPA PSK: 'motdepasse' » ; bully : « KEY : 'motdepasse' » ou « key is 'motdepasse' »
# aircrack-ng : « KEY FOUND! [ motdepasse ] »
PSK_PATTERNS = [
    re.compile(r"WPA PSK:\s*'([^']*)'"),
    re.compile(r"\bKEY\s*:\s*'([^']*)'"),
    re.compile(r"\bkey is '([^']*)'"),
    re.compile(r"KEY FOUND!\s*\[\s(.+?)\s\]"),
]
PIN_PATTERNS = [re.compile(r"WPS PIN:\s*'(\d{4,8})'"), re.compile(r"\bPIN\s*:\s*'(\d{4,8})'"),
                re.compile(r"\bPin is '(\d{4,8})'")]
SSID_RE = re.compile(r"AP SSID:\s*'([^']*)'")


def _capture(path: Path) -> list[str]:
    return [str(path)] if path.exists() and path.stat().st_size > 0 else []


def parse_airodump(base: Path, console: str, state) -> ParseResult:
    csv_file = Path(f"{base}-01.csv")
    networks = wifi.parse_airodump_csv(csv_file.read_text(errors="replace", encoding="utf-8")) if csv_file.exists() else []
    return ParseResult(wifi_networks=networks, wifi_captures=_capture(Path(f"{base}-01.cap")))


def parse_hcxcapture(base: Path, console: str, state) -> ParseResult:
    return ParseResult(wifi_captures=_capture(Path(f"{base}.pcapng")))


def parse_wpahash(base: Path, console: str, state) -> ParseResult:
    out = Path(f"{base}.22000")
    creds = []
    for line in dict.fromkeys(out.read_text(errors="replace", encoding="utf-8").splitlines() if out.exists() else []):
        bssid, essid = wifi.wpa_essid(line)
        if bssid:
            kind = "PMKID" if line.startswith("WPA*01*") else "handshake"
            creds.append(new_cred(user=essid or bssid, secret=line.strip(), kind="hash WPA", service="wifi",
                                  source=f"hcxpcapngtool ({kind}, {bssid})"))
    return ParseResult(creds=creds[:200])


def parse_wifikey(base: Path, console: str, state) -> ParseResult:
    target = state.wifi_target or {}
    m = SSID_RE.search(console)
    essid = m.group(1) if m else target.get("essid") or target.get("bssid", "")
    creds = []
    for pat in PSK_PATTERNS:
        for m in pat.finditer(console):
            if m.group(1) and not any(c.secret == m.group(1) for c in creds):
                creds.append(new_cred(user=essid, secret=m.group(1), service="wifi",
                                      source="clé Wi-Fi trouvée", note=f"BSSID {target.get('bssid', '?')}"))
    for pat in PIN_PATTERNS:
        m = pat.search(console)
        if m:
            creds.append(new_cred(user=essid, secret=m.group(1), kind="autre", service="wifi (PIN WPS)",
                                  source="PIN WPS trouvé"))
            break
    return ParseResult(creds=creds)


PARSERS = {"airodump": parse_airodump, "hcxcapture": parse_hcxcapture, "wpahash": parse_wpahash,
           "wifikey": parse_wifikey}
