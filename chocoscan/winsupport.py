"""
Windows : ChocoScan tourne en natif, et les outils sans version Windows
(smbclient, impacket, Wi-Fi, searchsploit…) passent par Kali dans WSL2 :

    wsl.exe -d kali-linux --exec smbclient -L //10.10.11.5 -N

--exec lance le binaire sans shell Linux : chaque argument reste un argument,
comme pour les outils natifs. Les chemins Windows (C:\\Users\\…) deviennent
/mnt/c/Users/… pour que l'outil lise et écrive dans le même dossier de job.

Sous Linux, rien de tout ça ne sert : WINDOWS est faux et toutes les fonctions
répondent « pas de WSL ».
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time

WINDOWS = os.name == "nt"
DISTRO = os.environ.get("CHOCOSCAN_WSL_DISTRO", "kali-linux")
INSTALL_CMD = f"wsl --install -d {DISTRO}"
TTL = 60                      # secondes : on ne relance pas wsl.exe à chaque clic

BIN_RE = re.compile(r"^[\w.+-]{1,64}$")
# « C:\Users\… » en début d'argument, ou après « = » (--output=C:\…)
DRIVE_RE = re.compile(r"(^|=)([A-Za-z]):[\\/](.*)$", re.S)

_distro: tuple[float, bool] = (0.0, False)
_bins: dict[str, tuple[float, bool]] = {}


def _run(argv: list[str], timeout: int = 20) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(argv, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def distro_installed() -> bool:
    """Kali (ou CHOCOSCAN_WSL_DISTRO) est-elle installée dans WSL ?"""
    global _distro
    if not WINDOWS:
        return False
    if time.time() - _distro[0] < TTL:
        return _distro[1]
    p = _run(["wsl.exe", "--list", "--quiet"], timeout=10)
    # wsl.exe répond en UTF-16, avec parfois des octets nuls en trop
    names = p.stdout.decode("utf-16-le", errors="ignore").replace("\x00", "").split() if p else []
    ok = DISTRO.lower() in (n.strip().lower() for n in names)
    _distro = (time.time(), ok)
    return ok


def prefetch(binaries) -> None:
    """Vérifie en un seul appel à wsl.exe quels binaires Kali possède."""
    now = time.time()
    todo = sorted({b for b in binaries if b and BIN_RE.match(b)
                   and now - _bins.get(b, (0.0, False))[0] >= TTL})
    if not todo or not distro_installed():
        return
    script = 'for b in "$@"; do command -v "$b" >/dev/null 2>&1 && echo "$b"; done'
    p = _run(["wsl.exe", "-d", DISTRO, "--exec", "sh", "-c", script, "sh", *todo], timeout=30)
    found = set(p.stdout.decode("utf-8", errors="replace").split()) if p else set()
    for b in todo:
        _bins[b] = (now, b in found)


def has(binary: str) -> bool:
    """Le binaire existe-t-il dans Kali (WSL) ?"""
    if not WINDOWS or not binary or not BIN_RE.match(binary):
        return False
    prefetch([binary])
    return _bins.get(binary, (0.0, False))[1]


def forget() -> None:
    """Après une installation : on revérifie au prochain affichage."""
    global _distro
    _distro = (0.0, False)
    _bins.clear()


def to_wsl(arg: str) -> str:
    """C:\\Users\\moi\\x.txt -> /mnt/c/Users/moi/x.txt (le reste ne change pas)."""
    m = DRIVE_RE.search(arg)
    if not m:
        return arg
    head = arg[:m.start()] + m.group(1)
    return f"{head}/mnt/{m.group(2).lower()}/{m.group(3).replace(chr(92), '/')}"


def from_wsl(path: str) -> str:
    """Chemin Linux rendu par un outil de Kali -> chemin lisible depuis Windows."""
    m = re.match(r"^/mnt/([a-z])/(.*)$", path)
    if m:
        return f"{m.group(1).upper()}:\\" + m.group(2).replace("/", "\\")
    return f"\\\\wsl.localhost\\{DISTRO}" + path.replace("/", "\\")


def wrap(argv: list[str]) -> list[str]:
    """Commande à lancer dans Kali, sans shell Linux."""
    return ["wsl.exe", "-d", DISTRO, "--exec", *[to_wsl(a) for a in argv]]


def command(argv: list[str]) -> list[str] | None:
    """Commande prête à lancer : binaire natif, sinon (Windows) celui de Kali, sinon None."""
    exe = shutil.which(argv[0])
    if exe and (not WINDOWS or exe.lower().endswith((".exe", ".com"))):
        return [exe, *argv[1:]]
    return wrap(argv) if has(argv[0]) else None


def apt_command(packages: list[str]) -> str:
    """Commande à coller dans PowerShell pour installer des paquets dans Kali."""
    return f'wsl -d {DISTRO} -u root -- sh -c "apt update && apt install -y {" ".join(packages)}"'


def info() -> dict:
    """Pour l'interface : système, et état de Kali sous Windows."""
    if not WINDOWS:
        return {"os": "linux" if sys.platform.startswith("linux") else sys.platform}
    return {"os": "windows", "wsl": {"distro": DISTRO, "installed": distro_installed(),
                                     "install_cmd": INSTALL_CMD}}
