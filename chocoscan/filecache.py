"""
Fichiers relus seulement quand ils changent, et remplacés d'un coup.

tools.yaml fait près de 90 Ko : le lire et le valider prend environ 100 ms, et presque chaque
clic de l'interface en a besoin. On garde donc le résultat tant qu'aucun fichier n'a bougé.
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Callable, Iterable

import yaml

# Analyseur écrit en C, fourni par les paquets PyYAML habituels ; sinon celui en Python, plus lent
_Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
# Deux écritures très rapprochées peuvent laisser la même date : un fichier tout juste modifié
# n'est pas gardé en cache.
FRESH_NS = 2_000_000_000
_cache: dict[Any, tuple[tuple, Any]] = {}
WINDOWS = os.name == "nt"


def patient(action: Callable[[], Any]) -> Any:
    """Windows refuse d'ouvrir ou de remplacer un fichier dont un autre fil se sert : on réessaie pendant une seconde."""
    for wait in (0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.3, 0.4) if WINDOWS else ():
        try:
            return action()
        except PermissionError:
            time.sleep(wait)
    return action()


def swap(tmp: Path, path: Path) -> None:
    """`tmp` prend la place de `path` : qui lit `path` à cet instant voit l'ancien ou le nouveau, jamais une moitié."""
    patient(lambda: os.replace(tmp, path))


def _win_shared_fd(path, _flags):
    """Ouvre un fichier en lecture sous Windows en autorisant qu'il soit remplacé pendant ce temps
    (FILE_SHARE_DELETE) : sans ça, le remplacement atomique de swap() échoue tant qu'un fil lit le fichier."""
    import ctypes
    import msvcrt
    from ctypes import wintypes
    create = ctypes.windll.kernel32.CreateFileW
    create.restype = wintypes.HANDLE                 # sinon un handle 64 bits serait tronqué
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    GENERIC_READ, SHARE_RWD, OPEN_EXISTING, NORMAL = 0x80000000, 0x01 | 0x02 | 0x04, 3, 0x80
    handle = create(str(path), GENERIC_READ, SHARE_RWD, None, OPEN_EXISTING, NORMAL, None)
    if handle == wintypes.HANDLE(-1).value:          # INVALID_HANDLE_VALUE
        raise ctypes.WinError()
    return msvcrt.open_osfhandle(handle, os.O_RDONLY)


def read_text(path, encoding: str = "utf-8", errors: str = "strict") -> str:
    """Lit un fichier texte. Sous Windows, en laissant un autre fil le remplacer au même instant, pour
    que swap() réussisse toujours ; qui lit alors voit l'ancien contenu entier, jamais une moitié."""
    p = Path(path)
    if not WINDOWS:
        return p.read_text(encoding=encoding, errors=errors)

    def _open() -> str:
        try:
            with open(p, "r", encoding=encoding, errors=errors, opener=_win_shared_fd) as f:
                return f.read()
        except FileNotFoundError:
            raise
        except (ImportError, AttributeError, NotImplementedError, OSError):
            return p.read_text(encoding=encoding, errors=errors)   # repli : ouverture normale (patient réessaie)
    return patient(_open)


def parse_yaml(text: str) -> Any:
    """Comme yaml.safe_load, avec l'analyseur en C quand il est là."""
    return yaml.load(text, Loader=_Loader)


def _stamp(path: Path) -> tuple:
    try:
        st = Path(path).stat()
    except OSError:
        return (str(path), None)
    return (str(path), st.st_mtime_ns, st.st_size, st.st_ino)


def cached(key: Any, files: Iterable[Path], build: Callable[[], Any], depends: Any = None) -> Any:
    """Résultat de build(), recalculé si un des fichiers est ajouté, retiré ou modifié, ou si `depends`
    (les réglages dont dépend le calcul) change. Un seul résultat gardé par clé."""
    stamps = tuple(_stamp(f) for f in files)
    hit = _cache.get(key)
    if hit is not None and hit[0] == (stamps, depends):
        return hit[1]
    value = build()
    limit = time.time_ns() - FRESH_NS
    if all(s[1] is None or s[1] < limit for s in stamps):
        _cache[key] = ((stamps, depends), value)
    return value
