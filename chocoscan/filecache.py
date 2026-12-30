"""
Fichiers relus seulement quand ils changent, et remplacés d'un coup.

tools.yaml fait près de 90 Ko : le lire et le valider prend environ 100 ms, et presque chaque
clic de l'interface en a besoin. On garde donc le résultat tant qu'aucun fichier n'a bougé.
"""

from __future__ import annotations

import json
import os
import threading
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


# Petits fichiers réécrits en entier à chaque changement (pivot.json, shells.json…) : un seul écrivain à la fois
WRITING = threading.RLock()


def update_json(path: Path, load: Callable[[], dict], change: Callable[[dict], dict]) -> dict:
    """Relit le fichier, applique `change` (qui rend les clés à remplacer) et l'enregistre, sans qu'une autre
    requête puisse passer entre la lecture et l'écriture : son changement serait effacé."""
    with WRITING:
        meta = load()
        meta = {**meta, **change(meta)}
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        swap(tmp, path)
    return meta


def read_text(path, encoding: str = "utf-8", errors: str = "strict") -> str:
    """Lit un fichier texte. Comme swap() le remplace d'un coup, on voit l'ancien contenu entier ou le
    nouveau, jamais une moitié ; sous Windows on réessaie le temps court où le remplacement est en cours."""
    p = Path(path)
    if not WINDOWS:
        return p.read_text(encoding=encoding, errors=errors)
    return patient(lambda: p.read_text(encoding=encoding, errors=errors))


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
