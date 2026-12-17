"""
Erreurs JavaScript de l'interface, remontées par le navigateur.

Sans ça, un bouton qui plante ne se voit que dans la console du navigateur (F12).
Le navigateur envoie chaque erreur non rattrapée ici : elle est affichée dans le
terminal du serveur et gardée dans ~/.chocoscan/logs/interface.log (une ligne
JSON par erreur), pour la retrouver plus tard ou la joindre à un rapport de bug.
"""

from __future__ import annotations

import json
import sys
import time
from collections import deque
from pathlib import Path

from chocoscan.workspace import home_dir

MAX_FIELD = 2000            # un message ou une pile tronqués : jamais un log énorme
MAX_LOG = 1_000_000         # au-delà, l'ancien log devient interface.log.1
MAX_PER_MINUTE = 30         # une boucle d'erreurs ne doit pas remplir le disque
KEEP = 100                  # erreurs gardées en mémoire pour GET /api/client-errors

_recent: deque[dict] = deque(maxlen=KEEP)
_window: deque[float] = deque()


def log_path() -> Path:
    return home_dir() / "logs" / "interface.log"


def _clean(value, limit: int = MAX_FIELD) -> str:
    text = str(value or "")
    # pas de caractères de contrôle dans le terminal (séquences ANSI…), sauf les retours à la ligne de la pile
    text = "".join(c if c in "\n\t" or c >= " " else "?" for c in text)
    return text if len(text) <= limit else text[:limit] + "…"


def _num(value) -> int | None:
    text = str(value if value is not None else "")
    return int(text) if text.isdigit() and len(text) <= 9 else None


def record(raw: dict) -> dict | None:
    """Enregistre une erreur. None si elle est ignorée (trop d'erreurs en une minute)."""
    now = time.time()
    while _window and now - _window[0] > 60:
        _window.popleft()
    if len(_window) >= MAX_PER_MINUTE:
        return None
    _window.append(now)
    err = {
        "ts": now,
        "kind": _clean(raw.get("kind"), 20) or "error",
        "message": _clean(raw.get("message")) or "(sans message)",
        "source": _clean(raw.get("source"), 300),
        "line": _num(raw.get("line")),
        "col": _num(raw.get("col")),
        "stack": _clean(raw.get("stack")),
        "page": _clean(raw.get("page"), 300),
    }
    _recent.append(err)
    where = f" ({err['source']}:{err['line']})" if err["source"] and err["line"] else ""
    print(f"[interface] {err['kind']} : {err['message'].splitlines()[0][:300]}{where}", file=sys.stderr, flush=True)
    try:
        path = log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size > MAX_LOG:
            path.replace(path.with_name(path.name + ".1"))
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(err, ensure_ascii=False) + "\n")
    except OSError:
        pass                # disque plein ou dossier en lecture seule : l'erreur reste en mémoire
    return err


def recent() -> list[dict]:
    return list(_recent)


def reset() -> None:
    _recent.clear()
    _window.clear()
