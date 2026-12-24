"""Quelle version est installée : le numéro ne change pas à chaque nouveauté, le commit et sa date si.

STAMP est rempli par GitHub dans ses ZIP (.gitattributes), et par setup.py quand on installe depuis un clone.
"""
from __future__ import annotations

import subprocess
from functools import lru_cache
from pathlib import Path

from chocoscan import __version__

STAMP = "$Format:%H %cs$"


@lru_cache                      # une fois lancé, ChocoScan garde le code qu'il a chargé
def installed() -> dict | None:
    """{commit, date} de la version qui tourne ; None si rien ne le dit (dossier copié à la main)."""
    stamp, root = STAMP, Path(__file__).resolve().parent.parent
    if stamp.startswith("$"):
        if not (root / ".git").exists():
            return None
        try:                    # lancé directement depuis le clone
            stamp = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%H %cs"],
                                   capture_output=True, text=True).stdout
        except OSError:
            return None
    commit, _, date = stamp.strip().partition(" ")
    return {"commit": commit, "date": date} if date else None


def label() -> str:
    """« 2.0.0 du 24/12/2026 (8238529) »"""
    here = installed()
    return f"{__version__} du {'/'.join(reversed(here['date'].split('-')))} ({here['commit'][:7]})" if here else __version__
