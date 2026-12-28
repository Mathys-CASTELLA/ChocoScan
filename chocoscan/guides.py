"""Le petit guide de chaque outil : son but, quand l'utiliser, quoi lire, et après (textes dans guides.yaml)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from chocoscan.filecache import parse_yaml

RUBRIQUES = (("but", "À quoi ça sert"), ("quand", "Quand l'utiliser"), ("lire", "Quoi lire"), ("apres", "Et après"))


@lru_cache(maxsize=1)
def table() -> dict[str, list[dict[str, str]]]:
    """`{id de l'outil: [{titre, texte}, …]}`"""
    entries = parse_yaml(Path(__file__).with_name("guides.yaml").read_text(encoding="utf-8"))
    return {tool: [{"title": title, "text": e[key]} for key, title in RUBRIQUES]
            for e in entries for tool in e["outils"]}
