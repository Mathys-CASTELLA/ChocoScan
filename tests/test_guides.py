"""Chaque outil a son petit guide, complet et court."""
import re
from collections import Counter
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

from chocoscan import guides
from chocoscan.registry import load_registry
from chocoscan.server import create_app

ENTRIES = yaml.safe_load(Path(guides.__file__).with_name("guides.yaml").read_text(encoding="utf-8"))


def test_chaque_outil_a_un_guide_et_un_seul(tmp_path):
    ids = Counter(t for e in ENTRIES for t in e["outils"])
    known = set(load_registry(user_dir=tmp_path).tools)
    assert not known - set(ids), "outils sans guide : ajoute-les à guides.yaml"
    assert not set(ids) - known, "guides d'outils qui n'existent pas"
    assert [t for t, n in ids.items() if n > 1] == []


def test_les_guides_sont_complets_et_courts():
    for e in ENTRIES:
        assert set(e) == {"outils", "but", "quand", "lire", "apres"}, e["outils"]
        for key in ("but", "quand", "lire", "apres"):
            text = e[key]
            assert 10 < len(text) <= 230 and text[-1] in ".?!»", (e["outils"], key, len(text))
            assert not re.search(r"[—–]", text), (e["outils"], key)


def test_par_l_api():
    with TestClient(create_app("t")) as c:
        got = c.get("/api/guides", headers={"X-Token": "t"}).json()
        assert [x["title"] for x in got["nmap-quick"]] == ["À quoi ça sert", "Quand l'utiliser", "Quoi lire", "Et après"]
        assert c.get("/api/guides").status_code in (401, 403)
