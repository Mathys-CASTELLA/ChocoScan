"""Mascotte Noctali shiny : logo restauré et une pose distincte servie pour chaque onglet."""

import re
from pathlib import Path

from fastapi.testclient import TestClient

from chocoscan.registry import load_registry
from chocoscan.server import create_app

STATIC = Path(__file__).resolve().parent.parent / "chocoscan" / "static"
NOCTALI_DIR = STATIC / "noctali"
APP_JS = (STATIC / "app.js").read_text(encoding="utf-8")
SPECIAL_TABS = ("dashboard", "creds", "notes", "journal", "workspace")


def all_tab_ids() -> list[str]:
    reg = load_registry()
    return ["dashboard", *reg.phases.keys(), "creds", "notes", "journal", "workspace"]


def test_every_tab_has_its_own_unique_noctali_pose_in_js_and_on_disk():
    m = re.search(r"const NOCTALI = \{([\s\S]*?)\n\};", APP_JS)
    assert m is not None, "Objet NOCTALI introuvable dans app.js"
    entries = dict(re.findall(r'(\w+):\s*\{\s*img:\s*"(/static/noctali/[^"]+\.webp)"', m.group(1)))

    tabs = all_tab_ids()
    assert set(tabs) <= set(entries), f"Onglets sans pose Noctali : {sorted(set(tabs) - set(entries))}"

    imgs = [entries[t] for t in tabs]
    assert len(set(imgs)) == len(tabs), "Chaque onglet doit avoir une image Noctali distincte"

    hashes = set()
    for tab in tabs:
        rel = entries[tab].removeprefix("/static/")
        path = STATIC / rel
        assert path.is_file() and path.stat().st_size > 1024, f"Asset manquant ou vide : {path}"
        hashes.add(path.read_bytes())
    assert len(hashes) == len(tabs), "Deux onglets partagent un fichier image identique"


def test_logo_icon_and_all_noctali_poses_are_served():
    with TestClient(create_app("t")) as c:
        assert c.get("/static/logo.webp").status_code == 200
        assert c.get("/static/icon.png").status_code == 200
        for tab in all_tab_ids():
            r = c.get(f"/static/noctali/{tab}.webp")
            assert r.status_code == 200, f"Pose manquante : /static/noctali/{tab}.webp"
            assert r.headers["content-type"].startswith("image/webp")
