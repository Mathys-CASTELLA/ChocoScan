"""Thèmes de l'interface : chaque thème définit toutes les couleurs, et aucune couleur n'est codée en dur ailleurs."""

import re
from pathlib import Path

from fastapi.testclient import TestClient

from chocoscan.server import create_app

STATIC = Path(__file__).resolve().parent.parent / "chocoscan" / "static"
CSS = (STATIC / "style.css").read_text(encoding="utf-8")
BLOCK_RE = re.compile(r'((?::root, )?\[data-theme="([a-z]+)"\])\s*\{([^}]*)\}')
VAR_RE = re.compile(r"(--[a-z0-9-]+)\s*:")
HEX_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b")


def theme_blocks() -> dict[str, set[str]]:
    return {m.group(2): set(VAR_RE.findall(m.group(3))) for m in BLOCK_RE.finditer(CSS)}


def test_every_theme_defines_the_same_colors():
    blocks = theme_blocks()
    assert set(blocks) == {"nuit", "chocolat", "terminal", "clair", "contraste"}
    reference = blocks["nuit"]
    assert {"--bg", "--text", "--accent", "--on-accent", "--console", "--console-text"} <= reference
    for name, variables in blocks.items():
        assert variables == reference, f"{name} : {sorted(reference ^ variables)}"


def test_theme_ids_match_theme_js():
    js_ids = re.findall(r'\{ id: "([a-z]+)"', (STATIC / "theme.js").read_text(encoding="utf-8"))
    assert js_ids and set(js_ids) == set(theme_blocks())


def test_no_hard_coded_color_outside_themes():
    rest = BLOCK_RE.sub("", CSS)
    assert HEX_RE.findall(rest) == []


def test_theme_script_served_before_the_page():
    with TestClient(create_app("t")) as c:
        page = c.get("/").text
        assert page.index('src="/static/theme.js"') < page.index("<body>")
        assert c.get("/static/theme.js").status_code == 200
