"""Personnalisation de l'interface : thèmes Classique / Cyberpunk / Frutiger Aero, variables dynamiques et anti-flash."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from chocoscan.server import create_app

STATIC = Path(__file__).resolve().parent.parent / "chocoscan" / "static"
CSS = (STATIC / "style.css").read_text(encoding="utf-8")
HTML = (STATIC / "index.html").read_text(encoding="utf-8")
JS_THEME = (STATIC / "theme.js").read_text(encoding="utf-8")
JS_APP = (STATIC / "app.js").read_text(encoding="utf-8")

STYLE_BLOCK_RE = re.compile(r'(?::root,\s*)?\[data-style="([a-z-]+)"\]\s*\{([^}]*)\}')
ROOT_RE = re.compile(r"(?:^|\n):root\s*\{([^}]*)\}")
VAR_DEF_RE = re.compile(r"(--[a-z0-9-]+)\s*:")
VAR_USE_RE = re.compile(r"var\((--[a-z0-9-]+)")
HEX_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b")


def style_blocks() -> dict[str, set[str]]:
    return {m.group(1): set(VAR_DEF_RE.findall(m.group(2))) for m in STYLE_BLOCK_RE.finditer(CSS)}


def strip_theme_var_blocks(css: str) -> str:
    out = STYLE_BLOCK_RE.sub("", css)
    return ROOT_RE.sub("", out)


def test_every_style_defines_the_same_palette_and_matches_theme_js():
    blocks = style_blocks()
    assert set(blocks) == {"classique", "cyberpunk", "frutiger-aero"}
    reference = blocks["classique"]
    assert {"--bg", "--panel", "--panel2", "--text", "--console", "--console-text", "--bg-art"} <= reference
    for name, variables in blocks.items():
        assert variables == reference, f"{name} : {sorted(reference ^ variables)}"

    js_styles = re.findall(r'id:\s*"([a-z-]+)",\s*\n\s*label:', JS_THEME)
    assert set(blocks) <= set(js_styles)


def test_no_legacy_preset_themes_remain():
    assert "[data-theme=" not in CSS
    assert "theme-grid" not in CSS and "theme-card" not in CSS and ".tc-" not in CSS
    assert "ChocoTheme" not in JS_THEME and "ChocoTheme" not in JS_APP
    assert "dlg-theme" not in HTML and "theme-btn" not in HTML


def test_root_defines_required_dynamic_variables_and_no_orphans():
    root_m = ROOT_RE.search(CSS)
    assert root_m is not None, "Bloc :root des variables dynamiques introuvable"
    defined = set(VAR_DEF_RE.findall(root_m.group(1))) | style_blocks()["classique"]
    required = {
        "--bg", "--text", "--console", "--console-text",
        "--accent-r", "--accent-g", "--accent-b",
        "--accent", "--accent-soft", "--accent-border", "--accent-glow", "--accent-contrast",
        "--font-family", "--font-size", "--radius",
    }
    assert required <= defined, f"Variables manquantes : {sorted(required - defined)}"

    used = set(VAR_USE_RE.findall(CSS))
    assert defined - used == set(), f"Variables CSS orphelines : {sorted(defined - used)}"
    assert used - defined == set(), f"Variables CSS utilisées mais non définies : {sorted(used - defined)}"

    js_vars = set(re.findall(r'setProperty\("(--[a-z0-9-]+)"', JS_THEME))
    assert js_vars <= defined, f"Variables pilotées par theme.js absentes : {sorted(js_vars - defined)}"


def test_no_hard_coded_color_outside_theme_blocks():
    rest = strip_theme_var_blocks(CSS)
    assert HEX_RE.findall(rest) == []


def test_root_typography_and_rem_scaling():
    rest = strip_theme_var_blocks(CSS)
    assert re.search(r"html\s*\{[^}]*font-size\s*:\s*var\(--font-size\)", rest)
    assert re.search(r"body\s*\{[^}]*font-family\s*:\s*var\(--font-family\)", rest)
    assert re.findall(r"font(?:-size)?\s*:[^;]*\d+px", rest) == []


def test_theme_script_served_before_body_and_prefs_dialog_present():
    with TestClient(create_app("t")) as c:
        page = c.get("/").text
        assert page.index('src="/static/theme.js"') < page.index("<body>")
        assert 'id="prefs-btn"' in page
        assert 'id="dlg-prefs"' in page
        assert 'class="aero-bubbles"' in page
        assert c.get("/static/theme.js").status_code == 200
        assert c.get("/static/aero-bg.svg").status_code == 200


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js requis pour tester theme.js")
def test_theme_js_styles_color_parsing_contrast_and_persistence():
    script = """
    const ui = require(process.argv[1]);
    const assert = require("assert");

    // 3 thèmes disponibles : classique, cyberpunk, frutiger-aero
    assert.deepStrictEqual(ui.STYLES.map((s) => s.id), ["classique", "cyberpunk", "frutiger-aero"]);

    // Formats RGB et hexadécimal
    assert.deepStrictEqual(ui.parseColor("255 255 0"), { r: 255, g: 255, b: 0 });
    assert.deepStrictEqual(ui.parseColor("255, 255, 0"), { r: 255, g: 255, b: 0 });
    assert.deepStrictEqual(ui.parseColor("rgb(255, 255, 0)"), { r: 255, g: 255, b: 0 });
    assert.deepStrictEqual(ui.parseColor("RGB( 255 , 255 , 0 )"), { r: 255, g: 255, b: 0 });
    assert.deepStrictEqual(ui.parseColor("#ffff00"), { r: 255, g: 255, b: 0 });
    assert.deepStrictEqual(ui.parseColor("#ff0"), { r: 255, g: 255, b: 0 });

    // Bornage hors limites sans erreur
    assert.deepStrictEqual(ui.parseColor("300 -10 999"), { r: 255, g: 0, b: 255 });
    assert.deepStrictEqual(ui.parseColor("rgb(-5, 512, 42)"), { r: 0, g: 255, b: 42 });

    // Saisies partielles pendant la frappe -> null
    assert.strictEqual(ui.parseColor(""), null);
    assert.strictEqual(ui.parseColor("255"), null);
    assert.strictEqual(ui.parseColor("255, "), null);
    assert.strictEqual(ui.parseColor("#ff"), null);

    // Contraste automatique WCAG
    assert.strictEqual(ui.contrastInfo(255, 255, 0).color, "#0b0e14");
    assert.strictEqual(ui.contrastInfo(255, 255, 255).color, "#0b0e14");
    assert.strictEqual(ui.contrastInfo(10, 20, 90).color, "#ffffff");
    assert.strictEqual(ui.contrastInfo(0, 0, 0).color, "#ffffff");

    // Sanitize, compatibilité ascendante sans champ style, et presetFor
    const s = ui.sanitize({ style: "inconnu", r: 999, g: -5, b: 120, font: "inconnu", fontSize: 40, radius: -3 });
    assert.deepStrictEqual(s, { style: "classique", r: 255, g: 0, b: 120, font: "system", fontSize: 20, radius: 0 });
    const cp = ui.presetFor("cyberpunk", 15);
    assert.strictEqual(cp.style, "cyberpunk");
    assert.strictEqual(cp.fontSize, 15);
    const fa = ui.presetFor("frutiger-aero", 14);
    assert.strictEqual(fa.style, "frutiger-aero");

    // Persistance localStorage et application CSS + data-style sur :root
    const store = new Map();
    const cssProps = {};
    const dataset = {};
    global.localStorage = {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    };
    global.document = {
      documentElement: { dataset, style: { setProperty: (k, v) => { cssProps[k] = v; } } },
      head: { querySelector: () => null, appendChild: () => {} },
      createElement: () => ({ dataset: {} }),
    };

    ui.save({ style: "frutiger-aero", r: 0, g: 168, b: 232, font: "inter", fontSize: 16, radius: 14 });
    assert.strictEqual(dataset.style, "frutiger-aero");
    assert.strictEqual(cssProps["--accent-r"], "0");
    assert.strictEqual(cssProps["--accent-g"], "168");
    assert.strictEqual(cssProps["--accent-b"], "232");
    assert.strictEqual(cssProps["--font-size"], "16px");
    assert.strictEqual(cssProps["--radius"], "14px");
    assert.deepStrictEqual(ui.load(), { style: "frutiger-aero", r: 0, g: 168, b: 232, font: "inter", fontSize: 16, radius: 14 });

    const afterReset = ui.reset();
    assert.strictEqual(dataset.style, "classique");
    assert.deepStrictEqual(afterReset, ui.DEFAULTS);
    assert.deepStrictEqual(JSON.parse(store.get(ui.STORAGE_KEY)), ui.DEFAULTS);
    console.log(JSON.stringify({ ok: true }));
    """
    proc = subprocess.run(
        ["node", "-e", script, str(STATIC / "theme.js")],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(proc.stdout)["ok"] is True
