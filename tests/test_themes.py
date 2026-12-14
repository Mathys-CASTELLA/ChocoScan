"""Personnalisation de l'interface : variables CSS dynamiques, contraste, parsing RGB et anti-flash."""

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

ROOT_RE = re.compile(r":root\s*\{([^}]*)\}")
VAR_DEF_RE = re.compile(r"(--[a-z0-9-]+)\s*:")
VAR_USE_RE = re.compile(r"var\((--[a-z0-9-]+)")
HEX_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b")


def root_block() -> re.Match[str]:
    m = ROOT_RE.search(CSS)
    assert m is not None, "Bloc :root introuvable dans style.css"
    return m


def test_no_legacy_preset_themes_remain():
    assert "[data-theme=" not in CSS
    assert "theme-grid" not in CSS and "theme-card" not in CSS and ".tc-" not in CSS
    assert "ChocoTheme" not in JS_THEME and "ChocoTheme" not in JS_APP
    assert "dlg-theme" not in HTML and "theme-btn" not in HTML


def test_root_defines_required_dynamic_variables_and_no_orphans():
    root = root_block()
    defined = set(VAR_DEF_RE.findall(root.group(1)))
    required = {
        "--bg", "--text", "--console", "--console-text",
        "--accent-r", "--accent-g", "--accent-b",
        "--accent", "--accent-soft", "--accent-border", "--accent-glow", "--accent-contrast",
        "--font-family", "--font-size", "--radius",
    }
    assert required <= defined, f"Variables manquantes dans :root : {sorted(required - defined)}"

    used = set(VAR_USE_RE.findall(CSS))
    assert defined - used == set(), f"Variables CSS orphelines dans :root : {sorted(defined - used)}"
    assert used - defined == set(), f"Variables CSS utilisées mais non définies : {sorted(used - defined)}"

    js_vars = set(re.findall(r'setProperty\("(--[a-z0-9-]+)"', JS_THEME))
    assert js_vars <= defined, f"Variables pilotées par theme.js absentes de :root : {sorted(js_vars - defined)}"


def test_no_hard_coded_color_outside_root():
    root = root_block()
    rest = CSS[:root.start()] + CSS[root.end():]
    assert HEX_RE.findall(rest) == []


def test_root_typography_and_rem_scaling():
    root = root_block()
    rest = CSS[:root.start()] + CSS[root.end():]
    assert re.search(r"html\s*\{[^}]*font-size\s*:\s*var\(--font-size\)", rest)
    assert re.search(r"body\s*\{[^}]*font-family\s*:\s*var\(--font-family\)", rest)
    assert re.findall(r"font(?:-size)?\s*:[^;]*\d+px", rest) == []


def test_theme_script_served_before_body_and_prefs_dialog_present():
    with TestClient(create_app("t")) as c:
        page = c.get("/").text
        assert page.index('src="/static/theme.js"') < page.index("<body>")
        assert 'id="prefs-btn"' in page
        assert 'id="dlg-prefs"' in page
        assert c.get("/static/theme.js").status_code == 200


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js requis pour tester theme.js")
def test_theme_js_color_parsing_contrast_and_persistence():
    script = """
    const ui = require(process.argv[1]);
    const assert = require("assert");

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

    // Saisies partielles pendant la frappe -> null (sans casser la frappe)
    assert.strictEqual(ui.parseColor(""), null);
    assert.strictEqual(ui.parseColor("255"), null);
    assert.strictEqual(ui.parseColor("255, "), null);
    assert.strictEqual(ui.parseColor("#ff"), null);

    // Contraste automatique WCAG
    assert.strictEqual(ui.contrastInfo(255, 255, 0).color, "#0b0e14");
    assert.strictEqual(ui.contrastInfo(255, 255, 255).color, "#0b0e14");
    assert.strictEqual(ui.contrastInfo(10, 20, 90).color, "#ffffff");
    assert.strictEqual(ui.contrastInfo(0, 0, 0).color, "#ffffff");

    // Sanitize et bornes
    const s = ui.sanitize({ r: 999, g: -5, b: 120, font: "inconnu", fontSize: 40, radius: -3 });
    assert.deepStrictEqual(s, { r: 255, g: 0, b: 120, font: "system", fontSize: 20, radius: 0 });

    // Persistance localStorage et application CSS sur :root
    const store = new Map();
    const cssProps = {};
    global.localStorage = {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    };
    global.document = {
      documentElement: { style: { setProperty: (k, v) => { cssProps[k] = v; } } },
      head: { querySelector: () => null, appendChild: () => {} },
      createElement: () => ({ dataset: {} }),
    };

    ui.save({ r: 255, g: 255, b: 0, font: "jetbrains-mono", fontSize: 16, radius: 4 });
    assert.strictEqual(cssProps["--accent-r"], "255");
    assert.strictEqual(cssProps["--accent-g"], "255");
    assert.strictEqual(cssProps["--accent-b"], "0");
    assert.strictEqual(cssProps["--accent-contrast"], "#0b0e14");
    assert.strictEqual(cssProps["--font-size"], "16px");
    assert.strictEqual(cssProps["--radius"], "4px");
    assert.ok(cssProps["--font-family"].includes("JetBrains Mono"));
    assert.deepStrictEqual(ui.load(), { r: 255, g: 255, b: 0, font: "jetbrains-mono", fontSize: 16, radius: 4 });
    assert.deepStrictEqual(JSON.parse(store.get(ui.STORAGE_KEY)), ui.load());

    const afterReset = ui.reset();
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
