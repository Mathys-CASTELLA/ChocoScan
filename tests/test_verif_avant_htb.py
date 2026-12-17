"""Capture des erreurs de l'interface, et bugs trouvés au test général avant les tests sur HTB."""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from chocoscan import clienterrors, wifi
from chocoscan.server import create_app
from chocoscan.workspace import State

H = {"X-Token": "t"}
JS = (Path(clienterrors.__file__).parent / "static" / "app.js").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def fresh_errors():
    clienterrors.reset()
    yield
    clienterrors.reset()


# ── Erreurs JS remontées par le navigateur ────────────────────────────────────

def test_client_error_is_logged_and_listed(isolated_home, capsys):
    with TestClient(create_app("t")) as c:
        assert c.post("/api/client-errors", json={"message": "x"}).status_code == 401      # jeton exigé
        r = c.post("/api/client-errors", headers=H, json={
            "kind": "error", "message": "TypeError: null.boom", "source": "/static/app.js",
            "line": 1234, "col": 5, "stack": "at render (app.js:1234)", "page": "/ (cible box, onglet recon)"})
        assert r.json() == {"recorded": True}
        got = c.get("/api/client-errors", headers=H).json()
    assert got["errors"][0]["message"] == "TypeError: null.boom" and got["errors"][0]["line"] == 1234
    # visible dans le terminal du serveur, et gardée dans ~/.chocoscan/logs/interface.log
    assert "[interface] error : TypeError: null.boom (/static/app.js:1234)" in capsys.readouterr().err
    line = json.loads((isolated_home / "logs" / "interface.log").read_text(encoding="utf-8").splitlines()[0])
    assert line["stack"] == "at render (app.js:1234)" and line["page"].endswith("onglet recon)")


def test_client_error_is_sanitised_and_rate_limited(isolated_home, capsys):
    err = clienterrors.record({"message": "\x1b[31mrouge\x1b[0m" + "A" * 5000, "line": "9" * 30, "kind": "x" * 50})
    assert "\x1b" not in err["message"] and len(err["message"]) <= clienterrors.MAX_FIELD + 1
    assert err["line"] is None and len(err["kind"]) == 21              # nombre absurde ignoré, champs bornés
    for _ in range(clienterrors.MAX_PER_MINUTE + 10):                  # une boucle d'erreurs
        clienterrors.record({"message": "boucle"})
    lines = (isolated_home / "logs" / "interface.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == clienterrors.MAX_PER_MINUTE


def test_client_error_log_rotates(isolated_home, monkeypatch):
    monkeypatch.setattr(clienterrors, "MAX_LOG", 300)
    for i in range(6):
        clienterrors.record({"message": f"erreur {i} " + "x" * 80})
    log = isolated_home / "logs" / "interface.log"
    assert log.with_name("interface.log.1").exists() and log.stat().st_size <= 300 + 400


def test_interface_reports_uncaught_errors():
    handler = JS[JS.index("function reportError"):JS.index("// Transforme CVE-xxxx")]
    assert 'addEventListener("error"' in handler and 'addEventListener("unhandledrejection"' in handler
    # fetch direct, pas api() : un échec du signalement ne se signale pas lui-même en boucle
    assert 'fetch("/api/client-errors"' in handler and "await api(" not in handler and ".catch(() => {})" in handler
    assert "JSERR.seen.has(key)" in handler and "JSERR.sent >= 20" in handler     # pas de boucle infinie
    assert "location.origin" in handler                                           # extensions ignorées


# ── Bugs trouvés au test général ──────────────────────────────────────────────

def test_run_dialog_ignores_late_preview():
    """Fenêtre Lancer : la réponse en retard de l'outil précédent écrasait la commande et bloquait Lancer."""
    start = JS.index("function runDialog")
    dialog = JS[start:JS.index("\n}\n", start)]
    assert '$("#run-preview").textContent = ""; $("#run-go").disabled = true;' in dialog
    prev = dialog[dialog.index("async function preview"):]
    prev = prev[:prev.index("updateGo();")]
    assert "const seq = ++RUN_PREVIEW.seq;" in prev
    # vérifié après la réponse ET après l'erreur, avant d'écrire quoi que ce soit
    assert prev.count("if (seq !== RUN_PREVIEW.seq) return;") == 2
    assert prev.index("if (seq !== RUN_PREVIEW.seq) return;") < prev.index('$("#run-preview").textContent = r.command')


def test_copy_falls_back_without_clipboard_api():
    """Copier plantait (erreur JS, rien copié) hors HTTPS (« Suivre ailleurs ») ou presse-papiers refusé."""
    fn = JS[JS.index("function copyText"):JS.index("const copy = (text) => copyText(text);")]
    assert "navigator.clipboard && window.isSecureContext" in fn
    assert 'document.execCommand("copy")' in fn and "writeText(text).then(() => toast(done), fallback)" in fn
    assert JS.count("navigator.clipboard.writeText") == 1          # plus aucun appel direct sans repli


def test_wifi_without_network_says_so():
    st = State(name="w", target="10.0.0.1", wifi_scope=["MonWifi"])
    with pytest.raises(ValueError, match="Aucun réseau choisi"):
        wifi.check_values({"essid"}, {"essid": "  "}, st)
    with pytest.raises(PermissionError, match="« Voisin » hors du scope"):
        wifi.check_values({"essid"}, {"essid": "Voisin"}, st)
    wifi.check_values({"essid"}, {"essid": "MonWifi"}, st)


def test_serve_peas_warns_when_folder_is_missing_or_empty(isolated_home, linux_mode, tmp_path):
    peas = tmp_path / "peas"
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})

        def warnings():
            r = c.post("/api/workspaces/box/jobs", headers=H,
                       json={"tool": "serve-peas", "preview": True, "values": {"peas_dir": str(peas)}})
            return r.json()["warnings"]
        assert "n'existe pas" in " ".join(warnings())
        peas.mkdir()
        assert "Aucun linpeas.sh" in " ".join(warnings())
        (peas / "linpeas.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        assert warnings() == []
        # les autres outils ne sont pas concernés
        r = c.post("/api/workspaces/box/jobs", headers=H, json={"tool": "nmap-quick", "preview": True}).json()
        assert not any("linpeas" in w for w in r["warnings"])
