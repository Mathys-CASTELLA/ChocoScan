"""Boutons « ligolo agent » et « chisel client » du shell : contrairement à linpeas, ils se lancent
tout seuls (toute leur utilité est de se reconnecter, pas de rester en recon passive)."""
import functools
import json
import os
import shutil
import subprocess
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

import pytest

from ui_source import JS

pytestmark = pytest.mark.skipif(
    os.name == "nt" or not shutil.which("node") or not (shutil.which("curl") or shutil.which("wget")),
    reason="il faut un shell Unix, node, et curl ou wget")


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


@pytest.fixture
def served(tmp_path):
    folder = tmp_path / "peas"
    folder.mkdir()
    server = ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(folder)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield folder, server.server_address[1]
    server.shutdown()
    server.server_close()


def press(label, port, defaults=None):
    """Lit la commande d'un bouton du shell, comme test_linpeas_cible.py."""
    fn = JS[JS.index("function shellCommands()"):JS.index("function renderShellTools(")]
    script = """
const S = { state: { lhost: "127.0.0.1" }, reg: { defaults: %s } };
const consoleSize = () => ({ rows: 24, cols: 80 }), shellOs = () => "linux";
%s
console.log(JSON.stringify(shellCommands().find(([l]) => l === "%s")[1]));
""" % (json.dumps({"http_port": str(port), **(defaults or {})}), fn, label)
    return json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout)


def run_on_target(cmd, target_tmp):
    """Joue la commande avec un dossier de test à la place du /tmp de la cible."""
    target_tmp.mkdir()
    env = {**os.environ, "no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"}
    return subprocess.run(["sh"], input=cmd.replace("/tmp/", f"{target_tmp}/") + "\n",
                          capture_output=True, text=True, timeout=30, env=env)


def test_ligolo_agent_est_telecharge_et_se_connecte_tout_seul(served, tmp_path):
    folder, port = served
    (folder / "agent").write_text('#!/bin/sh\necho CONNECTE "$@"\n', encoding="utf-8")
    cmd = press("ligolo agent", port, {"ligolo_port": "11601"})
    out = run_on_target(cmd, tmp_path / "cible")
    assert os.access(tmp_path / "cible" / "agent", os.X_OK)
    assert "CONNECTE -connect 127.0.0.1:11601 -ignore-cert" in out.stdout


def test_chisel_client_est_telecharge_et_se_connecte_tout_seul(served, tmp_path):
    folder, port = served
    (folder / "chisel").write_text('#!/bin/sh\necho CONNECTE "$@"\n', encoding="utf-8")
    cmd = press("chisel client", port, {"chisel_port": "8080", "socks_port": "1080"})
    out = run_on_target(cmd, tmp_path / "cible")
    assert os.access(tmp_path / "cible" / "chisel", os.X_OK)
    assert "CONNECTE client 127.0.0.1:8080 R:1080:socks" in out.stdout


def test_ligolo_agent_absent_du_dossier_servi_le_dit_sans_rien_executer(served, tmp_path):
    cmd = press("ligolo agent", served[1], {"ligolo_port": "11601"})
    out = run_on_target(cmd, tmp_path / "cible")
    assert "echec" in out.stdout
    assert not os.access(tmp_path / "cible" / "agent", os.X_OK)
