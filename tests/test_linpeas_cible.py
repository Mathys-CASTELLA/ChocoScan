"""Bouton « linpeas » du shell : il dépose le script dans /tmp, exécutable, sans le lancer."""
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


def press_linpeas(port, target_tmp):
    """Joue la commande du bouton, avec un dossier de test à la place du /tmp de la cible."""
    fn = JS[JS.index("function shellCommands()"):JS.index("function renderShellTools(")]
    script = """
const S = { state: { lhost: "127.0.0.1" }, reg: { defaults: { http_port: "%d" } } };
const consoleSize = () => ({ rows: 24, cols: 80 }), shellOs = () => "linux";
%s
console.log(JSON.stringify(shellCommands().find(([label]) => label === "linpeas")[1]));
""" % (port, fn)
    cmd = json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout)
    target_tmp.mkdir()
    env = {**os.environ, "no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"}
    return subprocess.run(["sh"], input=cmd.replace("/tmp/", f"{target_tmp}/") + "\n",
                          capture_output=True, text=True, timeout=30, env=env)


def test_linpeas_est_telecharge_et_executable_mais_pas_lance(served, tmp_path):
    folder, port = served
    (folder / "linpeas.sh").write_text("#!/bin/sh\necho LANCE\n", encoding="utf-8")
    out = press_linpeas(port, tmp_path / "cible")
    script = tmp_path / "cible" / "linpeas.sh"
    assert script.read_text(encoding="utf-8") == "#!/bin/sh\necho LANCE\n"
    assert os.access(script, os.X_OK)
    assert "LANCE" not in out.stdout and str(script) in out.stdout


def test_linpeas_absent_du_dossier_servi_le_dit_sans_rien_executer(served, tmp_path):
    out = press_linpeas(served[1], tmp_path / "cible")
    assert "echec" in out.stdout and "Syntax error" not in out.stderr
    assert not os.access(tmp_path / "cible" / "linpeas.sh", os.X_OK)
