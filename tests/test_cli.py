"""Lancement de l'interface : port déjà pris, URL en IPv6."""

import socket
import subprocess
import sys
from types import SimpleNamespace

import pytest

from chocoscan import cli


def test_gui_url():
    assert cli.gui_url("127.0.0.1", 8000, "t") == "http://127.0.0.1:8000/#t=t"
    assert cli.gui_url("0.0.0.0", 8000, "t") == "http://127.0.0.1:8000/#t=t"
    assert cli.gui_url("::1", 8000, "t") == "http://[::1]:8000/#t=t"


def test_busy_port_stops_before_opening_the_browser(monkeypatch, capsys):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        assert cli.port_free("127.0.0.1", port) == "déjà utilisé"
        opened = []
        monkeypatch.setattr(cli.webbrowser, "open", opened.append)
        with pytest.raises(SystemExit) as e:
            cli.main(["gui", "--port", str(port)])
        assert e.value.code == 1 and opened == []
        assert f"--port {port + 1}" in capsys.readouterr().out.replace("\n", "")


@pytest.mark.skipif(sys.platform != "linux", reason="ailleurs, Python n'ouvre jamais un navigateur en mode texte")
@pytest.mark.parametrize("env, opens", [({}, False), ({"DISPLAY": ":0"}, True), ({"WAYLAND_DISPLAY": "wayland-0"}, True),
                                        ({"BROWSER": "wslview"}, True)])
def test_no_text_browser_over_ssh(monkeypatch, env, opens):
    """Sans écran, Python lançait lynx, et le serveur ne démarrait qu'une fois lynx quitté."""
    for name in ("DISPLAY", "WAYLAND_DISPLAY", "BROWSER"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    opened, served = [], []
    monkeypatch.setattr(cli.webbrowser, "open", opened.append)
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: served.append(kw["port"]))
    cli.main(["gui", "--port", str(port)])
    assert served == [port] and bool(opened) is opens


def test_free_port_and_unknown_host():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert cli.port_free("127.0.0.1", port) == ""
    assert cli.port_free("hote-qui-n-existe-pas.invalid", 8000).startswith("adresse")


# ── Le port est déjà pris : par qui, et comment le libérer ────────────────────────────────────────────────

LISTEN = """import socket, sys, time
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen()
print(s.getsockname()[1], flush=True)
time.sleep(60)
"""
linux = pytest.mark.skipif(sys.platform != "linux", reason="lu dans /proc")


@pytest.fixture
def occupied(tmp_path):
    """Lance un programme de ce nom qui écoute sur un port libre : (processus, port)."""
    started = []

    def start(name, *args):
        (tmp_path / name).write_text(LISTEN)
        proc = subprocess.Popen([sys.executable, str(tmp_path / name), *args], stdout=subprocess.PIPE, text=True)
        started.append(proc)
        return proc, int(proc.stdout.readline())
    yield start
    for proc in started:
        proc.kill()
        proc.wait()
        proc.stdout.close()


def answer(monkeypatch, text):
    asked = []
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(cli.console, "input", lambda question, **kw: (asked.append(question), text)[1])
    return asked


@linux
def test_ancien_chocoscan_ferme_sur_demande(occupied, monkeypatch):
    old, port = occupied("chocoscan")
    asked = answer(monkeypatch, "o")
    assert cli.busy_port("127.0.0.1", port) == []
    assert "shells et scans en cours s'arrêteront" in asked[0]
    assert old.wait(5) != 0 and cli.port_free("127.0.0.1", port) == ""


@linux
@pytest.mark.parametrize("reply", ["", "n"])
def test_ancien_chocoscan_garde_par_defaut(occupied, monkeypatch, reply):
    old, port = occupied("chocoscan", "gui")
    answer(monkeypatch, reply)
    advice = "\n".join(cli.busy_port("127.0.0.1", port))
    assert old.poll() is None and f"kill {old.pid}" in advice and f"--port {port + 1}" in advice


@linux
@pytest.mark.parametrize("name, args", [("serveur.py", []), ("chocoscan", ["ssrf-listen"])])
def test_un_autre_programme_est_nomme_jamais_ferme(occupied, monkeypatch, name, args):
    other, port = occupied(name, *args)
    asked = answer(monkeypatch, "o")
    advice = "\n".join(cli.busy_port("127.0.0.1", port))
    assert asked == [] and other.poll() is None
    assert name in advice and f"kill {other.pid}" in advice


def test_programme_inconnu(monkeypatch):
    """Lancé par un autre compte (root), ou système sans /proc."""
    monkeypatch.setattr(cli, "port_owner", lambda port: (0, []))
    monkeypatch.setattr(cli.sys, "platform", "linux")
    assert any("sudo fuser -k -TERM 8000/tcp" in line for line in cli.busy_port("127.0.0.1", 8000))
    monkeypatch.setattr(cli.sys, "platform", "win32")
    assert not any("fuser" in line for line in cli.busy_port("127.0.0.1", 8000))
