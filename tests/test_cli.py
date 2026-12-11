"""Lancement de l'interface : port déjà pris, URL en IPv6."""

import socket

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


def test_free_port_and_unknown_host():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert cli.port_free("127.0.0.1", port) == ""
    assert cli.port_free("hote-qui-n-existe-pas.invalid", 8000).startswith("adresse")
