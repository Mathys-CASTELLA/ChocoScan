"""« rsync (copier un module) » : les fichiers vont dans loot/ et leurs mots de passe dans Identifiants."""
import argparse
import os
import shutil
import socket
import subprocess
import time

import pytest

from chocoscan import rsynctools
from chocoscan.parsers import gpp
from chocoscan.registry import build_argv, load_registry
from chocoscan.workspace import Workspace


def _lance(ws, port, module):
    rsynctools.cmd_rsync_grab(argparse.Namespace(target="127.0.0.1", port=port, module=module, ws_dir=str(ws.dir)))


def test_la_commande_ne_suit_ni_liens_ni_peripheriques():
    argv = rsynctools.command("10.10.10.5", 873, "web", "/ws/loot/rsync/web")
    assert argv[-2:] == ["rsync://10.10.10.5:873/web/", "/ws/loot/rsync/web/"]
    assert not {"-a", "-av", "-l", "-L", "-D"} & set(argv)
    tool = load_registry().get("rsync-grab")
    argv = build_argv(tool, {"target": "10.10.10.5", "rsync_port": "873", "module": "web", "ws_dir": "/ws", "out": "/x"})
    assert argv[3:] == ["rsync-grab", "--target", "10.10.10.5", "--port", "873", "--module", "web", "--dir", "/ws"]


def test_module_vide_refuse(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    ws = Workspace("box")
    ws.create("127.0.0.1")
    with pytest.raises(SystemExit, match="module"):
        _lance(ws, 873, " / ")


@pytest.mark.skipif(not shutil.which("rsync") or os.name == "nt", reason="rsync absent")
def test_vrai_rsync(tmp_path, monkeypatch, capfd):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path / "home"))
    ws = Workspace("box")
    ws.create("127.0.0.1")
    src = tmp_path / "src"
    (src / ".ssh").mkdir(parents=True)
    (src / "dump.sql").write_text("backup du serveur\npassword=RsyncPass1\n")
    (src / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA bob\n")
    (src / "lien").symlink_to("/etc/passwd")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    conf = tmp_path / "rsyncd.conf"
    conf.write_text(f"address = 127.0.0.1\nport = {port}\nuse chroot = no\n[autre]\n path = {src}\n"
                    f"[sauvegardes]\n path = {src}\n")
    daemon = subprocess.Popen(["rsync", "--daemon", "--no-detach", f"--config={conf}"], stdin=subprocess.DEVNULL)
    try:
        for _ in range(50):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
        _lance(ws, port, "sauvegardes")
        with pytest.raises(SystemExit, match="code"):
            _lance(ws, port, "absent")
    finally:
        daemon.terminate()
        daemon.wait(5)
    dest = ws.dir / "loot" / "rsync" / "sauvegardes"
    assert sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file()) == [".ssh/authorized_keys", "dump.sql"]
    assert not (dest / "lien").exists()
    [cred] = gpp.parse(None, capfd.readouterr().out, ws.load()).creds
    assert (cred.secret, cred.source) == ("RsyncPass1", "fichier rapatrié (rsync/sauvegardes/dump.sql)")
