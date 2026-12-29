"""Les commandes SSH du catalogue, devant une machine jamais vue."""
from __future__ import annotations

import shlex
import shutil
import socket
import subprocess
import time

import pytest

from chocoscan.registry import build_argv, load_registry

SSH = sorted(t.id for t in load_registry().tools.values() if t.needs == "ssh")
VALUES = {"target": "127.0.0.1", "user": "personne", "ssh_port": "22", "socks_port": "0", "fwd_port": "0",
          "fwd_to": "127.0.0.1:1", "remote_port": "0", "back_to": "127.0.0.1:1"}


def test_les_cles_de_machine_ne_sont_pas_retenues():
    """« none » ne veut pas dire « n'enregistre rien » : ssh refuse alors toute machine qu'il ne connaît pas."""
    assert len(SSH) >= 5
    for tool in SSH:
        assert "UserKnownHostsFile=/dev/null" in shlex.split(load_registry().get(tool).cmd), tool


@pytest.fixture
def sshd(tmp_path):
    """Un vrai serveur SSH sur cette machine, avec une clé neuve. Personne ne peut s'y connecter."""
    exe = shutil.which("sshd", path="/usr/sbin:/usr/local/sbin:/usr/bin")
    if not exe or not shutil.which("ssh") or not shutil.which("ssh-keygen"):
        pytest.skip("pas de serveur SSH ici")
    key, conf = tmp_path / "cle", tmp_path / "conf"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, timeout=20)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    conf.write_text(f"HostKey {key}\nPort {port}\nListenAddress 127.0.0.1\nPidFile none\nUsePAM no\n"
                    "PasswordAuthentication no\nPubkeyAuthentication no\n", encoding="utf-8")
    proc = subprocess.Popen([exe, "-D", "-e", "-f", str(conf)], stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            if proc.poll() is not None:
                pytest.skip("le serveur SSH ne démarre pas ici")
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
        yield port
    finally:
        proc.terminate()
        proc.wait(10)


@pytest.mark.parametrize("tool", SSH)
def test_une_machine_nouvelle_est_acceptee(sshd, tool, tmp_path):
    argv = build_argv(load_registry().get(tool), {**VALUES, "ssh_key": str(tmp_path / "cle")}, [], "ctf", "", 0)
    argv[1:1] = ["-F", "none", "-p", str(sshd), "-o", "BatchMode=yes"]
    out = subprocess.run(argv, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL).stderr
    assert "Host key verification failed" not in out and "Permission denied" in out      # arrivé jusqu'à l'identification
