"""Butin : rapatrier un fichier de la cible par la console (base64 entre marqueurs)."""

import base64
import os

import pytest
from fastapi.testclient import TestClient

from chocoscan import loot
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

H = {"X-Token": "t"}


def console_output(name: str, data: bytes, os_name: str = "linux") -> str:
    """Simule ce que le shell imprime : l'écho de la commande puis le vrai bloc."""
    g = loot.grab_command(f"/path/to/{name}", os_name)
    b64 = base64.b64encode(data).decode()
    # 1) l'écho de la commande (porte « CHOCO»«LOOT » coupé : ne doit PAS être décodé)
    # 2) le bloc réellement imprimé par la cible
    return f"$ {g['cmd']}\n{loot.START}:{name}\n{b64}\n{loot.END}\nuser@box:~$ "


# ── grab_command ──────────────────────────────────────────────────────────────

def test_grab_command_linux_reads_only():
    g = loot.grab_command("/etc/passwd", "linux")
    assert g["name"] == "passwd"
    assert "base64" in g["cmd"]
    for bad in ("rm ", "> /", "mv ", "dd "):
        assert bad not in g["cmd"]


def test_grab_command_windows():
    g = loot.grab_command("C:\\Users\\admin\\langflow.db", "windows")
    assert g["name"] == "langflow.db"
    assert "ToBase64String" in g["cmd"]


def test_grab_command_echo_does_not_contain_whole_marker():
    """L'écho de la commande ne doit pas porter le marqueur entier, sinon il serait décodé."""
    cmd = loot.grab_command("/tmp/f", "linux")["cmd"]
    assert loot.START not in cmd and loot.END not in cmd


def test_grab_command_rejects_bad_paths():
    for bad in ("", "x" * 2000, "/tmp/a\nb", "/tmp/it's"):
        with pytest.raises(ValueError):
            loot.grab_command(bad)


def test_safe_name():
    assert loot.safe_name("/var/www/../../etc/shadow") == "shadow"
    assert loot.safe_name("C:\\Windows\\sam") == "sam"
    assert loot.safe_name("") == "fichier"
    assert loot.safe_name("...") == "fichier"


# ── extract ─────────────────────────────────────────────────────────────────

def test_extract_roundtrip_binary():
    data = bytes(range(256)) * 10          # binaire non-UTF-8
    files = loot.extract(console_output("blob.bin", data))
    assert len(files) == 1
    assert files[0]["data"] == data
    assert files[0]["size"] == len(data)


def test_extract_ignores_command_echo():
    """Un seul fichier décodé même si l'écho de la commande traîne dans la sortie."""
    files = loot.extract(console_output("f.db", b"sqlite-ish-bytes"))
    assert len(files) == 1 and files[0]["name"] == "f.db"


def test_extract_strips_ansi_and_crlf():
    data = b"hello world, loot!"
    b64 = base64.b64encode(data).decode()
    # couleurs ANSI autour du bloc + retours Windows
    text = f"\x1b[32m{loot.START}:x.txt\x1b[0m\r\n{b64}\r\n{loot.END}\r\n"
    files = loot.extract(text)
    assert files[0]["data"] == data


def test_extract_bad_base64_reports_error():
    text = f"{loot.START}:x\n!!!not base64!!!\n{loot.END}"
    files = loot.extract(text)
    assert files[0].get("error")


def test_extract_empty_block():
    text = f"{loot.START}:missing.db\n\n{loot.END}"
    files = loot.extract(text)
    assert "n'existe pas" in files[0]["error"]


def test_extract_too_big():
    data = b"A" * 100
    files = loot.extract(console_output("big", data), max_file=10)
    assert "trop gros" in files[0]["error"]


def test_extract_nothing():
    assert loot.extract("rien à voir ici") == []
    assert loot.extract("") == []


# ── save / listing / path_in_loot ─────────────────────────────────────────────

def test_save_no_overwrite_and_perms():
    ws = Workspace("box")
    ws.create("127.0.0.1")
    p1 = loot.save(ws, "x.db", b"one")
    p2 = loot.save(ws, "x.db", b"two")
    assert p1.name == "x.db" and p2.name == "x-2.db"
    assert p1.read_bytes() == b"one" and p2.read_bytes() == b"two"
    if os.name == "posix":              # Windows n'honore pas les bits POSIX ; chmod y est sans effet
        assert (p1.stat().st_mode & 0o777) == 0o600


def test_path_in_loot_blocks_traversal():
    ws = Workspace("box")
    ws.create("127.0.0.1")
    loot.save(ws, "ok.txt", b"x")
    assert loot.path_in_loot(ws, "ok.txt") is not None
    assert loot.path_in_loot(ws, "../../state.json") is None
    assert loot.path_in_loot(ws, "nope.txt") is None


# ── Endpoints ─────────────────────────────────────────────────────────────────

@pytest.fixture
def client():
    Workspace("box").create("127.0.0.1", domain="box.htb")
    return TestClient(create_app(token="t"))


def test_endpoint_grab_command(client):
    r = client.get("/api/postexploit/grab-command", params={"path": "/etc/shadow"}, headers=H)
    assert r.status_code == 200 and r.json()["name"] == "shadow"
    assert client.get("/api/postexploit/grab-command", params={"path": ""}, headers=H).status_code == 400


def test_endpoint_grab_decodes_and_saves(client):
    data = b"\x00\x01\x02 secret db bytes"
    r = client.post("/api/workspaces/box/loot/grab", headers=H,
                    json={"text": console_output("langflow.db", data)})
    assert r.status_code == 200, r.text
    assert r.json()["saved"][0]["name"] == "langflow.db"
    # listé, puis téléchargeable à l'identique
    files = client.get("/api/workspaces/box/loot", headers=H).json()["files"]
    assert any(f["name"] == "langflow.db" for f in files)
    dl = client.get("/api/workspaces/box/loot/file", params={"file": "langflow.db"}, headers=H)
    assert dl.status_code == 200 and dl.content == data


def test_endpoint_grab_no_block_is_404(client):
    r = client.post("/api/workspaces/box/loot/grab", headers=H, json={"text": "pas de bloc"})
    assert r.status_code == 404


def test_endpoint_loot_file_traversal_404(client):
    r = client.get("/api/workspaces/box/loot/file", params={"file": "../state.json"}, headers=H)
    assert r.status_code == 404


def test_endpoint_requires_token(client):
    assert client.get("/api/workspaces/box/loot").status_code in (401, 403)
