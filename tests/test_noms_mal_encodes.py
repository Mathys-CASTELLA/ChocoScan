"""Fichiers dont le nom n'est pas en UTF-8 (partage Windows, archive, FTP) : ils restent utilisables."""

import base64
import json
import os
import sys
import zlib
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from chocoscan import sessions
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="noms de fichiers en octets libres : Linux seulement")

H = {"X-Token": "t"}
NAME = b"R\xe9seau/acc\xe8s.txt"                       # « Réseau/accès.txt » écrit en latin-1
FIREFOX = Path(__file__).parent / "fixtures" / "firefox_nss.json"


@pytest.fixture
def client():
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
        yield c


def drop(folder: Path, name: bytes, data: bytes = b"bob:Azerty2024!") -> Path:
    path = Path(os.fsdecode(os.path.join(os.fsencode(folder), name)))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def test_loot_lists_downloads_and_deletes_it(client):
    path = drop(Workspace("box").dir / "loot", NAME)
    files = client.get("/api/workspaces/box/loot", headers=H).json()["files"]
    assert [f["name"] for f in files] == ["Réseau/accès.txt"]
    assert Path(files[0]["path"]).read_bytes() == b"bob:Azerty2024!"      # « Analyser » et « Casser » reçoivent ce chemin
    url = f"/api/workspaces/box/loot/file?file={quote(files[0]['name'])}"
    assert client.get(url, headers=H).content == b"bob:Azerty2024!"
    assert client.delete(url, headers=H).status_code == 200
    assert not path.exists()
    assert client.get(url, headers=H).status_code == 404


def test_file_hub_and_tickets_stay_readable(client):
    ws = Workspace("box")
    drop(ws.dir / "files", b"outil\xe9.exe")
    drop(ws.dir / "kerberos", b"andr\xe9.ccache")
    hub = client.get("/api/workspaces/box/filehub", headers=H)
    assert [f["name"] for f in hub.json()["files"]] == ["outilé.exe"]
    url = f"/api/workspaces/box/filehub/download?file={quote('outilé.exe')}"
    assert client.get(url, headers=H).status_code == 200
    tickets = client.get("/api/workspaces/box/kerberos", headers=H)
    assert [t["name"] for t in tickets.json()["tickets"]] == ["andré.ccache"]


def test_firefox_profile_in_such_a_folder_is_decrypted(client):
    profile = json.loads(FIREFOX.read_text())["profils"]["firefox-75"]
    for name, packed in (profile["key"], profile["logins"]):
        drop(Workspace("box").dir / "loot", b"Andr\xe9/" + name.encode(), zlib.decompress(base64.b85decode(packed)))
    found = client.get("/api/workspaces/box/firefox/profiles", headers=H).json()["files"]
    body = {"key": found["key4"][0]["name"], "logins": found["logins_json"][0]["name"], "password": ""}
    assert body["key"] == "André/key4.db"
    r = client.post("/api/workspaces/box/firefox/decrypt", headers=H, json=body)
    assert r.status_code == 200 and r.json()["added"] >= 1


def test_session_backup_keeps_it():
    ws = Workspace("box")
    ws.create("10.10.11.5")
    drop(ws.dir / "loot", NAME)
    saved = sessions.save(ws, "avant")
    sessions.restore("box", saved["id"], into="copie")
    assert (Workspace("copie").dir / "loot" / "Réseau" / "accès.txt").read_bytes() == b"bob:Azerty2024!"
