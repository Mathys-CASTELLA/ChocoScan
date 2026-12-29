"""Déchiffrer un « Login Data » Chrome/Chromium rapatrié dans le butin, directement depuis
l'interface (routes) — cas Linux sans trousseau de bureau, pas de mot de passe à fournir."""

import json

import pytest
from fastapi.testclient import TestClient

from chocoscan.server import create_app
from chocoscan.workspace import Workspace
from chrome_fixtures import build_login_data, encrypt_v10

H = {"X-Token": "t"}


@pytest.fixture
def client():
    Workspace("box").create("127.0.0.1", domain="box.htb")
    return TestClient(create_app(token="t"))


def _loot_dir():
    return Workspace("box").dir / "loot"


def test_files_recognizes_login_data_even_when_renamed(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    build_login_data(loot / "Login Data.bak", [("https://a.htb", "u", encrypt_v10(b"p"))])
    r = client.get("/api/workspaces/box/chrome/files", headers=H)
    assert r.status_code == 200, r.text
    assert r.json()["files"] == [{"name": "Login Data.bak", "path": str(loot / "Login Data.bak")}]


def test_decrypt_merges_credentials(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    build_login_data(loot / "Login Data", [
        ("http://10.10.10.5/login", "admin", encrypt_v10(b"P@ssw0rd!")),
        ("https://internal.htb/", "bob", encrypt_v10(b"hunter2")),
    ])
    r = client.post("/api/workspaces/box/chrome/decrypt", headers=H, json={"file": "Login Data"})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["added"] == 2
    assert {"url": "http://10.10.10.5/login", "user": "admin", "password": "P@ssw0rd!"} in data["logins"]

    saved = loot / data["saved_as"]
    assert saved.exists()
    assert json.loads(saved.read_text()) == data["logins"]

    creds = Workspace("box").load().creds
    assert ("admin", "P@ssw0rd!", "http://10.10.10.5/login") in {(c.user, c.secret, c.service) for c in creds}

    r2 = client.post("/api/workspaces/box/chrome/decrypt", headers=H, json={"file": "Login Data"})
    assert r2.json()["added"] == 0
    assert len(Workspace("box").load().creds) == 2


def test_decrypt_out_of_scope_rows_are_reported_not_added(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    build_login_data(loot / "Login Data", [
        ("https://ok.htb", "good", encrypt_v10(b"ca-marche")),
        ("https://win.htb", "winuser", b"v20" + b"X" * 32),
    ])
    r = client.post("/api/workspaces/box/chrome/decrypt", headers=H, json={"file": "Login Data"})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["added"] == 1
    assert any("error" in l for l in data["logins"])


def test_decrypt_unknown_file_is_404(client):
    r = client.post("/api/workspaces/box/chrome/decrypt", headers=H, json={"file": "nope"})
    assert r.status_code == 404


def test_decrypt_not_a_login_data_file_is_400(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    (loot / "a.txt").write_text("rien à voir")
    r = client.post("/api/workspaces/box/chrome/decrypt", headers=H, json={"file": "a.txt"})
    assert r.status_code == 400


def test_files_endpoint_requires_token(client):
    assert client.get("/api/workspaces/box/chrome/files").status_code in (401, 403)


def test_decrypt_damaged_database_is_400(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    build_login_data(loot / "Login Data", [(f"https://{'x' * 300}/{i}", "bob", encrypt_v10(b"p")) for i in range(100)])
    data = (loot / "Login Data").read_bytes()
    (loot / "Login Data").write_bytes(data[:-8192] + b"\xff" * 8192)
    r = client.post("/api/workspaces/box/chrome/decrypt", headers=H, json={"file": "Login Data"})
    assert r.status_code == 400 and "abîmée" in r.json()["detail"]
