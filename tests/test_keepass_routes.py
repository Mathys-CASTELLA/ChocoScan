"""Ouvrir une base KeePass (.kdbx) rapatriée dans le butin, directement depuis l'interface (routes)."""

import json

import pytest
from fastapi.testclient import TestClient

from chocoscan.server import create_app
from chocoscan.workspace import Workspace
from kdbx_fixtures import build_kdbx4

H = {"X-Token": "t"}

ENTRIES = [{"title": "HTB box", "user": "admin", "password": "S3cr3t!", "url": "http://10.10.10.1"}]


@pytest.fixture
def client():
    Workspace("box").create("127.0.0.1", domain="box.htb")
    return TestClient(create_app(token="t"))


def _loot_dir():
    return Workspace("box").dir / "loot"


def test_files_recognizes_kdbx_even_when_renamed(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    build_kdbx4(loot / "vault-2.kdbx", "pw", ENTRIES)
    r = client.get("/api/workspaces/box/keepass/files", headers=H)
    assert r.status_code == 200, r.text
    assert r.json()["files"] == [{"name": "vault-2.kdbx", "path": str(loot / "vault-2.kdbx")}]


def test_open_with_correct_password(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    build_kdbx4(loot / "vault.kdbx", "monmdp", ENTRIES)
    r = client.post("/api/workspaces/box/keepass/open", headers=H,
                    json={"file": "vault.kdbx", "password": "monmdp"})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["added"] == 1
    assert data["entries"] == ENTRIES

    saved = loot / data["saved_as"]
    assert saved.exists()
    assert json.loads(saved.read_text()) == data["entries"]

    creds = Workspace("box").load().creds
    assert ("admin", "S3cr3t!", "http://10.10.10.1") in {(c.user, c.secret, c.service) for c in creds}

    r2 = client.post("/api/workspaces/box/keepass/open", headers=H,
                     json={"file": "vault.kdbx", "password": "monmdp"})
    assert r2.json()["added"] == 0
    assert len(Workspace("box").load().creds) == 1


def test_open_wrong_password_is_401(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    build_kdbx4(loot / "vault.kdbx", "bonmdp", ENTRIES)
    r = client.post("/api/workspaces/box/keepass/open", headers=H,
                    json={"file": "vault.kdbx", "password": "mauvais"})
    assert r.status_code == 401


def test_open_unknown_file_is_404(client):
    r = client.post("/api/workspaces/box/keepass/open", headers=H,
                    json={"file": "nope.kdbx", "password": ""})
    assert r.status_code == 404


def test_open_not_a_kdbx_is_400(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    (loot / "a.txt").write_text("rien à voir")
    r = client.post("/api/workspaces/box/keepass/open", headers=H,
                    json={"file": "a.txt", "password": ""})
    assert r.status_code == 400


def test_files_endpoint_requires_token(client):
    assert client.get("/api/workspaces/box/keepass/files").status_code in (401, 403)
