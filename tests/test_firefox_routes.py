"""Déchiffrer un profil Firefox rapatrié dans le butin, directement depuis l'interface (routes)."""

import json

import pytest
from fastapi.testclient import TestClient

from chocoscan.server import create_app
from chocoscan.workspace import Workspace
from firefox_fixtures import build_key4_db, build_logins_json

H = {"X-Token": "t"}


@pytest.fixture
def client():
    Workspace("box").create("127.0.0.1", domain="box.htb")
    return TestClient(create_app(token="t"))


def _loot_dir():
    return Workspace("box").dir / "loot"


def test_profiles_groups_files_even_when_renamed(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    master = build_key4_db(loot / "key4-2.db")              # nom de doublon, comme loot.save()
    build_logins_json(loot / "logins-2.json", master, [("https://a.htb", "u", "p")])
    r = client.get("/api/workspaces/box/firefox/profiles", headers=H)
    assert r.status_code == 200, r.text
    files = r.json()["files"]
    assert files["key4"] == [{"name": "key4-2.db", "path": str(loot / "key4-2.db")}]
    assert files["logins_json"] == [{"name": "logins-2.json", "path": str(loot / "logins-2.json")}]


def test_decrypt_no_primary_password(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    master = build_key4_db(loot / "key4.db", algo="aes")
    build_logins_json(loot / "logins.json", master, [
        ("https://site.htb", "admin", "P@ss1"), ("https://autre.htb", "bob", "hunter2")])
    r = client.post("/api/workspaces/box/firefox/decrypt", headers=H,
                    json={"key": "key4.db", "logins": "logins.json", "password": ""})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["added"] == 2
    assert {"hostname": "https://site.htb", "user": "admin", "password": "P@ss1"} in data["logins"]

    # Rangé dans le butin
    saved = loot / data["saved_as"]
    assert saved.exists()
    assert json.loads(saved.read_text()) == data["logins"]

    # Fusionné dans les identifiants (Identifiants)
    creds = Workspace("box").load().creds
    assert ("admin", "P@ss1", "https://site.htb") in {(c.user, c.secret, c.service) for c in creds}

    # Un deuxième déchiffrement ne duplique pas les identifiants
    r2 = client.post("/api/workspaces/box/firefox/decrypt", headers=H,
                     json={"key": "key4.db", "logins": "logins.json", "password": ""})
    assert r2.json()["added"] == 0
    assert len(Workspace("box").load().creds) == 2


def test_decrypt_requires_primary_password(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    master = build_key4_db(loot / "key4.db", password="hunter2")
    build_logins_json(loot / "logins.json", master, [("https://a.htb", "root", "toor")])

    r = client.post("/api/workspaces/box/firefox/decrypt", headers=H,
                    json={"key": "key4.db", "logins": "logins.json", "password": ""})
    assert r.status_code == 401

    r = client.post("/api/workspaces/box/firefox/decrypt", headers=H,
                    json={"key": "key4.db", "logins": "logins.json", "password": "mauvais"})
    assert r.status_code == 401

    r = client.post("/api/workspaces/box/firefox/decrypt", headers=H,
                    json={"key": "key4.db", "logins": "logins.json", "password": "hunter2"})
    assert r.status_code == 200, r.text
    assert r.json()["logins"] == [{"hostname": "https://a.htb", "user": "root", "password": "toor"}]


def test_decrypt_enc_type_0(client):
    """Vu par Mathys sur un profil HTB : encType 0, pas de Primary Password à essayer du tout."""
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    master = build_key4_db(loot / "key4.db")
    build_logins_json(loot / "logins.json", master, [("https://x.htb", "user", "pwd123")], enc_type=0)
    r = client.post("/api/workspaces/box/firefox/decrypt", headers=H,
                    json={"key": "key4.db", "logins": "logins.json"})
    assert r.status_code == 200, r.text
    assert r.json()["logins"] == [{"hostname": "https://x.htb", "user": "user", "password": "pwd123"}]


def test_decrypt_unknown_file_is_404(client):
    r = client.post("/api/workspaces/box/firefox/decrypt", headers=H,
                    json={"key": "nope.db", "logins": "nope.json", "password": ""})
    assert r.status_code == 404


def test_decrypt_not_a_profile_is_400(client):
    loot = _loot_dir()
    loot.mkdir(parents=True, exist_ok=True)
    (loot / "a.txt").write_text("x")
    (loot / "b.txt").write_text("y")
    r = client.post("/api/workspaces/box/firefox/decrypt", headers=H,
                    json={"key": "a.txt", "logins": "b.txt", "password": ""})
    assert r.status_code == 400


def test_profiles_endpoint_requires_token(client):
    assert client.get("/api/workspaces/box/firefox/profiles").status_code in (401, 403)
