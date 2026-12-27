"""Cassage du Primary Password d'un profil Firefox : outil « firefox-crack », parseur, et outil
bien déclaré dans le registre (même mécanique que crack-file / crack-hash, sans aucun binaire
externe : voir chocoscan/nsscrypt.py)."""

import time

import pytest
from fastapi.testclient import TestClient

from chocoscan.parsers import get_parser
from chocoscan.registry import load_registry
from chocoscan.server import create_app
from chocoscan.workspace import State, Workspace
from firefox_fixtures import build_key4_db

H = {"X-Token": "t"}


def test_firefox_crack_registered():
    tool = load_registry().get("firefox-crack")
    assert tool.needs == ""              # pur Python : aucun binaire externe
    assert tool.phase == "access"
    assert tool.installed                # jamais « non installé » : rien à installer


def test_firefoxcrack_parser_adds_cred(tmp_path):
    st = State(name="b", target="x")
    base = tmp_path / "job"
    console = ("$ type détecté : key4.db (profil récent)\n"
              "CHOCOSCAN_FIREFOX_CRACKED:key4.db:hunter2\n")
    r = get_parser("firefoxcrack")(base, console, st)
    assert len(r.creds) == 1
    c = r.creds[0]
    assert (c.secret, c.kind, c.service) == ("hunter2", "mot de passe", "firefox")
    assert "key4.db" in c.source


def test_firefoxcrack_parser_no_match():
    assert get_parser("firefoxcrack")(None, "rien trouvé ici", None).creds == []


def test_firefox_crack_real_job_pure_python(isolated_home):
    """Job complet (vraie subprocess chocoscan firefox-crack), sans aucun faux binaire : le
    cassage se fait entièrement en Python contre le profil rapatrié."""
    loot = isolated_home / "workspaces" / "box" / "loot"
    loot.mkdir(parents=True)
    build_key4_db(loot / "key4.db", password="hunter2", algo="aes")
    wl = isolated_home / "wordlist.txt"
    wl.write_text("123456\npassword\nhunter2\n")

    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.5"})
        files = c.get("/api/workspaces/box/loot", headers=H).json()["files"]
        key4 = next(f for f in files if f["name"] == "key4.db")
        c.post("/api/workspaces/box/jobs", headers=H, json={
            "tool": "firefox-crack", "values": {"loot_file": key4["path"], "wordlist_passwords": str(wl)}})
        for _ in range(100):
            jobs = c.get("/api/workspaces/box/jobs", headers=H).json()
            if jobs[0]["status"] != "running" and jobs[0]["parsed"]:
                break
            time.sleep(0.1)
        assert jobs[0]["status"] == "done", jobs[0]
        creds = Workspace("box").load().creds
        assert ("hunter2", "mot de passe", "firefox") in {(x.secret, x.kind, x.service) for x in creds}
