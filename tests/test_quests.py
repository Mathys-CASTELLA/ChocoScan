"""Quêtes après l'accès : la sonde alimente des missions à valider, la ligne principale suit le parcours."""
import time

import pytest
from fastapi.testclient import TestClient

from chocoscan import quests
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Entry, State, Workspace

H = {"X-Token": "t"}
API = "/api/workspaces/box"

PROBE = (
    "uid=1000(www) gid=1000(www) groups=1000(www),999(docker)\n"
    "==SUDO==\n(root) NOPASSWD: /usr/bin/find\n"
    "==SUID==\n/usr/bin/bash\n/usr/bin/mount\n"
    "==CRON==\n* * * * * root /opt/clean.sh\n"
    "==NET==\nLISTEN 0 128 127.0.0.1:8080 0.0.0.0:*\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
    "==CONTAINER==\n-rwxr-xr-x 1 root root 0 /.dockerenv\n"
)


def st(**kw):
    return State("box", "10.10.10.5", **kw)


def probed(**kw):
    s = st(**kw)
    s.privesc = {"ts": time.time(), "os": "linux", "raw": PROBE, "summary": "",
                 "findings": [{"kind": "sudo", "title": "sudo NOPASSWD: find (root)", "severity": "high",
                               "why": "sans mot de passe", "evidence": "/usr/bin/find", "ref": "x"},
                              {"kind": "suid", "title": "SUID bash", "severity": "high", "why": "shell -p",
                               "evidence": "/usr/bin/bash", "ref": ""},
                              {"kind": "group", "title": "Groupe docker", "severity": "high",
                               "why": "root via volume", "evidence": "", "ref": ""}]}
    return s


# ── Moteur ────────────────────────────────────────────────────────────────────

def test_ligne_principale_progresse_avec_le_parcours():
    s = st()
    r = quests.build(s, [])
    assert r["main_done"] == 0 and r["current"].startswith("Prendre pied")
    # Un shell connecté valide le pied-à-terre, et désigne l'étape suivante
    r = quests.build(s, [{"connected": True}])
    assert next(q for q in r["quests"] if q["id"] == "main:foothold")["status"] == "done"
    assert r["current"].startswith("Stabiliser") or r["current"].startswith("Lire le flag")
    # Flags : user puis root
    s.journal = [Entry(id="1", ts=1, kind="flag", text="user.txt", detail="a" * 32, phase="access")]
    u = next(q for q in quests.build(s, [{"connected": True}])["quests"] if q["id"] == "main:user")
    assert u["status"] == "done"
    s.journal.append(Entry(id="2", ts=2, kind="flag", text="root.txt", detail="b" * 32, phase="post"))
    r = quests.build(s, [{"connected": True}])
    assert next(q for q in r["quests"] if q["id"] == "main:root")["status"] == "done"
    assert "à toi" in r["current"]


def test_chaque_piste_a_sa_commande():
    r = quests.build(probed(), [{"connected": True}])
    cmd = {q["title"]: q["command"] for q in r["quests"]}
    assert "find . -exec /bin/sh" in cmd["sudo NOPASSWD: find (root)"]
    assert cmd["SUID bash"] == "/usr/bin/bash -p"
    assert "chroot /mnt" in cmd["Groupe docker"]
    titles = [q["title"] for q in r["quests"]]
    assert any("conteneur" in t.lower() for t in titles)
    assert any("8080" in t for t in titles)              # port interne, pas le 22 public
    assert not any(":22" in q["command"] for q in r["quests"] if "interne" in q["title"].lower())
    assert any("cron" in t.lower() and "clean.sh" in t for t in titles)


def test_mot_de_passe_devient_une_quete():
    s = probed()
    s.creds = [Cred(id="c1", user="bob", secret="Winter2024!", kind="mot de passe", source="loot")]
    q = next(q for q in quests.build(s, [])["quests"] if q["cat"] == "creds")
    assert "bob" in q["title"] and "su bob" in q["command"]


def test_cocher_et_masquer_une_quete_secondaire():
    s = probed()
    quests.toggle(s, "side:cred:x", True)
    quests.toggle(s, "side:suid:SUID bash", True)
    assert next(q for q in quests.build(s, [])["quests"] if q["id"] == "side:suid:SUID bash")["status"] == "done"
    quests.hide(s, "side:suid:SUID bash")
    ids = [q["id"] for q in quests.build(s, [])["quests"]]
    assert "side:suid:SUID bash" not in ids
    for bad in ("main:root", "main:user"):
        with pytest.raises(ValueError):
            quests.toggle(s, bad, True)
        with pytest.raises(ValueError):
            quests.hide(s, bad)


# ── API ───────────────────────────────────────────────────────────────────────

@pytest.fixture
def client():
    Workspace("box").create("10.10.10.5")
    return TestClient(create_app("t"))


def test_api_probe_puis_quetes_persistees(client):
    r = client.post(f"{API}/quests/probe", headers=H, json={"text": PROBE, "os": "linux"})
    assert r.status_code == 200, r.text
    titles = [q["title"] for q in r.json()["quests"]]
    assert any("find" in t for t in titles) and any("docker" in t.lower() for t in titles)
    # La sonde est gardée : on retrouve les quêtes sans re-sonder
    again = client.get(f"{API}/quests", headers=H).json()
    assert [q["title"] for q in again["quests"]] == titles
    assert Workspace("box").load().privesc["findings"]

    side = next(q for q in again["quests"] if q["line"] == "side")
    assert client.post(f"{API}/quests/{side['id']}", headers=H, json={"done": True}).status_code == 200
    assert next(q for q in client.get(f"{API}/quests", headers=H).json()["quests"] if q["id"] == side["id"])["status"] == "done"
    assert client.delete(f"{API}/quests/{side['id']}", headers=H).status_code == 200
    assert side["id"] not in [q["id"] for q in client.get(f"{API}/quests", headers=H).json()["quests"]]
    # Une quête principale ne se touche pas à la main
    assert client.post(f"{API}/quests/main:root", headers=H, json={"done": True}).status_code == 400


def test_api_probe_refuse_sortie_enorme(client):
    assert client.post(f"{API}/quests/probe", headers=H, json={"text": "x" * 500_001}).status_code == 400


def test_ancien_workspace_sans_quetes_ni_sonde():
    s = State.from_dict({"name": "box", "target": "10.0.0.1"})
    assert s.privesc == {} and s.quest_done == []
    r = quests.build(s, [])
    assert r["main_total"] == 5 and all(q["line"] == "main" for q in r["quests"])
