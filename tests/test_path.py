"""Le chemin d'attaque : toi, la cible, puis son réseau."""
from fastapi.testclient import TestClient

from chocoscan import pivot, shells
from chocoscan.server import create_app
from chocoscan.workspace import Workspace


def test_avant_derriere_et_hotes_reperes(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    with TestClient(create_app("t")) as c:
        h = {"X-Token": "t"}
        c.post("/api/workspaces", headers=h, json={"name": "web", "target": "10.10.11.5"})
        c.post("/api/workspaces", headers=h, json={"name": "db", "target": "172.31.77.5", "via": "web"})
        text = ("eth1 UP 172.31.77.2/24\n172.31.77.5 dev eth1 lladdr 00:11:22:33:44:55 REACHABLE\n"
                "172.31.77.9 dev eth1 lladdr 00:11:22:33:44:66 REACHABLE\n")
        pivot.save_map(Workspace("web"), pivot.parse_network(text, []))

        got = c.get("/api/workspaces/web/path", headers=h).json()
        assert [(n["name"], n["parent"]) for n in got["nodes"]] == [("web", ""), ("db", "web")]
        assert [(e["from"], e["to"], e["kind"]) for e in got["edges"]] == [("web", "db", "pivot")]
        # La cible déjà créée et l'adresse de la machine elle-même ne sont pas répétées
        assert [t["ip"] for t in got["seen"]] == ["172.31.77.9"]

        got = c.get("/api/workspaces/db/path", headers=h).json()
        assert got["name"] == "db" and [n["name"] for n in got["nodes"]] == ["web", "db"] and got["seen"] == []

        c.post("/api/workspaces", headers=h, json={"name": "seule", "target": "10.10.11.9"})
        got = c.get("/api/workspaces/seule/path", headers=h).json()
        assert [n["name"] for n in got["nodes"]] == ["seule"] and got["edges"] == got["seen"] == []
        # Un tunnel debout sur une machine se voit sur sa case
        monkeypatch.setattr(pivot, "tunnels", lambda ws, jobs: {"up": int(ws.name == "web")})
        got = c.get("/api/workspaces/web/path", headers=h).json()
        assert [(n["name"], n["tunnel"], n["shell"]) for n in got["nodes"]] == [("web", True, None), ("db", False, None)]


def test_compte_du_shell():
    who = shells.current_account
    assert who("www-data@box:/var/www$ ") == "www-data"
    assert who("$ sudo su\nroot@box:/var/www# ") == "root"
    # Une invite recopiée dans un fichier ne compte pas : seule celle du bout de la console parle
    assert who("www-data@box:~$ cat note\nroot@kali:~# ./exploit\nwww-data@box:~$ ") == "www-data"
    assert who("$ id\nuid=33(www-data) gid=33\n$ sudo -i\nid\nuid=0(root) gid=0\n") == "root"
    assert who("C:\\>whoami\nnt authority\\system\n") == "nt authority\\system"
    assert who("total 4\ndrwxr-xr-x\n") == ""
    assert shells.is_root("root") and shells.is_root("nt authority\\system") and shells.is_root("corp\\Administrator")
    assert not shells.is_root("www-data") and not shells.is_root("")
