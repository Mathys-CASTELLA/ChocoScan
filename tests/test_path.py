"""Le chemin d'attaque : toi, la cible, puis son réseau."""
from fastapi.testclient import TestClient

from chocoscan import pivot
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
