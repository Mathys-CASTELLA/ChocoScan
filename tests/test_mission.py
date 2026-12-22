"""Mission : coffre d'identifiants commun à plusieurs cibles et carte du chemin d'attaque."""
import pytest
from fastapi.testclient import TestClient

from chocoscan import mission
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Workspace

H = {"X-Token": "t"}


@pytest.fixture
def client():
    with TestClient(create_app("t")) as c:
        yield c


def new(client, name, target, **kw):
    return client.post("/api/workspaces", headers=H, json={"name": name, "target": target, **kw})


def cred(ws, cid, user, secret="Choco123!", **kw):
    Workspace(ws).update(lambda st: st.creds.append(Cred(id=cid, user=user, secret=secret, **kw)))


def view(client, name):
    return client.get(f"/api/workspaces/{name}/mission", headers=H).json()


def test_cible_atteinte_par_pivot_cree_la_mission_pour_les_deux(client):
    new(client, "web", "10.10.11.5")
    r = new(client, "dc", "172.16.1.10", via="web")
    assert r.status_code == 201 and r.json()["mission"] == "web" and r.json()["via"] == "web"
    assert Workspace("web").load().mission == "web"
    new(client, "sql", "172.16.1.20", via="dc")
    v = view(client, "web")
    assert [(n["name"], n["depth"], n["parent"]) for n in v["nodes"]] == [("web", 0, ""), ("dc", 1, "web"), ("sql", 2, "dc")]
    assert {(e["from"], e["to"], e["kind"]) for e in v["edges"]} == {("web", "dc", "pivot"), ("dc", "sql", "pivot")}


def test_coffre_sans_doublon_et_copie_a_tester(client):
    new(client, "web", "10.10.11.5", mission="Choco Corp")
    new(client, "dc", "10.10.11.6", mission="Choco Corp")
    new(client, "autre", "10.10.11.7")
    cred("web", "aaaaaaaa", "svc_sql", source="config.php", valid=True)
    cred("autre", "bbbbbbbb", "secret_ailleurs")
    v = view(client, "dc")
    assert [i["user"] for i in v["vault"]] == ["svc_sql"] and v["vault"][0]["here"] is False
    url = "/api/workspaces/dc/mission/creds"
    assert client.post(url, headers=H, json={"refs": [["web", "aaaaaaaa"]]}).json() == {"added": 1}
    assert client.post(url, headers=H, json={"refs": [["web", "aaaaaaaa"]]}).json() == {"added": 0}
    copy = Workspace("dc").load().creds[0]
    assert copy.valid is None and copy.source == "mission · web (config.php)"
    assert len(view(client, "dc")["vault"]) == 1
    # une cible hors de la mission n'est jamais lisible par ce biais
    assert client.post(url, headers=H, json={"refs": [["autre", "bbbbbbbb"]]}).status_code == 400
    assert client.post("/api/workspaces/autre/mission/creds", headers=H, json={"refs": [["web", "aaaaaaaa"]]}).status_code == 400


def test_identifiant_valide_ailleurs_trace_le_chemin(client):
    for name, ip in (("web", "10.10.11.5"), ("dc", "10.10.11.6")):
        new(client, name, ip, mission="corp")
    cred("web", "aaaaaaaa", "admin", source="config.php")
    client.post("/api/workspaces/dc/mission/creds", headers=H, json={"refs": [["web", "aaaaaaaa"]]})
    assert view(client, "dc")["edges"] == []                          # copié mais pas testé : aucun lien
    Workspace("dc").update(lambda st: setattr(st.creds[0], "valid", True))
    assert view(client, "dc")["edges"] == [{"from": "web", "to": "dc", "kind": "cred", "label": "admin"}]
    maps = client.get("/api/overview", headers=H).json()["missions"]
    assert [(m["mission"], len(m["nodes"])) for m in maps] == [("corp", 2)]
    assert "Choco123!" not in str(maps)                               # la carte ne montre aucun secret


def test_identifiants_croises_ne_bouclent_pas(client):
    for name, ip in (("a", "10.0.0.1"), ("b", "10.0.0.2")):
        new(client, name, ip, mission="corp")
    cred("a", "aaaaaaaa", "u1", "s1", source="x")
    cred("b", "bbbbbbbb", "u1", "s1", source=mission.ORIGIN + "a", valid=True)
    cred("b", "cccccccc", "u2", "s2", source="y")
    cred("a", "dddddddd", "u2", "s2", source=mission.ORIGIN + "b", valid=True)
    v = view(client, "a")
    assert len(v["edges"]) == 2 and sorted(n["depth"] for n in v["nodes"]) == [0, 1]


def test_boucle_de_pivot_et_cible_inconnue_refusees(client):
    new(client, "a", "10.0.0.1")
    new(client, "b", "10.0.0.2", via="a")
    put = lambda n, **b: client.put(f"/api/workspaces/{n}/mission", headers=H, json=b)
    assert put("a", via="b").status_code == 400 and put("a", via="a").status_code == 400
    assert put("a", via="fantome").status_code == 400 and put("a", mission="x" * 61).status_code == 400
    assert new(client, "c", "10.0.0.3", via="fantome").status_code == 400 and not Workspace("c").exists()
    # changer de mission coupe le lien avec l'ancienne machine de passage
    assert put("b", mission="ailleurs").json() == {"mission": "ailleurs", "via": ""}
    assert put("b", mission="").json() == {"mission": "", "via": ""}


def test_cible_de_passage_supprimee_ou_abimee(client):
    new(client, "a", "10.0.0.1")
    new(client, "b", "10.0.0.2", via="a")
    Workspace("a").state_file.write_text("{abîmé", encoding="utf-8")
    v = view(client, "b")
    assert [n["name"] for n in v["nodes"]] == ["b"] and v["edges"] == []
    assert client.get("/api/overview", headers=H).status_code == 200
