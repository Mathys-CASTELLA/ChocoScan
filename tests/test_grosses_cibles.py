"""Grosses cibles : seuls les nouveaux résultats repartent, et rien n'est relu sans raison."""
import json
import os
import shutil
import subprocess
import time
from dataclasses import asdict

import pytest
from fastapi.testclient import TestClient

from chocoscan import filecache
from chocoscan import workspace as workspace_mod
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Finding, Service, Workspace

from ui_source import JS

H = {"X-Token": "t"}


@pytest.fixture
def client():
    with TestClient(create_app("t")) as c:
        yield c


@pytest.fixture
def ws():
    ws = Workspace("grosse")
    ws.create("exemple.test", mode="bounty")

    def fill(st):
        st.findings = [Finding(source="ffuf", title=f"/p{i}", status=200) for i in range(5)]
        st.findings[1].proofs = [{"id": "p1", "ref": "r", "title": "t", "ts": 1.0, "request": "secret"}]
        st.services = [Service("10.0.0.1", 80, cpe=["cpe:/a:x:y"])]
        st.creds = [Cred(id="c1", user="bob", access={"ssh": "ok"})]
    ws.update(fill)
    return ws


def get(client, connus=None):
    r = client.get("/api/workspaces/grosse", headers=H, params={"connus": connus} if connus is not None else {})
    assert r.status_code == 200
    return r.json()


def age(ws):
    """Les fichiers tout juste écrits ne sont pas gardés en cache (voir filecache)."""
    old = time.time() - 60
    for p in ws.dir.iterdir():
        if p.is_file():
            os.utime(p, (old, old))


# ── Fiche : seulement les nouveaux résultats ──────────────────────────────────

def test_sans_parametre_tous_les_resultats_sont_renvoyes(client, ws):
    data = get(client)
    assert [f["title"] for f in data["findings"]] == [f"/p{i}" for i in range(5)]
    assert "findings_from" not in data


def test_seuls_les_resultats_ajoutes_repartent(client, ws):
    full = get(client)
    ws.update(lambda st: st.findings.append(Finding(source="ffuf", title="/nouveau")))
    part = get(client, full["findings_tag"])
    assert part["findings_from"] == 5
    assert [f["title"] for f in part["findings"]] == ["/nouveau"]
    again = get(client)
    assert full["findings"] + part["findings"] == again["findings"]
    assert part["findings_tag"] == again["findings_tag"]


def modify(st):
    st.findings[2].confidence = "confirmé"


def proof(st):
    st.findings[0].proofs = [{"id": "p2", "title": "preuve"}]


@pytest.mark.parametrize("change", [modify, proof, lambda st: st.findings.pop(0), lambda st: st.findings.pop(),
                                    lambda st: st.findings.reverse(), lambda st: st.findings.clear()])
def test_un_ancien_resultat_change_tout_repart(client, ws, change):
    tag = get(client)["findings_tag"]
    ws.update(change)
    data = get(client, tag)
    assert "findings_from" not in data
    assert data == get(client)


@pytest.mark.parametrize("tag", ["", "x", "5", "5-", "-1-abc", "5-abc", "99999-abc", "²-abc"])
def test_etiquette_inconnue_tout_repart(client, ws, tag):
    data = get(client, tag)
    assert "findings_from" not in data and len(data["findings"]) == 5


def test_to_dict_identique_a_asdict(ws):
    st = ws.load()
    assert json.dumps(st.to_dict()) == json.dumps(asdict(st))


@pytest.mark.skipif(not shutil.which("node"), reason="node absent")
def test_le_navigateur_recolle_les_resultats():
    src = JS
    fn = src[src.index("async function fetchState"):]
    fn = fn[:fn.index("\n}\n") + 3]
    script = """
const calls = [];
let answer;
const S = { ws: "a b", state: null };
const api = async (p) => { calls.push(p); return answer; };
%s
(async () => {
  answer = { findings: [1, 2], findings_tag: "2-aa" }; S.state = await fetchState(S.ws);
  answer = { findings: [3], findings_from: 2, findings_tag: "3-bb" }; S.state = await fetchState(S.ws);
  const joined = S.state;
  answer = { findings: [9], findings_tag: "1-cc" }; S.state = await fetchState(S.ws);
  console.log(JSON.stringify({ calls, joined, last: S.state }));
})();
""" % fn
    out = json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout)
    assert out["calls"] == ["/api/workspaces/a b", "/api/workspaces/a b?connus=2-aa", "/api/workspaces/a b?connus=3-bb"]
    assert out["joined"] == {"findings": [1, 2, 3], "findings_tag": "3-bb"}
    assert out["last"]["findings"] == [9]


# ── URLs et nouveautés : relues seulement si elles ont changé ─────────────────

def test_nombre_d_urls_suit_le_fichier_sans_le_relire(client, ws, monkeypatch):
    ws.add_endpoints(["https://exemple.test/a", "https://exemple.test/b"])
    age(ws)
    assert get(client)["endpoint_count"] == 2
    reads = []
    real = Workspace.endpoints
    monkeypatch.setattr(Workspace, "endpoints", lambda self: reads.append(1) or real(self))
    assert get(client)["endpoint_count"] == 2
    assert not reads
    ws.add_endpoints(["https://exemple.test/c"])
    assert get(client)["endpoint_count"] == 3


def news(client, **params):
    return client.get("/api/workspaces/grosse/nouveautes", headers=H, params=params).json()


def test_nouveautes_sans_relire_mais_toujours_a_jour(client, ws, monkeypatch):
    ws.add_endpoints(["https://a.exemple.test/1", "https://ailleurs.test/2"])
    age(ws)
    first = news(client)
    assert first["counts"] == {"subdomain": 0, "site": 0, "url": 1}
    reads = []
    real = Workspace.news
    monkeypatch.setattr(Workspace, "news", lambda self, *a, **k: reads.append(1) or real(self, *a, **k))
    assert news(client) == first and not reads
    # scope, exclusions, date de dernière visite et fichier : chacun compte
    ws.update(lambda st: st.scope.append("ailleurs.test"))
    assert news(client)["counts"]["url"] == 2
    ws.update(lambda st: st.exclude.append("a.exemple.test"))
    assert [e["item"] for e in news(client)["items"]["url"]] == ["https://ailleurs.test/2"]
    ws.add_endpoints(["https://ailleurs.test/3"])
    assert news(client)["counts"]["url"] == 2
    client.post("/api/workspaces/grosse/nouveautes/vu", headers=H)
    assert news(client)["counts"]["url"] == 0


def test_nouveautes_limite_differente_apres_mise_en_cache(client, ws):
    ws.add_endpoints([f"https://exemple.test/{i}" for i in range(9)])
    age(ws)
    assert len(news(client, limit=1)["items"]["url"]) == 1
    full = news(client, limit=5000)
    assert len(full["items"]["url"]) == full["counts"]["url"] == 9


@pytest.mark.parametrize("url", [
    "https://a.exemple.test/x?y=http://ailleurs.test/", "HTTP://A.Exemple.TEST:8080", "https://u:p@exemple.test/",
    "https://exemple.test\\@ailleurs.test/", "https://exemple.test\t.ailleurs.test/", "https://exemple.test#@x",
    "https://[::1]:80/a", "/redir?u=https://exemple.test/", "ftp://exemple.test/a", " https://exemple.test/", "https:///x",
    "https://exemple.test:abc/", "https://é.exemple.test/", "https://exemple.test?x", "https://"])
def test_url_host_comme_urlsplit(url):
    from urllib.parse import urlsplit
    assert workspace_mod.url_host(url) == urlsplit(url).hostname
    assert workspace_mod.url_host(url) == urlsplit(url).hostname      # et depuis le cache


def test_url_mal_formee_ne_casse_pas_le_workspace():
    # Un state.json restauré (ou écrit par une autre version) peut contenir une URL que
    # urlsplit() refuse (crochet IPv6 non fermé). from_dict doit la jeter : sinon elle reste
    # dans state.urls, et TOUT ce qui relit les URLs avec urlsplit plante (save, rapport
    # bounty, liste des captures…) — la cible devient alors impossible à ouvrir ou à exporter.
    from urllib.parse import urlsplit
    assert workspace_mod.url_host("http://[::1") is None               # le helper partagé ne lève pas
    st = workspace_mod.State.from_dict(
        {"name": "cassee", "target": "box.htb", "scope": ["box.htb"],
         "urls": ["http://box.htb/", "http://[::1"]})
    assert "http://[::1" not in st.urls                                # la poison n'entre jamais dans l'état
    assert st.urls == ["http://box.htb/"]
    assert "http://[::1" not in st.to_dict()["urls"]                   # ni dans le state.json réécrit
    for u in st.urls:                                                  # un lecteur brut (rapport, captures) ne plante pas
        urlsplit(u).netloc
    ws = Workspace("cassee")
    ws.dir.mkdir(parents=True, exist_ok=True)
    ws.save(st)                                                        # ne doit pas lever
    assert ws.urls_file.read_text().split() == ["http://box.htb/"]    # la bonne URL, pas la cassée


def test_from_dict_ne_jette_que_les_urls_illisibles():
    # On ne jette que ce qu'urlsplit() refuse : une entrée sans nom d'hôte (sans « http:// »,
    # chemin relatif) n'a jamais rien fait planter et ne doit pas disparaître en silence.
    urls = ["box.htb:8080/admin", "/relatif", "http://[::1]/ipv6", "http://box.htb/a?x=[1]"]
    st = workspace_mod.State.from_dict({"name": "x", "target": "box.htb", "urls": urls + ["//[::1", None]})
    assert st.urls == urls


def test_cache_depends_remplace_l_entree(tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    os.utime(f, (1, 1))
    built = []
    for dep in ("a", "a", "b", "a"):
        filecache.cached("grosses-cibles-test", [f], lambda: built.append(dep), depends=dep)
    assert built == ["a", "b", "a"]
