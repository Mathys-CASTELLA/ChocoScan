"""Preuves liées : du Repeater, d'une console ou d'un outil jusqu'aux rapports, sans jeton de session."""
import json

import pytest
from fastapi.testclient import TestClient

from chocoscan import cves, proofs, repeater
from chocoscan.parsers.bounty import parse_nuclei
from chocoscan.report import bounty_report, writeup
from chocoscan.server import create_app
from chocoscan.workspace import Finding, State, Workspace, merge_results

H = {"X-Token": "t"}
API = "/api/workspaces/box"
ENTRY = {"id": "r1", "ts": 1_700_000_000,
         "request": {"method": "GET", "url": "http://box.htb/api/users/2", "headers": "Cookie: session=SECRET1\nX-Test: 1", "body": ""},
         "response": {"status": 200, "reason": "OK", "headers": [["Set-Cookie", "session=SECRET2"], ["X-Id", "2"]],
                      "body": '{"email": "bob@box.htb"}', "size": 24, "elapsed_ms": 3}}


@pytest.fixture
def client():
    ws = Workspace("box")
    ws.create("127.0.0.1", domain="box.htb")
    repeater.add_history(ws, json.loads(json.dumps(ENTRY)))
    (ws.jobs_dir / "j1.job.json").write_text(json.dumps(
        {"id": "j1", "tool": "sqlmap", "tool_name": "sqlmap", "status": "done", "started": 1.0, "ended": 2.0,
         "command": "sqlmap -u http://box.htb/?id=1 --cookie='session=SECRET3'"}))
    (ws.jobs_dir / "j1.log").write_text("$ sqlmap …\nbanner\nid is vulnerable\nfin\n")
    return TestClient(create_app(token="t"))


def link(client, **body):
    return client.post(f"{API}/proofs", headers=H, json=body)


def state():
    return Workspace("box").load()


def test_repeater_vers_nouveau_resultat_puis_rapports(client):
    r = link(client, repeater="r1", new={"title": "IDOR sur /api/users", "severity": "high"})
    assert r.status_code == 201, r.text
    f = state().findings[0]
    assert (f.source, f.url, f.severity) == ("manuel", "http://box.htb/api/users/2", "high")
    # La copie reste fidèle ; l'interface ne reçoit que l'essentiel à chaque rafraîchissement
    assert "SECRET1" in client.get(f"{API}/proofs/{r.json()['id']}", headers=H).json()["request"]
    assert set(client.get(API, headers=H).json()["findings"][0]["proofs"][0]) == {"id", "ref", "title", "ts"}

    client.delete(f"{API}/repeater", headers=H)                    # l'historique peut disparaître
    md = client.post(f"{API}/findings/report", headers=H, json={"source": f.source, "title": f.title, "url": f.url}).text
    reports = [md] + [client.get(f"{API}/writeup.md?style={s}", headers=H).text for s in ("htb", "pentest")]
    for text in reports:
        assert "GET /api/users/2 HTTP/1.1" in text and "bob@box.htb" in text and "X-Test: 1" in text
        assert "SECRET" not in text and "Cookie: [masqué]" in text
        assert text.count("GET /api/users/2 HTTP/1.1") == 1        # journal et constat ne se répètent pas
    assert "Burp" not in md and "masqués par ChocoScan" in md
    assert "| V1 | IDOR sur /api/users sur http://box.htb/api/users/2 | Haute |" in reports[2]


def test_console_vers_resultat_existant(client):
    Workspace("box").update(lambda st: st.findings.append(Finding("arjun", "Paramètres cachés : id", url="http://box.htb/")))
    ref = {"source": "arjun", "title": "Paramètres cachés : id", "url": "http://box.htb/"}
    assert link(client, job="j1", text="id is vulnerable", finding=ref).status_code == 201
    assert link(client, job="j1", text="id is vulnerable !", finding=ref).status_code == 201
    st = state()
    assert [p["text"] for p in st.findings[0].proofs] == ["id is vulnerable !"]      # même job : remplacée
    md = bounty_report(st, st.findings[0])
    assert "--cookie='[masqué]'" in md and "SECRET3" not in md and "id is vulnerable !" in md


def test_sans_preuve_le_job_d_origine_en_tient_lieu(client):
    Workspace("box").update(lambda st: st.findings.append(Finding("nuclei", "id is vulnerable", job="j1")))
    body = {"source": "nuclei", "title": "id is vulnerable"}
    md = client.post(f"{API}/findings/report", headers=H, json=body).text
    assert "sqlmap -u http://box.htb/?id=1" in md and "banner\nid is vulnerable\nfin" in md
    (Workspace("box").jobs_dir / "j1.job.json").unlink()            # job effacé : brouillon générique
    assert "Burp" in client.post(f"{API}/findings/report", headers=H, json=body).text


def test_retirer_preuve_et_resultat(client):
    pid = link(client, repeater="r1", new={"title": "XSS"}).json()["id"]
    ref = {"source": "manuel", "title": "XSS", "url": ENTRY["request"]["url"]}
    assert link(client, job="j1", finding=ref).status_code == 201
    assert client.delete(f"{API}/proofs/{pid}", headers=H).status_code == 200
    assert client.delete(f"{API}/proofs/{pid}", headers=H).status_code == 404
    assert [p["ref"] for p in state().findings[0].proofs] == ["job:j1"]
    assert client.post(f"{API}/findings/remove", headers=H, json=ref).status_code == 200
    assert state().findings == []
    assert client.post(f"{API}/findings/remove", headers=H, json={"source": "nuclei", "title": "x"}).status_code == 400


def test_supprimer_un_resultat_manuel_le_sort_du_rapport(client):
    pid = link(client, repeater="r1", new={"title": "Fausse alerte"}).json()["id"]
    client.delete(f"{API}/proofs/{pid}", headers=H)                 # même sans preuve au moment de la suppression
    ref = {"source": "manuel", "title": "Fausse alerte", "url": ENTRY["request"]["url"]}
    client.post(f"{API}/findings/remove", headers=H, json=ref)
    assert "Fausse alerte" not in client.get(f"{API}/writeup.md?style=pentest", headers=H).text


@pytest.mark.parametrize(("body", "code"), [
    ({"new": {"title": "x"}}, 400),
    ({"repeater": "r1", "job": "j1", "new": {"title": "x"}}, 400),
    ({"repeater": "r1"}, 400),
    ({"repeater": "r1", "new": {"title": " "}}, 400),
    ({"repeater": "r1", "new": {"title": "x", "severity": "énorme"}}, 400),
    ({"repeater": "r1", "new": {"title": "x", "url": "javascript:alert(1)"}}, 400),
    ({"repeater": "absent", "new": {"title": "x"}}, 404),
    ({"job": "../j1", "new": {"title": "x"}}, 404),
    ({"repeater": "r1", "finding": {"source": "cve", "title": "absente"}}, 404),
])
def test_demandes_refusees(client, body, code):
    assert link(client, **body).status_code == code
    assert state().findings == []


def test_dix_preuves_au_plus():
    f = Finding("manuel", "x")
    for i in range(proofs.MAX_PROOFS):
        proofs.attach(f, proofs.make(f"job:{i}", "t"))
    with pytest.raises(ValueError):
        proofs.attach(f, proofs.make("job:de-trop", "t"))
    proofs.attach(f, proofs.make("job:3", "remplacée"))
    assert len(f.proofs) == proofs.MAX_PROOFS


def test_nuclei_garde_requete_et_reponse(tmp_path):
    rows = [{"template-id": "x", "matched-at": "http://box.htb/a", "request": "GET /a HTTP/1.1\r\nHost: box.htb\r\n\r\n",
             "response": "HTTP/1.1 200 OK\r\n\r\n```root```", "info": {"name": "Fuite", "severity": sev}} for sev in ("high", "info")]
    rows[1]["info"]["name"] = "Bannière"
    (tmp_path / "o.json").write_text("\n".join(map(json.dumps, rows)))
    high, info = parse_nuclei(tmp_path / "o", "", State("b", "box.htb", scope=["box.htb"])).findings
    assert info.proofs == [] and high.proofs[0]["request"].startswith("GET /a HTTP/1.1\nHost")
    md = "\n".join(proofs.render(high.proofs[0]))
    assert "````http\nHTTP/1.1 200 OK\n\n```root```\n````" in md     # le bloc ne se referme pas trop tôt


def test_une_nouvelle_recherche_de_cve_garde_les_preuves():
    f = Finding("cve", "CVE-2024-1 — x", cve="CVE-2024-1", host="h", port=80, confidence=cves.VERIFY)
    st = State("b", "h", findings=[f])
    cves.refresh(st, lookup=lambda v, p: [], kev_entries=[])
    assert st.findings == []                                        # plus d'actualité et sans preuve
    proofs.attach(f, proofs.make("job:1", "t"))
    st.findings = [f]
    cves.refresh(st, lookup=lambda v, p: [], kev_entries=[])
    assert st.findings == [f]


def test_relancer_un_outil_ne_touche_pas_aux_preuves():
    st = State("b", "h")
    first = Finding("nuclei", "x", job="j1")
    merge_results(st, [], [], [first])
    proofs.attach(first, proofs.make("repeater:r1", "à la main"))
    merge_results(st, [], [], [Finding("nuclei", "x", job="j2", proofs=[proofs.make("job:j2", "auto")])])
    assert [(f.job, f.proofs[0]["title"]) for f in st.findings] == [("j1", "à la main")]


def test_masquage_des_sessions():
    text = "GET / HTTP/1.1\nauthorization: Bearer abc\nX-Hackerone: moi\n\ncorps cookie sans deux-points"
    assert proofs.redact(text) == "GET / HTTP/1.1\nauthorization: [masqué]\nX-Hackerone: moi\n\ncorps cookie sans deux-points"
    p = proofs.make("job:1", "t", command="curl -H 'Cookie: a=SECRET; b=SECRET' -b 's=SECRET' http://x/?a=1")
    md = "\n".join(proofs.render(p))
    assert "SECRET" not in md and "http://x/?a=1" in md and proofs.masked(p)
    plain = proofs.make("job:1", "t", command="hydra -b /tmp/liste http://x")
    assert "-b /tmp/liste" in "\n".join(proofs.render(plain)) and not proofs.masked(plain)


def test_ancien_workspace_sans_preuves():
    st = State.from_dict({"name": "b", "target": "h", "findings": [{"source": "nuclei", "title": "x"}]})
    assert st.findings[0].proofs == [] and "Burp" in bounty_report(st, st.findings[0])
    assert writeup(st, [], style="pentest").count("Aucun constat") == 1
