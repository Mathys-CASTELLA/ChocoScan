"""Sauvegardes de session : sauvegarder, historique, restaurer, copier, exporter / importer."""

import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from chocoscan import sessions
from chocoscan.cli import main as cli_main
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Finding, Workspace, merge_results

H = {"X-Token": "t"}


def make_ws(name="box"):
    ws = Workspace(name)
    ws.create("10.10.10.5", domain="box.htb")
    ws.jobs_dir.mkdir(parents=True, exist_ok=True)
    (ws.jobs_dir / "20261216-120000-nmap-quick-ab12.log").write_text("22/tcp open ssh\n")
    (ws.jobs_dir / "20261216-120000-nmap-quick-ab12.job.json").write_text(json.dumps(
        {"id": "20261216-120000-nmap-quick-ab12", "workspace": name, "tool": "nmap-quick", "tool_name": "Nmap rapide",
         "argv": ["nmap", "-F", "10.10.10.5"], "status": "done", "started": 1797422400.0, "ended": 1797422460.0}))

    def fill(st):
        st.notes = "v1 : creds dans /opt/backup"
        st.creds.append(Cred(id="c1", user="admin", secret="Welcome123!"))
        merge_results(st, findings=[Finding(source="cve", title="CVE-2021-41773")])
        st.wifi_captures = [str(ws.dir / "jobs" / "capture.cap")]
    ws.update(fill)
    return ws


@pytest.fixture
def client():
    return TestClient(create_app("t"))


# ── Module ────────────────────────────────────────────────────────────────────

def test_save_keeps_everything_and_lists_history():
    ws = make_ws()
    m = sessions.save(ws, "  avant   le privesc ")
    assert m["label"] == "avant le privesc"
    assert m["counts"]["creds"] == 1 and m["counts"]["findings"] == 1 and m["counts"]["jobs"] == 1
    assert "ws_dir" not in m                                     # chemin local jamais renvoyé
    with zipfile.ZipFile(sessions.archive_path("box", m["id"])) as z:
        names = set(z.namelist())
    assert {"state.json", "users.txt", "jobs/20261216-120000-nmap-quick-ab12.log", sessions.META_NAME} <= names
    hist = sessions.list_saves("box")
    assert [x["id"] for x in hist] == [m["id"]] and hist[0]["size"] > 0
    assert sessions.list_all()[0]["workspace"] == "box"


def test_restore_replaces_and_backs_up_current_state():
    ws = make_ws()
    m = sessions.save(ws, "v1")
    ws.update(lambda st: (setattr(st, "notes", "v2"), st.creds.clear()))
    r = sessions.restore("box", m["id"])
    st = ws.load()
    assert st.notes.startswith("v1") and st.creds[0].secret == "Welcome123!"
    assert r["backup"]                                           # l'état v2 n'est pas perdu
    hist = sessions.list_saves("box")
    backup = next(x for x in hist if x["id"] == r["backup"])
    assert backup["auto"] and "v1" in backup["label"]
    sessions.restore("box", r["backup"])
    assert ws.load().notes == "v2"
    assert Workspace.list_all() == ["box"]                       # pas de dossier de passage visible


def test_restore_into_new_target_leaves_original():
    ws = make_ws()
    m = sessions.save(ws)
    r = sessions.restore("box", m["id"], into="box-bis")
    assert r == {"name": "box-bis", "restored": m["id"], "backup": ""}
    copy = Workspace("box-bis").load()
    assert copy.name == "box-bis" and copy.target == "10.10.10.5"
    assert copy.wifi_captures == [str(Workspace("box-bis").dir / "jobs" / "capture.cap")]   # chemins suivis
    assert (Workspace("box-bis").jobs_dir / "20261216-120000-nmap-quick-ab12.log").exists()
    with pytest.raises(FileExistsError):
        sessions.restore("box", m["id"], into="box-bis")


def test_restore_a_deleted_target():
    import shutil
    ws = make_ws()
    m = sessions.save(ws)
    shutil.rmtree(ws.dir)
    assert sessions.restore("box", m["id"])["backup"] == ""
    assert ws.load().notes.startswith("v1")


def test_bad_ids_and_names():
    make_ws()
    with pytest.raises(KeyError):
        sessions.archive_path("box", "../../etc/passwd")
    with pytest.raises(KeyError):
        sessions.restore("box", "20261216-120000-abcd")
    with pytest.raises(ValueError):
        sessions.list_saves("../box")
    with pytest.raises(ValueError):
        sessions.restore("box", sessions.save(Workspace("box"))["id"], into=".cachee")


def test_rename_and_delete():
    m = sessions.save(make_ws(), "a")
    assert sessions.rename("box", m["id"], "fin de soirée")["label"] == "fin de soirée"
    sessions.delete("box", m["id"])
    assert sessions.list_saves("box") == []


def _zip(tmp_path, members, name="x.zip"):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as z:
        for n, data in members.items():
            if isinstance(n, zipfile.ZipInfo):
                z.writestr(n, data)
            else:
                z.writestr(n, data)
    return path


def test_import_refuses_dangerous_archives(tmp_path):
    state = json.dumps({"name": "x", "target": "10.0.0.1"})
    for evil in ("../evil.txt", "/etc/evil", "jobs/../../evil", "C:/evil"):
        with pytest.raises(ValueError, match="interdit"):
            sessions.import_archive(_zip(tmp_path, {"state.json": state, evil: "x"}), "x")
    link = zipfile.ZipInfo("jobs/lien")
    link.external_attr = (0o120777 << 16)
    with pytest.raises(ValueError, match="lien"):
        sessions.import_archive(_zip(tmp_path, {"state.json": state, link: "/etc/passwd"}), "x")
    with pytest.raises(ValueError, match="state.json"):
        sessions.import_archive(_zip(tmp_path, {"notes.txt": "x"}), "x")
    bad = tmp_path / "pas-un-zip.zip"
    bad.write_bytes(b"hello")
    with pytest.raises(ValueError, match="zip"):
        sessions.import_archive(bad, "x")
    assert not (tmp_path / "evil.txt").exists() and Workspace.list_all() == []


def test_import_refuses_zip_bomb(tmp_path, monkeypatch):
    monkeypatch.setattr(sessions, "MAX_UNCOMPRESSED", 1000)
    path = _zip(tmp_path, {"state.json": json.dumps({"name": "x", "target": "10.0.0.1"}), "big": "A" * 5000})
    with pytest.raises(ValueError, match="volumineuse"):
        sessions.import_archive(path, "x")


def test_import_creates_target_and_history():
    ws = make_ws()
    m = sessions.save(ws, "à partager")
    r = sessions.import_archive(sessions.archive_path("box", m["id"]), "box-pc2")
    assert Workspace("box-pc2").load().creds[0].user == "admin"
    assert sessions.list_saves("box-pc2")[0]["label"] == "Importée : à partager"
    with pytest.raises(FileExistsError):
        sessions.import_archive(sessions.archive_path("box", m["id"]), "box-pc2")
    assert r["name"] == "box-pc2"


# ── API ───────────────────────────────────────────────────────────────────────

def test_api_full_cycle(client):
    make_ws()
    r = client.post("/api/workspaces/box/sauvegardes", json={"label": "v1"}, headers=H)
    assert r.status_code == 201
    sid = r.json()["id"]
    client.patch("/api/workspaces/box", json={"notes": "v2"}, headers=H)
    assert client.patch(f"/api/workspaces/box/sauvegardes/{sid}", json={"label": "v1 bis"}, headers=H).json()["label"] == "v1 bis"
    r = client.post(f"/api/workspaces/box/sauvegardes/{sid}/restaurer", json={}, headers=H)
    assert r.status_code == 200 and r.json()["backup"]
    assert client.get("/api/workspaces/box", headers=H).json()["notes"].startswith("v1")
    assert len(client.get("/api/workspaces/box/sauvegardes", headers=H).json()) == 2
    assert len(client.get("/api/sauvegardes", headers=H).json()) == 2

    z = client.get(f"/api/workspaces/box/sauvegardes/{sid}.zip", headers=H)
    assert z.status_code == 200 and z.headers["content-type"] == "application/zip"
    zipfile.ZipFile(io.BytesIO(z.content)).testzip()
    r = client.post("/api/sauvegardes/import?name=box2", content=z.content,
                    headers={**H, "Content-Type": "application/zip"})
    assert r.status_code == 201 and r.json()["name"] == "box2"
    assert client.post("/api/sauvegardes/import?name=box2", content=z.content, headers=H).status_code == 409
    assert client.post("/api/sauvegardes/import", content=b"pas un zip", headers=H).status_code == 400
    assert client.post("/api/sauvegardes/import", content=b"", headers=H).status_code == 400

    assert client.delete(f"/api/workspaces/box/sauvegardes/{sid}", headers=H).json() == {"ok": True}
    assert client.get(f"/api/workspaces/box/sauvegardes/{sid}.zip", headers=H).status_code == 404


def test_api_errors_and_auth(client):
    make_ws()
    assert client.get("/api/workspaces/box/sauvegardes").status_code == 401
    assert client.post("/api/workspaces/nope/sauvegardes", json={}, headers=H).status_code == 404
    assert client.get("/api/workspaces/box/sauvegardes/xx.zip", headers=H).status_code == 404
    assert client.post("/api/workspaces/box/sauvegardes/20261216-120000-abcd/restaurer", json={},
                       headers=H).status_code == 404
    sid = client.post("/api/workspaces/box/sauvegardes", json={}, headers=H).json()["id"]
    assert client.post(f"/api/workspaces/box/sauvegardes/{sid}/restaurer", json={"into": "../x"},
                       headers=H).status_code == 400
    assert client.post(f"/api/workspaces/box/sauvegardes/{sid}/restaurer", json={"into": "box"},
                       headers=H).status_code == 409


def test_api_refuses_restore_over_running_job(client):
    from chocoscan.jobs import Job
    make_ws()
    sid = client.post("/api/workspaces/box/sauvegardes", json={}, headers=H).json()["id"]
    client.app.state.jobs.jobs["j1"] = Job(id="j1", workspace="box", tool="nmap", tool_name="Nmap", argv=["nmap"])
    r = client.post(f"/api/workspaces/box/sauvegardes/{sid}/restaurer", json={}, headers=H)
    assert r.status_code == 409 and "jobs" in r.json()["detail"]
    # Une copie dans une nouvelle cible reste possible
    assert client.post(f"/api/workspaces/box/sauvegardes/{sid}/restaurer", json={"into": "box-copie"},
                       headers=H).status_code == 200


# ── Ligne de commande ─────────────────────────────────────────────────────────

def test_cli_session(capsys):
    make_ws()
    cli_main(["session", "sauver", "box", "-m", "fin de soirée"])
    sid = sessions.list_saves("box")[0]["id"]
    cli_main(["session", "liste"])
    assert sid in capsys.readouterr().out
    cli_main(["session", "restaurer", "box", sid, "--vers", "box-cli"])
    assert Workspace("box-cli").exists()
    with pytest.raises(SystemExit, match="introuvable"):
        cli_main(["session", "restaurer", "box", "20261216-120000-abcd"])


def test_incomplete_job_meta_does_not_break_dashboard(client):
    """Un .job.json réduit à son id (autre version, archive importée) ne casse plus le tableau de bord."""
    ws = make_ws()
    (ws.jobs_dir / "20261216-130000-x-abcd.job.json").write_text(json.dumps({"id": "20261216-130000-x-abcd"}))
    assert client.get("/api/workspaces/box/dashboard", headers=H).status_code == 200
    assert client.get("/api/overview", headers=H).status_code == 200
