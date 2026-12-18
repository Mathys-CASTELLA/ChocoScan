"""Plusieurs shells reçus en parallèle : sessions nommées, bascule, survie quand l'une tombe."""

import pytest
from fastapi.testclient import TestClient

from chocoscan import shells
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

TOKEN = "test-token"
H = {"X-Token": TOKEN}


@pytest.fixture
def client():
    with TestClient(create_app(TOKEN)) as c:
        yield c


def job(jid, *, tool="listener", status="running", started=1.0, argv=None, name="Listener netcat"):
    argv = argv if argv is not None else ["nc", "-lvnp", "4444"]
    return {"id": jid, "tool": tool, "tool_name": name, "status": status, "started": started,
            "argv": argv, "command": " ".join(argv), "workspace": "box"}


@pytest.fixture
def ws(tmp_path):
    w = Workspace("box", root=tmp_path / "ws")
    w.create("10.10.11.5")
    return w


# ── Lecture des jobs ──────────────────────────────────────────────────────────

def test_is_shell_job_distingue_shell_et_scan():
    assert shells.is_shell_job(job("a"))
    assert shells.is_shell_job(job("b", tool="evil-winrm"))
    assert not shells.is_shell_job(job("c", tool="nmap-quick"))
    assert not shells.is_shell_job("pas un dict")


def test_port_et_hote_lus_dans_les_arguments():
    assert shells.job_port(job("a", argv=["nc", "-lvnp", "4445"])) == 4445
    assert shells.job_port(job("a", argv=["nc", "-lvnp"])) is None
    assert shells.job_port(job("a", argv=["nc", "-lvnp", "99999"])) is None
    j = job("b", tool="evil-winrm", argv=["evil-winrm", "-i", "10.10.11.5", "-u", "admin"])
    assert shells.job_host(j) == "10.10.11.5"
    assert shells.job_host(job("a")) == ""


def test_os_devine_windows_pour_evil_winrm():
    assert shells.guess_os(job("a")) == "linux"
    assert shells.guess_os(job("b", tool="evil-winrm")) == "windows"


def test_clean_name_borne_et_nettoie():
    assert shells.clean_name("  DC01 \n") == "DC01"
    assert shells.clean_name("a\x00b") == "a b"
    assert len(shells.clean_name("x" * 200)) == shells.MAX_NAME
    assert shells.clean_name(None) == ""


# ── Sessions ──────────────────────────────────────────────────────────────────

def test_plusieurs_sessions_en_parallele(ws):
    jobs = [job("s1", started=1.0, argv=["nc", "-lvnp", "4444"]),
            job("s2", started=2.0, argv=["nc", "-lvnp", "4445"]),
            job("scan", tool="nmap-quick", argv=["nmap", "10.10.11.5"])]
    view = shells.sessions(ws, jobs)
    assert [s["id"] for s in view["sessions"]] == ["s2", "s1"]        # vivantes, la plus récente en tête
    assert view["alive"] == 2
    assert [s["auto_name"] for s in sorted(view["sessions"], key=lambda s: s["id"])] == \
        ["shell 1 (port 4444)", "shell 2 (port 4445)"]
    assert view["active"] == "s2"
    assert sum(s["active"] for s in view["sessions"]) == 1


def test_numerotation_stable_quand_un_shell_tombe(ws):
    jobs = [job("s1", started=1.0), job("s2", started=2.0, argv=["nc", "-lvnp", "4445"])]
    first = {s["id"]: s["auto_name"] for s in shells.sessions(ws, jobs)["sessions"]}
    jobs[0]["status"] = "done"
    after = {s["id"]: s["auto_name"] for s in shells.sessions(ws, jobs)["sessions"]}
    assert first == after             # « shell 1 » reste « shell 1 » même mort


def test_nommer_une_session(ws):
    jobs = [job("s1"), job("s2", started=2.0)]
    view = shells.rename(ws, jobs, "s1", "conteneur web")
    s1 = next(s for s in view["sessions"] if s["id"] == "s1")
    assert s1["name"] == "conteneur web" and s1["named"]
    # nom vide : retour au nom automatique
    view = shells.rename(ws, jobs, "s1", "   ")
    s1 = next(s for s in view["sessions"] if s["id"] == "s1")
    assert s1["name"] == s1["auto_name"] and not s1["named"]
    with pytest.raises(ValueError):
        shells.rename(ws, jobs, "inconnu", "x")


def test_bascule_de_session_active(ws):
    jobs = [job("s1"), job("s2", started=2.0)]
    assert shells.sessions(ws, jobs)["active"] == "s2"
    view = shells.set_active(ws, jobs, "s1")
    assert view["active"] == "s1"
    assert shells.active_session(ws, jobs)["id"] == "s1"     # persiste d'un appel à l'autre
    with pytest.raises(ValueError):
        shells.set_active(ws, jobs, "inconnu")


def test_survie_quand_la_session_active_tombe(ws):
    """Un shell perdu ne doit jamais laisser les boutons « Lancer » viser un mort."""
    jobs = [job("s1"), job("s2", started=2.0)]
    shells.set_active(ws, jobs, "s2")
    jobs[1]["status"] = "failed"                 # le shell de s2 est tombé
    view = shells.sessions(ws, jobs)
    assert view["active"] == "s1"                # bascule automatique sur une session en vie
    assert view["alive"] == 1
    assert shells.active_session(ws, jobs)["id"] == "s1"
    # les autres sessions ne sont pas touchées
    assert next(s for s in view["sessions"] if s["id"] == "s1")["alive"]


def test_plus_aucun_shell_en_vie(ws):
    jobs = [job("s1", status="done")]
    view = shells.sessions(ws, jobs)
    assert view["alive"] == 0
    assert shells.active_session(ws, jobs) is None
    assert "aucun shell en vie" in shells.summary(view)


def test_os_par_session(ws):
    jobs = [job("s1"), job("s2", tool="evil-winrm", started=2.0,
                           argv=["evil-winrm", "-i", "10.10.11.5", "-u", "a", "-p", "b"])]
    view = shells.sessions(ws, jobs)
    assert {s["id"]: s["os"] for s in view["sessions"]} == {"s1": "linux", "s2": "windows"}
    view = shells.set_os(ws, jobs, "s1", "windows")
    assert next(s["os"] for s in view["sessions"] if s["id"] == "s1") == "windows"
    view = shells.set_os(ws, jobs, "s1", "n'importe quoi")      # tout ce qui n'est pas Windows = Linux
    assert next(s["os"] for s in view["sessions"] if s["id"] == "s1") == "linux"


def test_meta_abimee_ne_casse_rien(ws):
    (ws.dir / "shells.json").write_text("{pas du json", encoding="utf-8")
    view = shells.sessions(ws, [job("s1")])
    assert view["sessions"] and view["active"] == "s1"


def test_forget_oublie_les_jobs_disparus(ws):
    jobs = [job("s1"), job("s2", started=2.0)]
    shells.rename(ws, jobs, "s1", "web")
    shells.rename(ws, jobs, "s2", "db")
    meta = shells.forget(ws, ["s2"])
    assert meta["names"] == {"s2": "db"}


# ── Ports ─────────────────────────────────────────────────────────────────────

def test_next_port_evite_les_listeners_en_ecoute(ws):
    sessions = [{"alive": True, "port": 4444}, {"alive": True, "port": 4445}, {"alive": False, "port": 4446}]
    assert shells.next_port(sessions) not in (4444, 4445)
    assert shells.next_port(sessions) >= 4446


def test_next_port_borne():
    assert 1024 <= shells.next_port([], preferred=1) < 65536
    assert shells.next_port([], preferred=99999) < 65536


def test_port_is_free_sur_un_port_pris():
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        port = srv.getsockname()[1]
        assert shells.port_is_free(port, host="127.0.0.1") is False
    assert shells.port_is_free(0) is True          # port 0 : le noyau en choisit un libre


# ── API ───────────────────────────────────────────────────────────────────────

def test_api_shells_bout_en_bout(client, monkeypatch):
    client.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
    jobs = [job("s1", started=1.0), job("s2", started=2.0, argv=["nc", "-lvnp", "4445"])]
    monkeypatch.setattr("chocoscan.jobs.JobManager.list_jobs", lambda self, ws: jobs)

    r = client.get("/api/workspaces/box/shells", headers=H)
    assert r.status_code == 200
    assert r.json()["active"] == "s2" and r.json()["alive"] == 2

    r = client.post("/api/workspaces/box/shells/name", headers=H, json={"job": "s1", "name": "conteneur"})
    assert next(s["name"] for s in r.json()["sessions"] if s["id"] == "s1") == "conteneur"

    r = client.post("/api/workspaces/box/shells/active", headers=H, json={"job": "s1"})
    assert r.json()["active"] == "s1"

    r = client.post("/api/workspaces/box/shells/os", headers=H, json={"job": "s1", "os": "windows"})
    assert next(s["os"] for s in r.json()["sessions"] if s["id"] == "s1") == "windows"

    assert client.post("/api/workspaces/box/shells/active", headers=H, json={"job": "nope"}).status_code == 404
    assert client.post("/api/workspaces/box/shells/name", headers=H, json={"job": "nope", "name": "x"}).status_code == 404
    assert client.post("/api/workspaces/box/shells/os", headers=H, json={"job": "nope", "os": "linux"}).status_code == 404
    assert client.get("/api/workspaces/inconnu/shells", headers=H).status_code == 404
    assert client.get("/api/workspaces/box/shells").status_code == 401


def test_api_shells_bascule_quand_la_session_active_tombe(client, monkeypatch):
    client.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
    jobs = [job("s1", started=1.0), job("s2", started=2.0)]
    monkeypatch.setattr("chocoscan.jobs.JobManager.list_jobs", lambda self, ws: jobs)
    client.post("/api/workspaces/box/shells/active", headers=H, json={"job": "s2"})
    jobs[1]["status"] = "cancelled"
    assert client.get("/api/workspaces/box/shells", headers=H).json()["active"] == "s1"


def test_interface_connait_les_memes_outils_de_shell():
    """La liste SHELL_TOOLS de l'interface doit suivre celle du module."""
    js = (__import__("pathlib").Path(__file__).parents[1] / "chocoscan" / "static" / "app.js").read_text(encoding="utf-8")
    for tool in shells.SHELL_TOOLS:
        assert f'"{tool}"' in js
