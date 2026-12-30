import time

import pytest
from fastapi.testclient import TestClient

from chocoscan.server import create_app

TOKEN = "test-token"
H = {"X-Token": TOKEN}


@pytest.fixture
def client():
    with TestClient(create_app(TOKEN)) as c:
        yield c


def test_token_required(client):
    assert client.get("/api/tools").status_code == 401
    assert client.get("/api/tools", headers={"X-Token": "nope"}).status_code == 401
    assert client.get("/api/tools", headers=H).status_code == 200
    assert client.get("/").status_code == 200        # la page elle-même est publique


def test_workspace_and_preview(client):
    r = client.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5", "domain": "box.htb"})
    assert r.status_code == 201
    assert client.post("/api/workspaces", headers=H, json={"name": "box", "target": "1.1.1.1"}).status_code == 409

    r = client.post("/api/workspaces/box/jobs", headers=H, json={"tool": "nmap-quick", "preview": True})
    assert r.status_code == 200
    assert r.json()["command"].startswith("nmap -sC -sV -T4 -oX '<job>.xml'")
    assert r.json()["command"].endswith(" 10.10.11.5")

    r = client.post("/api/workspaces/box/jobs", headers=H,
                    json={"tool": "nmap-quick", "values": {"target": "8.8.8.8"}, "preview": True})
    assert r.status_code == 403


def test_serve_peas_bascule_sur_un_port_libre_si_8081_est_pris(client):
    """Le port par défaut de serve-peas (ou un autre déjà pris, souvent par l'interface
    elle-même) ne doit pas faire planter le job : ChocoScan bascule sur le premier libre."""
    import socket
    client.post("/api/workspaces", headers=H, json={"name": "box-port", "target": "10.10.11.9"})
    held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    held.bind(("0.0.0.0", 0))
    held.listen(1)
    taken = held.getsockname()[1]
    try:
        r = client.post("/api/workspaces/box-port/jobs", headers=H,
                        json={"tool": "serve-peas", "values": {"http_port": str(taken), "peas_dir": "/tmp"}})
        assert r.status_code == 200, r.text
        job = r.json()
        assert f" {taken} " not in f" {job['command']} "
        client.delete(f"/api/workspaces/box-port/jobs/{job['id']}", headers=H)
    finally:
        held.close()


def test_filehub_serve_http_bascule_sur_un_port_libre(client):
    import socket
    client.post("/api/workspaces", headers=H, json={"name": "box-fh", "target": "10.10.11.10"})
    held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    held.bind(("0.0.0.0", 0))
    held.listen(1)
    taken = held.getsockname()[1]
    try:
        r = client.post("/api/workspaces/box-fh/filehub/serve", headers=H, json={"kind": "http", "port": taken})
        assert r.status_code == 200, r.text
        job = r.json()
        assert f":{taken}" not in job["tool_name"]
        client.delete(f"/api/workspaces/box-fh/jobs/{job['id']}", headers=H)
    finally:
        held.close()


def test_run_real_job_streams_and_logs(client, monkeypatch):
    """Lance un vrai processus (python3 -m http.server --help) de bout en bout."""
    client.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
    r = client.post("/api/workspaces/box/jobs", headers=H,
                    json={"tool": "serve-peas", "values": {"http_port": "--help", "peas_dir": "/tmp"}})
    assert r.status_code == 200, r.text
    job_id = r.json()["id"]
    for _ in range(50):
        jobs = client.get("/api/workspaces/box/jobs", headers=H).json()
        if jobs[0]["status"] != "running":
            break
        time.sleep(0.1)
    assert jobs[0]["status"] == "done"
    log = client.get(f"/api/workspaces/box/jobs/{job_id}/log", headers=H).text
    assert "usage" in log.lower()


def test_revshells_reject_non_ip(client):
    assert client.get("/api/revshells?lhost=10.10.14.2&lport=4444", headers=H).status_code == 200
    assert client.get("/api/revshells?lhost=$(id)&lport=4444", headers=H).status_code == 400


def test_report(client):
    client.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
    client.patch("/api/workspaces/box", headers=H, json={"notes": "creds: bob / hunter2"})
    md = client.get("/api/workspaces/box/report.md", headers=H).text
    assert "# box" in md and "hunter2" in md


def test_colors_kept_in_log_but_stripped_for_parsers():
    from chocoscan.jobs import COLOR_ENV, strip_ansi
    assert strip_ansi("\x1b[1;31;103mpkexec\x1b[0m \x1b]0;t\x07ok\x1b[2K") == "pkexec ok"
    assert COLOR_ENV["FORCE_COLOR"] == "1" and COLOR_ENV["TERM"] == "xterm-256color"


def test_la_page_n_execute_que_ses_propres_scripts():
    """Si un nom venu de la cible passait un jour dans la page comme du HTML, le navigateur refuserait de l'exécuter."""
    import re
    from chocoscan.server import create_app
    with TestClient(create_app("t")) as c:
        r = c.get("/")
    policy = dict(part.strip().partition(" ")[::2] for part in r.headers["content-security-policy"].split(";"))
    assert policy["default-src"] == policy["script-src"] == "'self'"
    assert policy["frame-ancestors"] == policy["object-src"] == policy["base-uri"] == "'none'"
    assert r.headers["referrer-policy"] == "no-referrer" and r.headers["x-content-type-options"] == "nosniff"
    # Rien d'écrit dans la page que cette règle bloquerait
    assert not re.search(r"<[^>]+\son[a-z]+=", r.text) and not re.search(r"<script(?![^>]*\ssrc=)", r.text)
