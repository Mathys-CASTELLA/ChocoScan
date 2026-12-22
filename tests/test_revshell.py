"""Reverse shell en une commande : payload servi + listener + trigger (point 13 DarkTrust)."""

import pytest
from fastapi.testclient import TestClient

from chocoscan import revshells
from chocoscan.server import create_app

TOKEN = "test-token"
H = {"X-Token": TOKEN}


@pytest.fixture
def client():
    with TestClient(create_app(TOKEN)) as c:
        yield c


def _make_ws(client):
    client.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})


# ── staging (logique pure) ────────────────────────────────────────────────────

def test_staging_linux_sert_un_sh_et_un_trigger_curl():
    plan = revshells.staging("10.10.14.2", 4444, "linux", 8000)
    assert plan["filename"] == "rev.sh"
    assert "/dev/tcp/10.10.14.2/4444" in plan["content"]
    assert plan["url"] == "http://10.10.14.2:8000/rev.sh"
    assert any("curl" in t["cmd"] for t in plan["trigger"])


def test_staging_windows_sert_un_ps1():
    plan = revshells.staging("10.10.14.2", 9001, "windows", 8000)
    assert plan["filename"] == "rev.ps1"
    assert any("powershell" in t["cmd"].lower() for t in plan["trigger"])


def test_staging_refuse_port_http_egal_au_listener():
    with pytest.raises(ValueError):
        revshells.staging("10.10.14.2", 8000, "linux", 8000)
    with pytest.raises(ValueError):
        revshells.staging("pas-une-ip", 4444, "linux", 8000)


# ── endpoint : monte la chaîne ────────────────────────────────────────────────

def test_revshell_monte_la_chaine(client, monkeypatch):
    _make_ws(client)
    started = []

    async def fake_start(self, ws, tool, argv, out_base, **kwargs):
        started.append((tool.id, argv))
        from chocoscan.jobs import Job
        job = Job(id=f"{tool.id}-job", workspace=ws.name, tool=tool.id,
                  tool_name=tool.name, argv=argv)
        self.jobs[job.id] = job
        return job
    monkeypatch.setattr("chocoscan.jobs.JobManager.start", fake_start)

    r = client.post("/api/workspaces/box/revshell", headers=H,
                    json={"lhost": "10.10.14.2", "lport": 4444, "os": "linux"})
    assert r.status_code == 200
    data = r.json()
    assert data["filename"] == "rev.sh"
    assert data["url"].startswith("http://10.10.14.2:")
    assert any("curl" in t["cmd"] for t in data["trigger"])
    assert data["serve_job"] == "serve-peas-job" and data["listener_job"] == "listener-job"
    assert data["http_port"] != 4444
    assert {tool for tool, _ in started} == {"serve-peas", "listener"}
    from chocoscan.workspace import Workspace
    payload = Workspace("box").dir / "revshell" / "rev.sh"
    assert payload.is_file() and "/dev/tcp/10.10.14.2/4444" in payload.read_text()


def test_revshell_port_invalide_refuse(client, monkeypatch):
    _make_ws(client)
    r = client.post("/api/workspaces/box/revshell", headers=H,
                    json={"lhost": "pas-une-ip", "lport": 4444})
    assert r.status_code == 400


def test_revshell_demande_un_jeton(client):
    _make_ws(client)
    assert client.post("/api/workspaces/box/revshell",
                       json={"lhost": "10.10.14.2", "lport": 4444}).status_code == 401
