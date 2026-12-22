"""Pilote automatique : enchaînement selon les ports, domaine, rapport."""

import os
import time

import yaml
from fastapi.testclient import TestClient

from chocoscan import autopilot
from chocoscan.dashboard import ENUM_PORTS
from chocoscan.report import autopilot_report
from chocoscan.server import create_app
from chocoscan.workspace import Cred, HostName, Service, State, Workspace

H = {"X-Token": "t"}


def fake_playbooks(home):
    d = home / "tools.d"
    d.mkdir(parents=True, exist_ok=True)
    say = lambda i, ph: {"id": i, "name": i, "phase": ph, "needs": "python3",   # noqa: E731
                         "cmd": f"python3 -c \"print('{i}', '{{target}}')\""}
    (d / "fake.yaml").write_text(yaml.safe_dump({
        "tools": [say("t-scan", "recon"), say("t-smb", "enum"), say("t-ad", "enum"),
                  {"id": "t-slow", "name": "slow", "phase": "recon", "needs": "python3",
                   "cmd": "python3 -c \"import time; time.sleep(30)\" {target}"}],
        "playbooks": [
            {"id": "p-recon", "name": "Recon test", "phase": "recon", "steps": ["t-scan"]},
            {"id": "p-enum", "name": "Enum test", "phase": "enum", "steps": ["t-smb"]},
            {"id": "p-ad", "name": "AD test", "phase": "enum", "steps": [{"tool": "t-ad", "when": ["domain"]}]},
            {"id": "p-web", "name": "Web test", "phase": "recon", "steps": ["t-scan"]},
            {"id": "p-slow", "name": "Lent", "phase": "recon", "steps": ["t-slow"]},
        ]}))


def wait_done(c, ws="box"):
    for _ in range(150):
        runs = c.get(f"/api/workspaces/{ws}/playbooks", headers=H).json()
        if runs and runs[0]["status"] != "running" and runs[0].get("report"):
            return runs[0]
        time.sleep(0.1)
    raise AssertionError(runs)


def test_autopilot_chains_playbooks_and_writes_report(isolated_home, monkeypatch):
    fake_playbooks(isolated_home)
    ports = lambda st: {s.port for s in st.services}         # noqa: E731
    monkeypatch.setattr(autopilot, "PLAN", [
        ("p-recon", lambda st: True, "", False),
        ("p-enum", lambda st: bool(ports(st) & ENUM_PORTS), "aucun port SMB", False),
        ("p-ad", lambda st: 88 in ports(st), "pas de DC", True),
        ("p-web", lambda st: 80 in ports(st), "aucun site web", False),
    ])
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.161"})

        def seed(st):
            st.services += [Service("10.10.10.161", 88, name="kerberos-sec"),
                            Service("10.10.10.161", 445, name="microsoft-ds")]
            st.hostnames.append(HostName("htb.local", "10.10.10.161", "LDAP port 389", "domain"))
        Workspace("box").update(seed)

        r = c.post("/api/workspaces/box/autopilot", headers=H)
        assert r.status_code == 200 and r.json()["playbook"] == "auto"
        run = wait_done(c)
        assert run["status"] == "done", run["log"]
        log = "\n".join(run["log"])
        assert "━━ Recon test" in log and "━━ Enum test" in log and "━━ AD test" in log
        assert "⏭ Web test : aucun site web" in log
        assert "Domaine htb.local détecté et utilisé" in log
        assert len(run["jobs"]) == 3                       # t-scan, t-smb, t-ad (domaine défini)

        st = c.get("/api/workspaces/box", headers=H).json()
        assert st["domain"] == "htb.local" and "htb.local" in st["scope"]
        assert any("Pilote automatique terminé" in e["text"] for e in st["journal"])

        assert c.get("/api/workspaces/box/rapports", headers=H).json() == [run["report"]]
        report = c.get(f"/api/workspaces/box/rapports/{run['report']}", headers=H).text
        assert report.startswith("# Pilote automatique : box")
        assert "| 445/tcp | microsoft-ds" in report and "## À faire ensuite" in report
        assert ("python3 -c" if os.name != "nt" else "python.exe' -c") in report   # commandes lancées
        assert c.get("/api/workspaces/box/rapports/..%2Fstate.json", headers=H).status_code in (400, 404)
        assert c.get("/api/workspaces/box/rapports/pilote-20260101-000000.md", headers=H).status_code == 404


def test_autopilot_refused_in_real_mode_and_when_busy(isolated_home, monkeypatch):
    fake_playbooks(isolated_home)
    monkeypatch.setattr(autopilot, "PLAN", [("p-slow", lambda st: True, "", False)])
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.5", "mode": "reel"})
        r = c.post("/api/workspaces/box/autopilot", headers=H)
        assert r.status_code == 400 and "mode CTF" in r.json()["detail"]
        c.patch("/api/workspaces/box", headers=H, json={"mode": "ctf"})
        run = c.post("/api/workspaces/box/autopilot", headers=H).json()
        assert c.post("/api/workspaces/box/autopilot", headers=H).status_code == 409
        assert c.post("/api/workspaces/box/playbooks/p-recon", headers=H).status_code == 409
        time.sleep(0.5)
        c.delete(f"/api/playbooks/runs/{run['id']}", headers=H)
        stopped = wait_done(c)
        assert stopped["status"] == "cancelled" and stopped["report"]      # rapport même si arrêté
        report = c.get(f"/api/workspaces/box/rapports/{stopped['report']}", headers=H).text
        assert "arrêté avant la fin" in report


def test_report_masks_secrets():
    st = State(name="b", target="10.0.0.1")
    st.creds.append(Cred(id="ab12cd34", user="svc", secret="SuperSecret123", kind="mot de passe", valid=True))

    class R:
        started, ended, status, log, jobs = time.time() - 90, time.time(), "done", ["▶ x"], []
    dash = {"counts": {"ports": 0, "urls": 0, "confirmed": 0, "creds": 1, "users": 0}, "actions": []}
    text = autopilot_report(st, R, [], dash, None)
    assert "SuperSecret123" not in text and "`Su…****`" in text and "1 min" in text


def test_plan_uses_existing_playbooks():
    from chocoscan.registry import load_registry
    reg = load_registry()
    assert all(pb_id in reg.playbooks for pb_id, *_ in autopilot.PLAN)


def test_plan_applique_le_domaine_avant_les_vhosts_et_les_conteneurs():
    """Un domaine vu par nmap pendant recon-complete (trop tard pour son propre ffuf-vhosts)
    doit être rattrapé juste après, et les nouveaux outils conteneurs doivent être chaînés."""
    ids = [pb_id for pb_id, *_ in autopilot.PLAN]
    assert ids.index("vhosts-domaine") == ids.index("recon-complete") + 1
    needs_domain = {pb_id: nd for pb_id, _cond, _why, nd in autopilot.PLAN}
    assert needs_domain["vhosts-domaine"] is True
    assert "enum-conteneurs" in ids

    cond = next(c for pb_id, c, _why, _nd in autopilot.PLAN if pb_id == "vhosts-domaine")
    assert cond(State(name="b", target="10.0.0.1", urls=["http://10.0.0.1"])) is True
    assert cond(State(name="b", target="10.0.0.1")) is False

    cond_cont = next(c for pb_id, c, _why, _nd in autopilot.PLAN if pb_id == "enum-conteneurs")
    st_docker = State(name="b", target="10.0.0.1")
    st_docker.services.append(Service("10.0.0.1", 2375, name="docker"))
    assert cond_cont(st_docker) is True
    assert cond_cont(State(name="b", target="10.0.0.1")) is False
