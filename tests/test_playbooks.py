import time

import pytest
import yaml
from fastapi.testclient import TestClient

from chocoscan.playbooks import Step, expand_step, validate_playbook
from chocoscan.registry import load_registry
from chocoscan.server import create_app
from chocoscan.workspace import Service, State

H = {"X-Token": "t"}


def state(**kw):
    st = State(name="b", target="10.10.11.5", scope=["10.10.11.5", "box.htb"])
    for k, v in kw.items():
        setattr(st, k, v)
    return st


def test_builtin_playbooks_are_valid():
    reg = load_registry()
    assert {"recon-complete", "enum-smb-ad", "exploits-auto"} <= set(reg.playbooks)
    assert reg.to_dict()["playbooks"][0]["steps"][0]["name"] == "Nmap rapide"


def test_expand_for_each_and_conditions():
    st = state(urls=["http://box.htb", "http://box.htb:8080"],
               services=[Service("10.10.11.5", 80, product="nginx", version="1.18.0 (Ubuntu)"),
                         Service("10.10.11.5", 8080, product="nginx", version="1.18.0"),
                         Service("10.10.11.5", 22, product="OpenSSH", version="8.9p1")])
    items, _ = expand_step(Step("ffuf-dirs", for_each="url"), st)
    assert [i["url"] for i in items] == ["http://box.htb", "http://box.htb:8080"]
    items, _ = expand_step(Step("searchsploit", for_each="service"), st)
    assert [i["query"] for i in items] == ["nginx 1.18.0", "OpenSSH 8.9p1"]     # dédoublonné
    assert expand_step(Step("x", when="domain"), st) == ([], "pas de domaine défini")
    assert expand_step(Step("x", when_port=[445]), st)[0] == []
    assert expand_step(Step("x", when_port=[22, 445]), st)[0] == [{}]
    assert len(expand_step(Step("x", for_each="url", max=1), st)[0]) == 1


@pytest.mark.parametrize("patch,msg", [
    ({"steps": [{"tool": "nope"}]}, "outil inconnu"),
    ({"steps": [{"tool": "nmap-quick", "for_each": "host"}]}, "for_each"),
    ({"phase": "pwn"}, "Phase inconnue"),
    ({"parallel": 99}, "parallel"),
])
def test_validation(patch, msg):
    reg = load_registry()
    raw = {"id": "pb", "name": "PB", "phase": "recon", "steps": ["nmap-quick"], **patch}
    with pytest.raises(ValueError, match=msg):
        validate_playbook(raw, reg.phases, reg.tools)


def test_playbook_runs_steps_in_order_with_for_each(isolated_home):
    # Deux faux outils qui écrivent dans leur sortie, et un playbook perso
    d = isolated_home / "tools.d"
    d.mkdir(parents=True)
    (d / "fake.yaml").write_text(yaml.safe_dump({
        "tools": [
            {"id": "say", "name": "Say", "phase": "recon", "needs": "python3",
             "cmd": "python3 -c \"import sys; print('step', sys.argv[1])\" {url}"},
            {"id": "slow", "name": "Slow", "phase": "recon", "needs": "python3",
             "cmd": "python3 -c \"import time; time.sleep(30)\" {target}"},
        ],
        "playbooks": [
            {"id": "demo", "name": "Démo", "phase": "recon",
             "steps": [{"tool": "say", "for_each": "url"},
                       {"tool": "say", "when": "domain"},
                       # un outil fourni (nmap) serait sauté « non installé » sur une machine sans nmap
                       {"tool": "say", "when_port": [445]}]},
            {"id": "long", "name": "Long", "phase": "recon", "steps": ["slow"]},
        ],
    }))
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
        ws_state = c.get("/api/workspaces/box", headers=H).json()
        assert ws_state["urls"] == []
        # On simule des URLs déjà découvertes
        from chocoscan.workspace import Workspace
        Workspace("box").update(lambda st: st.urls.extend(["http://10.10.11.5", "http://10.10.11.5:8080"]))

        run = c.post("/api/workspaces/box/playbooks/demo", headers=H).json()
        for _ in range(100):
            runs = c.get("/api/workspaces/box/playbooks", headers=H).json()
            if runs[0]["status"] != "running":
                break
            time.sleep(0.1)
        r = runs[0]
        assert r["id"] == run["id"] and r["status"] == "done", r
        assert len(r["jobs"]) == 2                              # une fois par URL
        assert any("pas de domaine" in l for l in r["log"])
        assert any("port 445 fermé" in l for l in r["log"])
        logs = [c.get(f"/api/workspaces/box/jobs/{j}/log", headers=H).text for j in r["jobs"]]
        assert sorted(l.splitlines()[-1] for l in logs) == ["step http://10.10.11.5", "step http://10.10.11.5:8080"]

        # Arrêt d'un playbook en cours + un seul playbook à la fois
        run = c.post("/api/workspaces/box/playbooks/long", headers=H).json()
        assert c.post("/api/workspaces/box/playbooks/demo", headers=H).status_code == 409
        time.sleep(0.5)
        c.delete(f"/api/playbooks/runs/{run['id']}", headers=H)
        for _ in range(50):
            runs = c.get("/api/workspaces/box/playbooks", headers=H).json()
            jobs = c.get("/api/workspaces/box/jobs", headers=H).json()
            if runs[0]["status"] != "running" and jobs[0]["status"] != "running":
                break
            time.sleep(0.1)
        assert runs[0]["status"] == "cancelled"
        assert jobs[0]["status"] == "cancelled"


def test_noisy_steps_skipped_in_real_mode(isolated_home):
    d = isolated_home / "tools.d"
    d.mkdir(parents=True)
    (d / "fake.yaml").write_text(yaml.safe_dump({
        "tools": [
            {"id": "quiet", "name": "Quiet", "phase": "recon", "needs": "python3",
             "cmd": "python3 -c \"print('q')\" {mode} {target}", "modes": {"ctf": "fast", "reel": "slow"}},
            {"id": "loud", "name": "Loud", "phase": "recon", "needs": "python3", "noisy": True,
             "cmd": "python3 -c \"print('l')\" {target}"},
        ],
        "playbooks": [{"id": "mix", "name": "Mix", "phase": "recon", "steps": ["quiet", "loud"]}],
    }))
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5", "mode": "reel"})
        c.post("/api/workspaces/box/playbooks/mix", headers=H)
        for _ in range(100):
            r = c.get("/api/workspaces/box/playbooks", headers=H).json()[0]
            if r["status"] != "running":
                break
            time.sleep(0.1)
        assert r["status"] == "done" and len(r["jobs"]) == 1
        assert any("bruyant" in l for l in r["log"])
        job = c.get("/api/workspaces/box/jobs", headers=H).json()[0]
        assert "slow" in job["argv"] or "slow" in job.get("command", "")


def test_step_options_and_creds_from_identifiants(isolated_home):
    d = isolated_home / "tools.d"
    d.mkdir(parents=True)
    (d / "fake.yaml").write_text(yaml.safe_dump({
        "tools": [{"id": "auth", "name": "Auth", "phase": "access", "needs": "python3",
                   "cmd": "python3 -c \"import sys; print(*sys.argv[1:])\" {options} {user} {password}",
                   "options": [{"id": "smb", "args": "smb", "group": "p", "default": True},
                               {"id": "winrm", "args": "winrm", "group": "p"}]}],
        "playbooks": [{"id": "reuse", "name": "Reuse", "phase": "access", "steps": [
            {"tool": "auth", "when": ["user", "domain"], "options": ["winrm"]},
            {"tool": "auth", "when": "user"}]}],
    }))
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5", "domain": "box.htb"})

        def run_pb():
            c.post("/api/workspaces/box/playbooks/reuse", headers=H)
            for _ in range(100):
                r = c.get("/api/workspaces/box/playbooks", headers=H).json()[0]
                if r["status"] != "running":
                    return r
                time.sleep(0.1)

        r = run_pb()                                   # aucun identifiant : tout est sauté
        assert r["jobs"] == [] and any("aucun identifiant" in l for l in r["log"])

        c.post("/api/workspaces/box/creds", headers=H, json={"user": "bad", "secret": "x", "valid": False})
        c.post("/api/workspaces/box/creds", headers=H, json={"user": "svc", "secret": "Pass1"})
        c.post("/api/workspaces/box/creds", headers=H, json={"user": "admin", "secret": "S3cret", "valid": True})
        r = run_pb()
        logs = sorted(c.get(f"/api/workspaces/box/jobs/{j}/log", headers=H).text.splitlines()[-1] for j in r["jobs"])
        assert logs == ["smb admin S3cret", "winrm admin S3cret"]      # le valide passe avant le non testé


def test_step_validation_errors():
    reg = load_registry()
    with pytest.raises(ValueError, match="option inconnue"):
        validate_playbook({"id": "x", "name": "X", "phase": "access",
                           "steps": [{"tool": "nxc-auth", "options": ["telnet"]}]}, reg.phases, reg.tools)
    with pytest.raises(ValueError, match="when"):
        validate_playbook({"id": "x", "name": "X", "phase": "access",
                           "steps": [{"tool": "nxc-auth", "when": ["moon"]}]}, reg.phases, reg.tools)
    assert {"active-directory", "reuse-creds"} <= set(reg.playbooks)
