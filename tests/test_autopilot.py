"""Pilote automatique : enchaînement selon les ports, domaine, rapport."""

import os
import time

import pytest
import yaml
from fastapi.testclient import TestClient

from chocoscan import autopilot
from chocoscan.dashboard import ENUM_PORTS
from chocoscan.report import autopilot_report
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Finding, HostName, Service, State, Workspace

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


def wait_done(c, ws="box", tries=150):
    for _ in range(tries):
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
    """Un domaine vu pendant la recon (nmap, reverse DNS) doit être rattrapé par vhosts-domaine,
    qui vient après recon-complete ET recon-approfondie (tous deux peuvent le révéler)."""
    ids = [pb_id for pb_id, *_ in autopilot.PLAN]
    assert ids.index("vhosts-domaine") > ids.index("recon-complete")
    # Le scan de tous les ports vient tôt (avant l'énumération), pour voir les services hors top 1000
    assert ids.index("recon-approfondie") < ids.index("enum-smb-ad")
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


def test_crackable_groups_regroupe_par_mode_et_saute_les_casses():
    """Les hashes récoltés sont regroupés par mode hashcat ; ceux déjà cassés (note « cassé »)
    et les types sans mode sont ignorés (base du cassage automatique — Forest, Sauna, Active)."""
    s = State(name="b", target="10.0.0.1")
    s.creds = [
        Cred(id="1", user="svc", secret=r"$krb5asrep$23$svc@HTB:aa", kind="hash AS-REP"),
        Cred(id="2", user="x", secret=r"$krb5asrep$23$x@HTB:bb", kind="hash AS-REP"),
        Cred(id="3", user="adm", secret=r"$krb5tgs$23$adm:cc", kind="hash Kerberoast"),
        Cred(id="4", user="done", secret=r"$krb5asrep$23$done@HTB:dd", kind="hash AS-REP", note="cassé"),
        Cred(id="5", user="w", secret=r"WPA*01*deadbeef", kind="hash WPA"),
    ]
    groups = dict(autopilot.crackable_groups(s))
    assert sorted(groups) == [13100, 18200]          # Kerberoast RC4 et AS-REP RC4
    assert len(groups[18200]) == 2                   # 2 AS-REP non cassés, le cassé exclu
    assert 22000 not in groups                       # WPA (Wi-Fi) non tenté par le pilote


def test_tune_playbook_saute_kerbrute_si_utilisateurs_connus():
    """kerbrute (8 M de noms) est retiré de l'AD dès que des utilisateurs sont déjà connus."""
    from chocoscan.registry import load_registry
    from chocoscan.workspace import DomUser
    ad = load_registry().playbooks["active-directory"]
    with_users = State(name="b", target="10.0.0.1")
    with_users.users = [DomUser("svc-alfresco", "nxc-users")]
    tuned, note = autopilot._tune_playbook(ad, with_users)
    assert not any(s.tool == "kerbrute-users" for s in tuned.steps) and "kerbrute" in note
    # Sans utilisateur connu : kerbrute reste (c'est lui qui les découvre)
    kept, note2 = autopilot._tune_playbook(ad, State(name="b", target="10.0.0.1"))
    assert any(s.tool == "kerbrute-users" for s in kept.steps) and note2 == ""


def test_after_crack_rejoue_les_playbooks_a_identifiants():
    """Les playbooks rejoués après cassage sont bien dans le plan (sinon KeyError au rejeu)."""
    plan_ids = {p[0] for p in autopilot.PLAN}
    assert set(autopilot.AFTER_CRACK) <= plan_ids


# ── Accès initial et élévation automatiques (CTF uniquement) ─────────────────

def fake_searchsploit(tmp_path, monkeypatch):
    db = tmp_path / "exploitdb" / "exploits" / "unix" / "remote"
    db.mkdir(parents=True)
    (db / "49757.py").write_text("# vsftpd 2.3.4 - Backdoor\nprint('demo')\n")
    (db / "49757.py").chmod(0o755)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    out = f"  Exploit: vsftpd 2.3.4 - Backdoor\\n     Path: {db / '49757.py'}\\n"
    (bindir / "searchsploit").write_text(f'#!/bin/sh\nprintf "{out}"\n')
    (bindir / "searchsploit").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")


@pytest.mark.skipif(os.name == "nt", reason="faux binaire écrit en script #! : Linux seulement")
def test_autopilot_tente_laccess_avec_lexploit_edb(isolated_home, monkeypatch, tmp_path):
    """Après la recherche de CVE, le pilote récupère et lance tout seul le meilleur exploit
    Exploit-DB trouvé — jamais un module Metasploit seul (voir attempt_access)."""
    fake_playbooks(isolated_home)
    fake_searchsploit(tmp_path, monkeypatch)
    monkeypatch.setattr(autopilot, "PLAN", [("p-recon", lambda st: True, "", False)])
    monkeypatch.setattr(autopilot, "SHELL_WAIT", 0.1)   # pas besoin d'attendre 20s dans un test

    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.3"})

        def seed(st):
            st.findings.append(Finding("cve", "faille sans module msf", cve="CVE-9999-0005",
                                       host="10.10.10.3", port=21, confidence="confirmé", detail="EDB-49757"))
        Workspace("box").update(seed)

        r = c.post("/api/workspaces/box/autopilot", headers=H)
        assert r.status_code == 200
        run = wait_done(c)
    assert any("EDB-49757" in line for line in run["log"])
    assert (Workspace("box").dir / "exploits" / "49757.py").is_file()


def test_autopilot_tente_lelevation_quand_un_shell_est_connecte(isolated_home, monkeypatch):
    """Une fois le plan fini, si un shell est déjà connecté, le pilote le sonde et tente la
    meilleure piste trouvée — sans attendre de clic, une seule fois."""
    fake_playbooks(isolated_home)
    monkeypatch.setattr(autopilot, "PLAN", [("p-recon", lambda st: True, "", False)])

    calls = []

    async def fake_exec_shell(self, job_id, cmd, *, timeout=15.0, windows=None):
        calls.append(cmd)
        if len(calls) == 1:
            return {"stdout": "uid=1000(www) gid=1000(www)\n==SUDO==\n(root) NOPASSWD: /usr/bin/find\n"
                             "==SUID==\n/usr/bin/bash\n", "stderr": "", "truncated": False}
        return {"stdout": "ok\n", "stderr": "", "truncated": False}
    monkeypatch.setattr("chocoscan.jobs.JobManager.exec_shell", fake_exec_shell)

    fake_job = {"id": "s1", "tool": "listener", "tool_name": "Listener netcat", "status": "running",
               "started": 1.0, "argv": ["nc", "-lvnp", "4444"], "command": "nc -lvnp 4444",
               "workspace": "box", "shell_connected": True}
    monkeypatch.setattr("chocoscan.jobs.JobManager.list_jobs", lambda self, ws: [fake_job])

    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.3"})
        r = c.post("/api/workspaces/box/autopilot", headers=H)
        assert r.status_code == 200
        run = wait_done(c)
    assert any("Tentative d'élévation" in line for line in run["log"])
    assert len(calls) == 2 and "-exec /bin/sh" in calls[1]       # sonde, puis la piste tentée
    assert Workspace("box").load().privesc.get("os") == "linux"


def test_autopilot_elevation_sans_shell_ne_bloque_pas(isolated_home, monkeypatch):
    """Sans exploit lancé ni shell connecté, le pilote passe l'élévation sans attendre
    (pas de pause de SHELL_WAIT quand rien n'a été tenté)."""
    fake_playbooks(isolated_home)
    monkeypatch.setattr(autopilot, "PLAN", [("p-recon", lambda st: True, "", False)])
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.3"})
        r = c.post("/api/workspaces/box/autopilot", headers=H)
        assert r.status_code == 200
        run = wait_done(c)         # wait_done laisse 15s : échoue si SHELL_WAIT (20s) était attendu
    assert any("aucun shell connecté" in line for line in run["log"])
