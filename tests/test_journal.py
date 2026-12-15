"""Journal de bord horodaté et export writeup / rapport."""
import os
import shlex
import sys
import time

import pytest
from fastapi.testclient import TestClient

from chocoscan import journal
from chocoscan.report import writeup
from chocoscan.server import create_app
from chocoscan.workspace import Cred, DomUser, Finding, Service, State, merge_users

H = {"X-Token": "t"}


@pytest.fixture
def client():
    with TestClient(create_app("t")) as c:
        yield c


def test_changes_detects_new_things():
    st = State(name="b", target="10.10.10.3")
    st.services.append(Service("10.10.10.3", 22, name="ssh"))
    before = journal.snapshot(st)
    st.services.append(Service("10.10.10.3", 445, name="microsoft-ds", product="Samba", version="3.0.20"))
    st.creds.append(Cred(id="a1", user="jdoe", secret="$krb5asrep$23$jdoe@HTB:ab", kind="hash AS-REP"))
    st.creds.append(Cred(id="a2", user="svc", secret="Welcome1", source="cassé (hash TGS)"))
    merge_users(st, [DomUser("marko", desc="Password set to Welcome123!"), DomUser("andy")])
    st.findings.append(Finding(source="cve", title="Samba usermap", cve="CVE-2007-2447",
                               confidence="confirmé", host="10.10.10.3", port=445))
    kinds = {k: (t, d) for k, t, d in journal.changes(before, st)}
    assert kinds["port"][0] == "1 port(s) ouvert(s) : 445/microsoft-ds" and "Samba 3.0.20" in kinds["port"][1]
    assert kinds["cracked"][0] == "Mot de passe cassé : svc"
    assert kinds["cred"][0] == "1 hash AS-REP récupéré(s) : jdoe"
    assert kinds["user"] == ("Description suspecte : marko", "Password set to Welcome123!")
    assert kinds["vuln"][0] == "CVE-2007-2447 confirmée sur 10.10.10.3:445"
    assert journal.changes(journal.snapshot(st), st) == []


def test_pin_phase_after_foothold():
    st = State(name="b", target="x")
    assert journal.phase_for_pin(st, "access", time.time()) == "access"
    journal.add_entry(st, "foothold", "Shell www-data", ts=time.time() - 5)
    assert journal.phase_for_pin(st, "access", time.time()) == "post"
    assert journal.phase_for_pin(st, "enum", time.time()) == "enum"


def wait_journal(client, kind, n=1):
    for _ in range(60):
        j = client.get("/api/workspaces/box", headers=H)
        entries = [e for e in j.json()["journal"] if e["kind"] == kind]
        if len(entries) >= n:
            return entries
        time.sleep(0.1)
    raise AssertionError(f"pas d'entrée {kind}")


def test_journal_api_and_writeups(client):
    client.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5", "domain": "box.htb"})
    st = client.get("/api/workspaces/box", headers=H).json()
    assert st["journal"][0]["kind"] == "start" and "10.10.11.5" in st["journal"][0]["text"]

    # Un vrai job : entrée automatique avec la commande exacte
    r = client.post("/api/workspaces/box/jobs", headers=H,
                    json={"tool": "serve-peas", "values": {"http_port": "--help", "peas_dir": "/tmp"}})
    job_id = r.json()["id"]
    job_entry = wait_journal(client, "job")[0]
    assert job_entry["job"] == job_id and job_entry["phase"] == "post" and "--help" in job_entry["command"]

    # Épingler un extrait de ce job : commande et phase retrouvées
    r = client.post("/api/workspaces/box/journal", headers=H,
                    json={"kind": "pin", "job": job_id, "detail": "usage: server.py [-h]\n  --bind"})
    assert r.status_code == 201, r.text
    pin = r.json()
    assert pin["phase"] == "post" and pin["text"].startswith("Extrait de") and "--help" in pin["command"]
    assert client.post("/api/workspaces/box/journal", headers=H,
                       json={"kind": "pin", "job": "nope", "detail": "x"}).status_code == 404
    assert client.post("/api/workspaces/box/journal", headers=H,
                       json={"kind": "job", "text": "x"}).status_code == 400          # réservé aux jobs
    assert client.post("/api/workspaces/box/journal", headers=H,
                       json={"kind": "note", "text": "  "}).status_code == 400

    foot = client.post("/api/workspaces/box/journal", headers=H,
                       json={"kind": "foothold", "text": "Shell www-data via upload PHP"}).json()
    assert foot["phase"] == "access"
    client.post("/api/workspaces/box/journal", headers=H,
                json={"kind": "privesc", "text": "root via sudo vim", "detail": "sudo vim -c ':!/bin/sh'"})
    client.post("/api/workspaces/box/journal", headers=H,
                json={"kind": "flag", "text": "root.txt", "detail": "0123456789abcdef0123456789abcdef"})
    client.post("/api/workspaces/box/journal", headers=H,
                json={"kind": "vuln", "text": "Upload sans contrôle d'extension", "phase": "access"})
    client.post("/api/workspaces/box/creds", headers=H, json={"user": "bob", "secret": "hunter2", "valid": True})

    # Modifier puis supprimer une note
    note = client.post("/api/workspaces/box/journal", headers=H, json={"kind": "note", "text": "brouillon"}).json()
    assert client.patch(f"/api/workspaces/box/journal/{note['id']}", headers=H,
                        json={"text": "propre"}).json()["text"] == "propre"
    client.delete(f"/api/workspaces/box/journal/{note['id']}", headers=H)
    kinds = [e["kind"] for e in client.get("/api/workspaces/box", headers=H).json()["journal"]]
    assert "note" not in kinds and kinds.count("cred") == 1

    md = client.get("/api/workspaces/box/writeup.md?style=htb", headers=H).text
    assert md.startswith("# box : writeup")
    assert "**Accès initial** : Shell www-data via upload PHP" in md
    assert "## Élévation de privilèges" in md and "sudo vim -c" in md
    py = "python3" if os.name != "nt" else shlex.quote(sys.executable)      # Windows : le Python de ChocoScan
    assert f"```bash\n{py} -m http.server --help -d /tmp\n```" in md     # commande exacte
    assert "0123456789abcdef0123456789abcdef" not in md and "0123…" in md   # flag masqué
    assert "| bob | `hunter2` |" in md and "## Chronologie" in md
    shown = client.get("/api/workspaces/box/writeup.md?style=htb&flags=true", headers=H).text
    assert "0123456789abcdef0123456789abcdef" in shown

    rep = client.get("/api/workspaces/box/writeup.md?style=pentest", headers=H).text
    assert rep.startswith("# Rapport de test d'intrusion : box")
    assert "Upload sans contrôle d'extension" in rep and "Identifiants valides obtenus" in rep
    assert "## Annexe A. Commandes lancées" in rep and "## 4. Déroulé technique" in rep
    assert client.get("/api/workspaces/box/writeup.md?style=x", headers=H).status_code == 400


def test_writeup_without_journal_still_works():
    st = State(name="old", target="10.0.0.1")       # workspace créé avant le journal
    md = writeup(st, [], style="htb")
    assert "_à compléter_" in md and "Aucun flag" in md
    assert "Aucun constat" in writeup(st, [], style="pentest")


def test_clean_command_shortens_internal_paths(tmp_path):
    from chocoscan.report import _clean_command
    jobs_dir = tmp_path / "ws" / "box" / "jobs"
    cmd = f"nmap -sC -sV -oX {jobs_dir}/20261210-nmap-quick-ab12.xml -iL {jobs_dir.parent}/users.txt 10.10.11.5"
    assert _clean_command(cmd, "20261210-nmap-quick-ab12", "nmap-quick", jobs_dir) == \
        "nmap -sC -sV -oX nmap-quick.xml -iL ./users.txt 10.10.11.5"


def test_rerun_command_listed_once_in_writeup(tmp_path):
    from chocoscan import journal as j
    from types import SimpleNamespace as NS
    jobs_dir = tmp_path / "box" / "jobs"
    st = State(name="box", target="10.0.0.1")
    jobs = []
    for i, parsed in enumerate(["0 service(s)", "3 service(s)"]):
        jid = f"2026-nmap-quick-{i}"
        cmd = f"nmap -sC -oX {jobs_dir}/{jid}.xml 10.0.0.1"
        jobs.append({"id": jid, "tool": "nmap-quick", "command": cmd, "status": "done", "started": i})
        j.record_job(st, NS(id=jid, tool_name="Nmap rapide", parsed=parsed, command=cmd, status="done", ended=100 + i),
                     "recon", [])
    md = writeup(st, jobs, style="htb", jobs_dir=jobs_dir)
    recon = md.split("## Reconnaissance")[1].split("## Flags")[0]
    assert recon.count("nmap -sC -oX nmap-quick.xml 10.0.0.1") == 1 and "3 service(s)" in recon
    assert md.split("## Chronologie")[1].count("Nmap rapide") == 2          # la chronologie garde tout
