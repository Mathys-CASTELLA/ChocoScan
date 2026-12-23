"""Tests des fonctionnalités HTB end-to-end (points 1, 2, 3, 4, 5, 6, 7 et 9)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient

from chocoscan import postexploit, repeater, shells
from chocoscan.jobs import JobManager
from chocoscan.registry import Tool, load_registry
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

H = {"X-Token": "t"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    with TestClient(create_app(token="t")) as c:
        r = c.post("/api/workspaces", headers=H, json={"name": "box", "target": "127.0.0.1", "domain": "box.htb"})
        assert r.status_code == 201
        yield c


def _drain(q: asyncio.Queue, events: list[dict]) -> None:
    while not q.empty():
        events.append(q.get_nowait())


# ── Point 1 : PTY interactif & registry pty flag ─────────────────────────────

def test_registry_marks_interactive_tools_with_pty():
    reg = load_registry()
    for tid in ("listener", "evil-winrm", "ssh-client", "ssh-key", "impacket-psexec", "impacket-wmiexec"):
        tool = reg.get(tid)
        assert tool is not None, f"Outil manquant : {tid}"
        assert tool.pty is True
        assert tool.to_dict()["pty"] is True


@pytest.mark.skipif(os.name == "nt", reason="PTY POSIX uniquement")
def test_job_manager_pty_start_write_resize_and_exit(tmp_path):
    ws = Workspace("ptybox", tmp_path)
    ws.create("127.0.0.1")
    jm = JobManager()
    events: list[dict] = []

    script = (
        "import sys, os; "
        "print('READY', flush=True); "
        "line = sys.stdin.readline().strip(); "
        "print('ECHO:' + line, flush=True)"
    )
    tool = Tool(id="ssh-client", name="SSH test", phase="access", cmd="python", pty=True)

    async def scenario():
        q = jm.subscribe()
        job = await jm.start(ws, tool, [sys.executable, "-c", script], jm.new_out_base(ws, tool), use_pty=True)
        assert job.pty is True
        # Attendre READY puis envoyer resize + entrée
        for _ in range(40):
            _drain(q, events)
            if any(e.get("type") == "output" and "READY" in e.get("data", "") for e in events):
                break
            await asyncio.sleep(0.05)
        assert jm.resize(job.id, 30, 120) is True
        await jm.write(job.id, "bonjour-pty\n")
        for _ in range(40):
            _drain(q, events)
            if job.status != "running":
                break
            await asyncio.sleep(0.05)
        _drain(q, events)
        jm.unsubscribe(q)
        return job

    job = asyncio.run(scenario())
    assert job.status == "done"
    full = "".join(e.get("data", "") for e in events if e.get("type") == "output")
    assert "ECHO:bonjour-pty" in full


# ── Point 2 : Clé privée SSH & parsing des shells SSH ────────────────────────

def test_cred_keyfile_writes_pem_with_600_and_validates(client):
    r = client.post("/api/workspaces/box/creds", headers=H, json={
        "user": "alice",
        "secret": "-----BEGIN OPENSSH PRIVATE KEY-----\r\nTESTKEY\r\n-----END OPENSSH PRIVATE KEY-----",
        "kind": "clé SSH",
        "service": "ssh",
    })
    assert r.status_code == 200
    cid = r.json()["id"]

    kf = client.post(f"/api/workspaces/box/creds/{cid}/keyfile", headers=H)
    assert kf.status_code == 200
    path = kf.json()["path"]
    assert os.path.isfile(path)
    with open(path, "rb") as f:
        data = f.read()
    assert b"\r\n" not in data
    assert data.endswith(b"\n")
    if os.name != "nt":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600

    assert client.post("/api/workspaces/box/creds/deadbeef/keyfile", headers=H).status_code == 404


def test_shells_recognizes_ssh_and_impacket_exec_tools():
    assert "ssh-client" in shells.SHELL_TOOLS
    assert "ssh-key" in shells.SHELL_TOOLS
    assert "impacket-psexec" in shells.SHELL_TOOLS
    assert shells.job_host({"tool": "ssh-key", "argv": ["ssh", "-i", "/tmp/a.key", "alice@10.10.11.42", "-p", "22"]}) == "10.10.11.42"
    assert shells.guess_os({"tool": "impacket-wmiexec", "argv": ["impacket-wmiexec"]}) == "windows"
    assert shells.guess_os({"tool": "ssh-client", "argv": ["ssh", "alice@10.10.11.42"]}) == "linux"


# ── Point 3 : Atelier Scripts / PoC ──────────────────────────────────────────

def test_workspace_script_studio_crud_and_run(client):
    code = "import sys\nprint('TARGET=' + ' '.join(sys.argv[1:]))\n"

    # Sauvegarde
    r = client.put("/api/workspaces/box/exploits/check.py", headers=H, json={"content": code})
    assert r.status_code == 200
    assert r.json()["name"] == "check.py"

    # Lecture
    g = client.get("/api/workspaces/box/exploits/check.py", headers=H)
    assert g.status_code == 200
    assert "TARGET=" in g.text

    # Rejet extension interdite et traversée de chemin
    assert client.put("/api/workspaces/box/exploits/bad.exe", headers=H, json={"content": "x"}).status_code == 400
    assert client.put("/api/workspaces/box/exploits/..evil.py", headers=H, json={"content": "x"}).status_code == 400

    # Exécution avec substitution {target} et {domain}
    run = client.post("/api/workspaces/box/exploits/check.py/run", headers=H,
                      json={"args": "{target} {domain}", "interpreter": "python3"})
    assert run.status_code == 200
    job_id = run.json()["id"]

    log_text = ""
    for _ in range(40):
        jobs_list = client.get("/api/workspaces/box/jobs", headers=H).json()
        cur = next((j for j in jobs_list if j["id"] == job_id), None)
        if cur and cur["status"] != "running":
            log_text = client.get(f"/api/workspaces/box/jobs/{job_id}/log?raw=1", headers=H).text
            break
        time.sleep(0.05)
    assert "TARGET=127.0.0.1 box.htb" in log_text

    # Suppression
    assert client.delete("/api/workspaces/box/exploits/check.py", headers=H).status_code == 200
    assert client.get("/api/workspaces/box/exploits/check.py", headers=H).status_code == 404


# ── Point 8 : lancer le module Metasploit proposé en Accès ──────────────────

@pytest.mark.skipif(os.name == "nt", reason="faux binaire écrit en script shebang : Linux seulement")
def test_access_msf_launch_ouvre_msfconsole_sans_lancer_lexploit(client, monkeypatch):
    """Le bouton ouvre msfconsole sur le module, RHOSTS/RPORT/LHOST/LPORT déjà posés (et
    `check` pour un exploit), mais ne tape jamais `run` : l'exploitation reste un geste
    de l'utilisateur, tapé dans la console qui s'ouvre (job interactif, pty)."""
    from chocoscan.registry import bin_dir
    bin_dir().mkdir(parents=True, exist_ok=True)
    fake = bin_dir() / "msfconsole"
    fake.write_text("#!/bin/sh\necho \"ARGS:$@\"\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir()}:{os.environ.get('PATH', '')}")

    r = client.post("/api/workspaces/box/access/msf/launch", headers=H,
                    json={"module": "exploit/windows/smb/ms17_010_eternalblue", "rport": 445})
    assert r.status_code == 200, r.text
    job_id = r.json()["id"]

    log_text = ""
    for _ in range(60):
        cur = next((j for j in client.get("/api/workspaces/box/jobs", headers=H).json() if j["id"] == job_id), None)
        if cur and cur["status"] != "running":
            log_text = client.get(f"/api/workspaces/box/jobs/{job_id}/log?raw=1", headers=H).text
            break
        time.sleep(0.05)
    assert "use exploit/windows/smb/ms17_010_eternalblue" in log_text
    assert "set RHOSTS 127.0.0.1" in log_text and "set RPORT 445" in log_text
    assert "set LHOST" in log_text and "check" in log_text
    assert "; run" not in log_text and not log_text.strip().endswith("run")

    # Module invalide : refusé avant tout lancement
    bad = client.post("/api/workspaces/box/access/msf/launch", headers=H,
                      json={"module": "not-a-module; rm -rf /"})
    assert bad.status_code == 400

    # Hors scope : refusé
    out = client.post("/api/workspaces/box/access/msf/launch", headers=H,
                      json={"module": "exploit/windows/smb/ms17_010_eternalblue", "rhost": "8.8.8.8"})
    assert out.status_code == 400 and "scope" in out.text


# ── Point 15 : déployer un .war dans le Tomcat Manager (Jerry) ───────────────

def test_tomcat_deploy_construit_la_bonne_commande_curl():
    from chocoscan.registry import build_argv, load_registry
    tool = load_registry().get("tomcat-deploy")
    argv = build_argv(tool, {"user": "tomcat", "password": "s3rvice", "war_path": "/tmp/shell.war",
                             "url": "http://10.10.10.95:8080", "app_path": "shell", "options": ""})
    assert argv == ["curl", "-s", "-u", "tomcat:s3rvice", "-T", "/tmp/shell.war",
                    "http://10.10.10.95:8080/manager/text/deploy?path=/shell&update=true"]


# ── Point 4 : Hub de transfert de fichiers ───────────────────────────────────

def test_filehub_upload_list_download_delete_and_serve(client):
    up = client.post("/api/workspaces/box/filehub/upload?filename=linpeas.sh",
                     headers=H, content=b"#!/bin/sh\necho ok\n")
    assert up.status_code == 201
    assert up.json()["name"] == "linpeas.sh"

    lst = client.get("/api/workspaces/box/filehub?port=8123", headers=H)
    assert lst.status_code == 200
    data = lst.json()
    assert len(data["files"]) == 1
    cmds = data["files"][0]["commands"]
    assert any(":8123/linpeas.sh" in c["cmd"] for c in cmds["linux"])
    assert any(":8123/linpeas.sh" in c["cmd"] for c in cmds["windows"])

    dl = client.get("/api/workspaces/box/filehub/download?file=linpeas.sh", headers=H)
    assert dl.status_code == 200
    assert dl.content == b"#!/bin/sh\necho ok\n"
    assert dl.headers.get("content-security-policy") == "sandbox"

    # Traversée refusée
    assert client.get("/api/workspaces/box/filehub/download?file=../state.json", headers=H).status_code == 404

    # Démarrage serveur HTTP sur un port libre puis arrêt
    srv = client.post("/api/workspaces/box/filehub/serve", headers=H, json={"kind": "http", "port": 18923})
    assert srv.status_code == 200
    srv_id = srv.json()["id"]
    client.delete(f"/api/workspaces/box/jobs/{srv_id}", headers=H)

    # Suppression
    assert client.delete("/api/workspaces/box/filehub/file?file=linpeas.sh", headers=H).status_code == 200
    assert client.get("/api/workspaces/box/filehub", headers=H).json()["files"] == []


# ── Point 5 : Triage PrivEsc Linux & probe ───────────────────────────────────

def test_linux_privesc_triage_detects_groups_sudo_suid_caps_and_socket(client):
    sample = (
        "uid=1000(www) gid=1000(www) groups=1000(www),999(docker),4(adm)\n"
        "(root) NOPASSWD: /usr/bin/find\n"
        "/usr/bin/python3\n"
        "/usr/bin/python3.12 = cap_setuid+ep\n"
        "srw-rw---- 1 root docker 0 Dec 21 00:00 /var/run/docker.sock\n"
    )
    res = postexploit.analyze_linux_priv(sample)
    titles = [f["title"] for f in res["findings"]]
    assert any("docker" in t.lower() for t in titles)
    assert any("find" in t.lower() for t in titles)
    assert any("cap_setuid" in t.lower() for t in titles)
    assert any("suid python3" in t.lower() for t in titles)

    api_res = client.post("/api/postexploit/linpriv", headers=H, json={"text": sample})
    assert api_res.status_code == 200
    assert len(api_res.json()["findings"]) >= 4

    p_lin = client.get("/api/postexploit/privesc-probe?os=linux", headers=H)
    p_win = client.get("/api/postexploit/privesc-probe?os=windows", headers=H)
    assert p_lin.status_code == 200 and "sudo" in p_lin.json()["cmd"]
    assert p_win.status_code == 200 and "whoami" in p_win.json()["cmd"]


# ── Point 6 : Décodeur / Encodeur & Repeater §FUZZ§ ──────────────────────────

def test_codec_operations_via_api(client):
    enc = client.post("/api/codec", headers=H, json={"op": "b64_encode", "text": "ChocoScan"}).json()
    assert enc["output"] == "Q2hvY29TY2Fu"
    dec = client.post("/api/codec", headers=H, json={"op": "b64_decode", "text": enc["output"]}).json()
    assert dec["output"] == "ChocoScan"

    ps = client.post("/api/codec", headers=H, json={"op": "ps_b64_encode", "text": "whoami"}).json()
    ps_back = client.post("/api/codec", headers=H, json={"op": "ps_b64_decode", "text": ps["output"]}).json()
    assert ps_back["output"] == "whoami"

    u = client.post("/api/codec", headers=H, json={"op": "url_encode", "text": "a b&c=1"}).json()
    assert u["output"] == "a%20b%26c%3D1"
    assert client.post("/api/codec", headers=H, json={"op": "url_decode", "text": u["output"]}).json()["output"] == "a b&c=1"

    hx = client.post("/api/codec", headers=H, json={"op": "hex_encode", "text": "AB"}).json()
    assert hx["output"] == "4142"
    assert client.post("/api/codec", headers=H, json={"op": "hex_decode", "text": "4142"}).json()["output"] == "AB"

    # JWT
    h_b64 = base64.urlsafe_b64encode(json.dumps({"alg": "none", "kid": "1"}).encode()).decode().rstrip("=")
    p_b64 = base64.urlsafe_b64encode(json.dumps({"sub": "admin", "exp": 1735000000}).encode()).decode().rstrip("=")
    jwt_res = client.post("/api/codec", headers=H, json={"op": "jwt", "text": f"{h_b64}.{p_b64}."}).json()
    assert jwt_res["payload"]["sub"] == "admin"
    assert any("alg=none" in n for n in jwt_res["notes"])

    # ViewState
    vs_raw = base64.b64encode(b"\xff\x01\x05hello_viewstate_world" + b"\x00" * 20).decode()
    vs_res = client.post("/api/codec", headers=H, json={"op": "viewstate", "text": vs_raw}).json()
    assert vs_res["is_losformatter"] is True
    assert "hello_viewstate_world" in vs_res["strings"]

    # Timestamp
    ts_res = client.post("/api/codec", headers=H, json={"op": "timestamp", "text": "1735000000"}).json()
    assert "2024-12-24" in ts_res["output"]

    # Opération inconnue
    assert client.post("/api/codec", headers=H, json={"op": "nope", "text": "x"}).status_code == 400


def test_repeater_fuzz_values_and_scoped_execution(client):
    assert repeater.parse_fuzz_values("01..03") == ["01", "02", "03"]
    assert repeater.parse_fuzz_values("a\nb\n\nc") == ["a", "b", "c"]
    with pytest.raises(ValueError):
        repeater.parse_fuzz_values("1..250")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"ADMIN_SECRET_PAGE_LONG_BODY" if self.path.endswith("/2") else b"nope"
            self.send_response(200 if self.path.endswith("/2") else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        res = client.post("/api/workspaces/box/repeater/fuzz", headers=H, json={
            "method": "GET",
            "url": f"http://127.0.0.1:{port}/item/§FUZZ§",
            "values": "1..3",
        })
        assert res.status_code == 200
        items = res.json()["items"]
        assert [x["status"] for x in items] == [404, 200, 404]
        assert items[1]["size"] > items[0]["size"]

        # Hors scope refusé (403)
        denied = client.post("/api/workspaces/box/repeater/fuzz", headers=H, json={
            "method": "GET",
            "url": "http://10.99.99.99/item/§FUZZ§",
            "values": "1..2",
        })
        assert denied.status_code == 403
    finally:
        srv.shutdown()
        srv.server_close()


# ── Point 7 : Kerberos .ccache & injection KRB5CCNAME ────────────────────────

def test_kerberos_ccache_manager_and_job_env_injection(client):
    # 1. Ticket déposé directement dans jobs/ (ex: produit par impacket-getTGT) -> auto-sync
    jobs_dir = Workspace("box").jobs_dir
    jobs_dir.mkdir(parents=True, exist_ok=True)
    (jobs_dir / "admin.ccache").write_bytes(b"\x05\x04FAKECCACHE")

    v = client.get("/api/workspaces/box/kerberos", headers=H).json()
    assert any(t["name"] == "admin.ccache" for t in v["tickets"])

    # 2. Upload manuel
    up = client.post("/api/workspaces/box/kerberos/upload?filename=svc_sql.ccache",
                     headers=H, content=b"\x05\x04UPLOADED")
    assert up.status_code == 201

    # 3. Activation -> KRB5CCNAME renseigné et injecté dans un job script
    act = client.post("/api/workspaces/box/kerberos/active", headers=H, json={"file": "svc_sql.ccache"}).json()
    assert act["active"] == "svc_sql.ccache"
    assert act["krb5ccname"].endswith("svc_sql.ccache")

    client.put("/api/workspaces/box/exploits/envcheck.py", headers=H,
               json={"content": "import os; print('CC=' + os.environ.get('KRB5CCNAME', ''))\n"})
    run = client.post("/api/workspaces/box/exploits/envcheck.py/run", headers=H,
                      json={"args": "", "interpreter": "python3"}).json()
    log_text = ""
    for _ in range(40):
        jobs_list = client.get("/api/workspaces/box/jobs", headers=H).json()
        cur = next((j for j in jobs_list if j["id"] == run["id"]), None)
        if cur and cur["status"] != "running":
            log_text = client.get(f"/api/workspaces/box/jobs/{run['id']}/log?raw=1", headers=H).text
            break
        time.sleep(0.05)
    assert "CC=" in log_text and "svc_sql.ccache" in log_text

    # 4. Suppression du ticket actif -> KRB5CCNAME vidé
    after = client.delete("/api/workspaces/box/kerberos/file?file=svc_sql.ccache", headers=H).json()
    assert after["active"] == ""
    assert after["krb5ccname"] == ""


# ── Point 9 : Détection automatique des flags HTB / CTF ──────────────────────

def test_detect_flags_context_and_false_positive_filtering():
    # Flag HTB{...}
    f1 = postexploit.detect_flags("Found: HTB{ch0c0_sc4n_pwn3d}")
    assert f1 == [{"flag": "HTB{ch0c0_sc4n_pwn3d}", "kind": "flag"}]

    # Flag 32 hex après `cat /home/alice/user.txt`
    f2 = postexploit.detect_flags("$ cat /home/alice/user.txt\na1b2c3d4e5f60718293a4b5c6d7e8f90\n")
    assert f2 == [{"flag": "a1b2c3d4e5f60718293a4b5c6d7e8f90", "kind": "user"}]

    # Flag 32 hex après `type C:\Users\Administrator\Desktop\root.txt`
    f3 = postexploit.detect_flags("C:\\> type C:\\Users\\Administrator\\Desktop\\root.txt\n0f1e2d3c4b5a69788796a5b4c3d2e1f0\n")
    assert f3 == [{"flag": "0f1e2d3c4b5a69788796a5b4c3d2e1f0", "kind": "root"}]

    # Hash 32 hex SANS contexte de lecture de flag -> ignoré (évite faux positifs NTLM/MD5)
    f4 = postexploit.detect_flags("ntlm hash dump:\n31d6cfe0d16ae931b73c59d7e0c089c0\n")
    assert f4 == []


def test_job_manager_emits_flag_detected_event_for_shell_jobs(tmp_path):
    ws = Workspace("flagbox", tmp_path)
    ws.create("127.0.0.1")
    jm = JobManager()
    events: list[dict] = []

    tool = Tool(id="ssh-client", name="SSH", phase="access", cmd="python")

    async def scenario():
        q = jm.subscribe()
        job = await jm.start(
            ws, tool,
            [sys.executable, "-c", "print('cat /root/root.txt'); print('0f1e2d3c4b5a69788796a5b4c3d2e1f0')"],
            jm.new_out_base(ws, tool),
        )
        for _ in range(40):
            _drain(q, events)
            if job.status != "running":
                break
            await asyncio.sleep(0.05)
        _drain(q, events)
        jm.unsubscribe(q)

    asyncio.run(scenario())
    flag_evts = [e for e in events if e.get("type") == "flag_detected"]
    assert len(flag_evts) == 1
    assert flag_evts[0]["flag"] == "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
    assert flag_evts[0]["kind"] == "root"
