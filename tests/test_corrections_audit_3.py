"""Troisième relecture (décembre 2026) : un test par bug corrigé."""

import asyncio
import os
import stat
import sys
import time

import pytest
from fastapi.testclient import TestClient

from chocoscan import cves, dashboard, hashes
from chocoscan import jobs as jobs_mod
from chocoscan.cracktools import _shown_password
from chocoscan.jobs import JobManager
from chocoscan.parsers import get_parser
from chocoscan.parsers.nmap import parse_xml
from chocoscan.registry import Tool, load_registry
from chocoscan.server import create_app
from chocoscan.workspace import (Cred, Finding, HostName, Service, State, Workspace, apply_domain, merge_results)

H = {"X-Token": "t"}
NET = "10.0.0.0/24"
posix = pytest.mark.skipif(os.name == "nt", reason="groupes de processus et sh : POSIX seulement")


def _host(ip):
    return (f'<host><address addr="{ip}" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/>'
            '<service name="http"/><script id="http-vuln-x" output="State: VULNERABLE"/></port></ports></host>')


TWO = f"<nmaprun>{_host('10.0.0.5')}{_host('10.0.0.7')}</nmaprun>"


# ── 1. Même faille sur deux machines ──────────────────────────────────────────

def test_same_nmap_finding_kept_on_each_host():
    st, res = State("n", NET, scope=[NET]), parse_xml(TWO)
    merge_results(st, res.services, res.urls, res.findings)
    merge_results(st, res.services, res.urls, parse_xml(TWO).findings)          # relancer ne double rien
    assert [f.host for f in st.findings] == ["10.0.0.5", "10.0.0.7"]


def test_nmap_cve_reported_on_each_host_and_port():
    st = State("n", NET, scope=[NET])
    st.findings = [Finding("nmap", f"smb-vuln-ms17-010 sur {ip}", host=ip) for ip in ("10.0.0.5", "10.0.0.7")]
    cves.refresh(st)
    cves.refresh(st)
    assert [(f.cve, f.host) for f in st.findings if f.source == "cve"] == [
        ("CVE-2017-0144", "10.0.0.5"), ("CVE-2017-0144", "10.0.0.7")]


# ── 2. Le domaine ne remplace que l'IP qui le porte ───────────────────────────

def test_domain_only_replaces_its_own_host_on_a_network():
    st = State("n", NET, domain="corp.local", hostnames=[HostName("corp.local", "10.0.0.7")])
    assert parse_xml(TWO, "corp.local", st).urls == ["http://10.0.0.5", "http://corp.local"]
    st.services = parse_xml(TWO).services
    apply_domain(st, "corp.local")
    assert st.urls == ["http://corp.local"]
    st.urls.append("http://10.0.0.5")
    d = dashboard.build(st, [], [], load_registry())
    assert {h["host"]: h["ports"][0]["urls"] for h in d["hosts"]} == {
        "10.0.0.5": ["http://10.0.0.5"], "10.0.0.7": ["http://corp.local"]}


@pytest.mark.parametrize("target", ["10.0.0.5", "10.0.0.5/32", "box.htb"])
def test_single_target_still_uses_the_domain(target):
    st = State("b", target, domain="box.htb")
    assert parse_xml(f"<nmaprun>{_host('10.0.0.5')}</nmaprun>", "box.htb", st).urls == ["http://box.htb"]


# ── 3. Un verdict survit au recalcul des CVE ──────────────────────────────────

@pytest.mark.parametrize("finding", [
    Finding("nmap", "distcc-cve2004-2687 sur le port 3632", host="10.0.0.5", port=3632),
    Finding("ffuf", "200 x", url="http://10.0.0.5/cgi-bin/user.sh", status=200)])
@pytest.mark.parametrize("vulnerable, expected", [(False, cves.DISMISSED), (True, cves.CONFIRMED)])
def test_verdict_survives_refresh(finding, vulnerable, expected):
    st = State("b", "10.0.0.5", findings=[finding])
    cves.refresh(st)
    c = next(f for f in st.findings if f.source == "cve")
    cves.apply_verdict(st, c.cve, c.host, c.port, vulnerable)
    for _ in range(2):
        cves.refresh(st)
        assert [f.confidence for f in st.findings if f.source == "cve"] == [expected]


# ── 4. Mots de passe contenant « : » ──────────────────────────────────────────

@pytest.mark.parametrize("shown, source, password", [
    ("0:pa:ss1", "0:$y$j9T$a$b", "pa:ss1"),
    ("id_rsa:pa:ss1", "id_rsa:$sshng$x", "pa:ss1"),
    ("a.zip/f:pa:ss1:f:a.zip::a.zip", "a.zip/f:$pkzip$x$/pkzip$:f:a.zip::a.zip", "pa:ss1"),
    ("0:simple", "0:$y$j9T$a$b", "simple")])
def test_john_password_with_colon(shown, source, password):
    assert _shown_password(shown, source) == password


def test_johncrack_parser_password_and_hash_with_colons(tmp_path):
    ntlmv2 = "bob::CORP:1122334455667788:" + "a" * 32 + ":0101"
    st = State("b", "x", creds=[Cred("a1", "root", "$y$j9T$a$b", "hash"), Cred("a2", "bob", ntlmv2, "hash NetNTLMv2")])
    out = "".join(f"CHOCOSCAN_CRACKED_HASH:{h}:pa:ss1\n" for h in ("$y$j9T$a$b", ntlmv2))
    assert hashes.apply_cracked(st, get_parser("johncrack")(tmp_path / "j", out, st).cracked) == 2
    assert {(c.user, c.secret) for c in st.creds if c.kind == "mot de passe"} == {("root", "pa:ss1"), ("bob", "pa:ss1")}


@posix
def test_crack_hash_command_keeps_colon(tmp_path):
    import subprocess
    john = tmp_path / "john"
    john.write_text('#!/bin/sh\n[ "$1" = "--show" ] && echo "0:pa:ss1" && echo "1 password hash cracked, 0 left"\nexit 0\n')
    john.chmod(john.stat().st_mode | stat.S_IXUSR)
    (tmp_path / "h").write_text("$y$j9T$a$b\n")
    out = subprocess.run([sys.executable, "-m", "chocoscan", "crack-hash", "--hashfile", str(tmp_path / "h"),
                          "--wordlist", str(tmp_path / "h")], capture_output=True, text=True, encoding="utf-8",
                         env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}).stdout
    assert "CHOCOSCAN_CRACKED_HASH:$y$j9T$a$b:pa:ss1" in out


# ── 5. Partage en lecture seule et reverse shell ; 7. jeton accentué ──────────

def test_read_only_share_never_blocks_the_local_revshell(isolated_home):
    with TestClient(create_app("t", port=18820)) as c:
        Workspace("a").create("10.0.0.5")

        def revshell(token):          # LHOST invalide : 400 dit qu'on a passé le contrôle, sans rien lancer
            return c.post("/api/workspaces/a/revshell", headers={"X-Token": token}, json={"lhost": "pas une ip"}).status_code
        c.post("/api/remote/start", headers=H, json={"read_only": True})
        assert (revshell("t"), revshell(c.app.state.remote.token)) == (400, 403)
        assert c.post("/api/remote/stop", headers=H).json()["read_only"] is False
        assert revshell("t") == 400


def test_token_with_accent_is_refused_cleanly():
    c = TestClient(create_app("t"), raise_server_exceptions=False)
    assert c.get("/api/workspaces", headers={"X-Token": "é".encode("latin-1")}).status_code == 401


# ── 6. Processus laissés par un outil ─────────────────────────────────────────

def _sh(script, scenario):
    async def go():
        ws, jm = Workspace("box"), JobManager()
        ws.create("10.0.0.5")
        tool = Tool(id="listener", name="x", phase="post", cmd="sh")
        job = await jm.start(ws, tool, ["sh", "-c", script], jm.new_out_base(ws, tool))
        try:
            return await scenario(ws, jm, job)
        finally:
            await jm.shutdown()
    return asyncio.run(go())


@posix
@pytest.mark.parametrize("daemon", ["sleep 20", "sh -c 'while echo x; do sleep 0.05; done'"])
def test_detached_process_does_not_hold_the_job(daemon, monkeypatch):
    monkeypatch.setattr(jobs_mod, "EXIT_GRACE", 0.2)
    monkeypatch.setattr(jobs_mod, "EXIT_MAX", 0.5)

    async def scenario(ws, jm, job):
        await asyncio.wait_for(jm.wait(job.id), 8)
        return job.status, jm.read_log(ws, job.id), jm.busy("box")
    status, log, busy = _sh(f"setsid {daemon} & echo fini", scenario)
    assert status == "done" and "fini" in log and not busy


@posix
def test_child_of_the_tool_is_still_waited_for(monkeypatch):
    # Un enfant du même groupe travaille encore : sa sortie compte, même après un long silence
    monkeypatch.setattr(jobs_mod, "EXIT_GRACE", 0.1)

    async def scenario(ws, jm, job):
        await asyncio.wait_for(jm.wait(job.id), 8)
        return jm.read_log(ws, job.id)
    assert "resultat" in _sh("(sleep 1; echo resultat) & exit 0", scenario)


@posix
def test_stop_kills_children_that_ignore_sigterm(tmp_path, monkeypatch):
    monkeypatch.setattr(jobs_mod, "EXIT_GRACE", 0.1)
    beat = tmp_path / "beat"                         # grossit tant que l'enfant vit

    async def scenario(ws, jm, job):
        await asyncio.sleep(0.6)
        await jm.cancel(job.id)
        await asyncio.wait_for(jm.wait(job.id), 5)
        size = beat.stat().st_size
        await asyncio.sleep(0.6)
        return job.status, size, beat.stat().st_size
    status, size, later = _sh(f"(trap '' TERM; while :; do echo x >> '{beat}'; sleep 0.1; done) & exit 0", scenario)
    assert status == "cancelled" and size > 0 and later == size


# ── Performance ───────────────────────────────────────────────────────────────

@posix
def test_exec_shell_does_not_reread_everything_for_each_chunk(monkeypatch):
    read = [0]
    orig = jobs_mod.strip_ansi
    monkeypatch.setattr(jobs_mod, "strip_ansi", lambda t: (read.__setitem__(0, read[0] + len(t)), orig(t))[1])

    async def scenario(ws, jm, job):
        return await jm.exec_shell(job.id, "head -c 750000 /dev/zero | base64", timeout=30)
    res = _sh("exec sh", scenario)
    assert res["ok"] and len(res["stdout"].replace("\n", "")) == 1_000_000
    assert read[0] < 12_000_000                      # avant : plus de 100 millions de caractères relus


def test_analysis_does_not_freeze_the_event_loop(monkeypatch):
    from chocoscan.parsers import ParseResult

    def slow(base, console, state):
        time.sleep(0.6)
        return ParseResult(services=[Service("10.0.0.5", 80)])
    monkeypatch.setattr(jobs_mod, "get_parser", lambda name: slow)

    async def go():
        ws, jm = Workspace("box"), JobManager()
        ws.create("10.0.0.5")
        tool = Tool(id="x", name="x", phase="recon", cmd="python3", parser="nmap")
        job = await jm.start(ws, tool, [sys.executable, "-c", "print(1)"], jm.new_out_base(ws, tool))
        done, lag, busy_after_exit = asyncio.create_task(jm.wait(job.id)), 0.0, False
        while not done.done():
            t = time.perf_counter()
            await asyncio.sleep(0.01)
            lag = max(lag, time.perf_counter() - t)
            busy_after_exit |= bool(job.ended) and jm.busy("box")      # le processus est fini, pas l'analyse
        return lag, busy_after_exit, jm.busy("box"), len(ws.load().services)
    lag, busy_after_exit, busy, services = asyncio.run(go())
    assert lag < 0.4 and busy_after_exit and not busy and services == 1
