"""Tests de régression de l'audit complet (backend, parsers, serveur, sécurité)."""

from __future__ import annotations

import asyncio
import gzip
import os
import sys
import zipfile
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient

from chocoscan import (
    ai as ai_mod,
    cli,
    codec,
    cves,
    dashboard,
    filehub,
    hostsfile,
    kerberos,
    kev,
    overview,
    pivot,
    postexploit,
    repeater,
    report,
    sessions,
    shells,
)
from chocoscan.jobs import JobManager
from chocoscan.parsers import bounty as bounty_parser
from chocoscan.parsers import cvecheck as cvecheck_parser
from chocoscan.parsers import ffuf as ffuf_parser
from chocoscan.parsers import hashcat as hashcat_parser
from chocoscan.parsers import hashes as hashes_parser
from chocoscan.parsers import nmap as nmap_parser
from chocoscan.parsers import searchsploit as searchsploit_parser
from chocoscan.registry import Tool, load_registry
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Entry, HostName, Service, State, WebApp, Workspace

H = {"X-Token": "tok-audit"}


# ── Jobs & PTY ────────────────────────────────────────────────────────────────

@pytest.mark.skipif(os.name == "nt", reason="POSIX PTY requis")
def test_pty_controlling_terminal_and_large_write(isolated_home):
    async def run():
        ws = Workspace("ptybox")
        ws.create("10.10.10.1")
        jm = JobManager()
        tool = Tool(id="listener", name="Listener", phase="access", cmd="python3", pty=True)
        code = (
            "import os, sys\n"
            "print('CTTY=' + str(os.path.exists('/dev/tty')), flush=True)\n"
            "line = sys.stdin.readline()\n"
            "print('LEN=' + str(len(line.strip())), flush=True)\n"
        )
        out_base = jm.new_out_base(ws, tool)
        job = await jm.start(ws, tool, [sys.executable, "-c", code], out_base, use_pty=True)
        assert job.pty is True
        await asyncio.sleep(0.15)
        payload = "A" * 2048 + "\n"
        await jm.write(job.id, payload)
        await asyncio.wait_for(jm.wait(job.id), timeout=5.0)
        log = jm.read_log(ws, job.id)
        await jm.shutdown()
        return log

    log = asyncio.run(run())
    assert "CTTY=True" in log
    assert "LEN=2048" in log


def test_exec_shell_serializes_concurrent_calls(isolated_home):
    async def run():
        ws = Workspace("execbox")
        ws.create("10.10.10.2")
        jm = JobManager()
        tool = Tool(id="custom-repl", name="REPL", phase="access", cmd="python3")
        # Faux shell : il renvoie ce qu'echo et printf (les marqueurs d'exec_shell) lui donnent, un « ; » à la fois
        code = (
            "import sys\n"
            "for line in sys.stdin:\n"
            "    for part in line.strip().split('; '):\n"
            "        if part.startswith('echo '):\n"
            "            print(part[5:], flush=True)\n"
            "        elif part.startswith(\"printf '\"):\n"
            "            print(part.rsplit(' ', 1)[-1], flush=True)\n"
            "        elif part == 'quit':\n"
            "            sys.exit()\n"
        )
        out_base = jm.new_out_base(ws, tool)
        job = await jm.start(ws, tool, [sys.executable, "-u", "-c", code], out_base)
        await asyncio.sleep(0.15)
        r1, r2 = await asyncio.gather(
            jm.exec_shell(job.id, "echo FIRST_OK", timeout=5.0),
            jm.exec_shell(job.id, "echo SECOND_OK", timeout=5.0),
        )
        await jm.cancel(job.id)
        await asyncio.wait_for(jm.wait(job.id), timeout=5.0)
        await jm.shutdown()
        return r1, r2

    r1, r2 = asyncio.run(run())
    assert r1["ok"] and "FIRST_OK" in r1["stdout"] and "SECOND_OK" not in r1["stdout"]
    assert r2["ok"] and "SECOND_OK" in r2["stdout"] and "FIRST_OK" not in r2["stdout"]


# ── Shells ────────────────────────────────────────────────────────────────────

def test_job_port_ignores_non_listener_tools():
    assert shells.job_port({"tool": "evil-winrm", "argv": ["evil-winrm", "-i", "10.0.0.1", "-u", "a", "-p", "12345"]}) is None
    assert shells.job_port({"tool": "ssh-client", "argv": ["ssh", "-p", "2222", "user@10.0.0.1"]}) is None
    assert shells.job_port({"tool": "listener", "argv": ["nc", "-lvnp", "4444"]}) == 4444


# ── Kerberos ──────────────────────────────────────────────────────────────────

def test_kerberos_uppercase_extension_and_no_resurrection_after_delete(isolated_home):
    ws = Workspace("adbox")
    ws.create("10.10.10.10")
    p = kerberos.save_ticket(ws, "ADMIN.CCACHE", b"\x05\x04dummy-ccache")
    assert p.name == "ADMIN.ccache"
    assert kerberos.ticket_path(ws, "ADMIN.ccache") == p

    # Simule un ticket issu d'un job dans jobs/
    job_cc = ws.jobs_dir / "svc.ccache"
    job_cc.write_bytes(b"\x05\x04from-job")
    v1 = kerberos.view(ws)
    assert any(t["name"] == "svc.ccache" for t in v1["tickets"])

    # Suppression : ne doit pas réapparaître au prochain view()
    v2 = kerberos.delete_ticket(ws, "svc.ccache")
    assert all(t["name"] != "svc.ccache" for t in v2["tickets"])
    v3 = kerberos.view(ws)
    assert all(t["name"] != "svc.ccache" for t in v3["tickets"])


# ── FileHub ───────────────────────────────────────────────────────────────────

def test_filehub_null_byte_tmp_upload_and_custom_share(isolated_home):
    ws = Workspace("hubbox")
    ws.create("10.10.10.11")
    assert filehub.path_in_hub(ws, "evil\x00.txt") is None
    assert filehub.path_in_hub(ws, ".hidden") is None

    saved = filehub.save_bytes(ws, "notes.tmp", b"hello")
    assert saved.name == "notes.tmp"
    info = filehub.listing(ws, lhost="10.10.14.5", http_port=8080, smb_share="tools")
    names = [f["name"] for f in info["files"]]
    assert "notes.tmp" in names
    win_cmds = [c["cmd"] for c in info["files"][0]["commands"]["windows"]]
    assert any("\\\\10.10.14.5\\tools\\notes.tmp" in c for c in win_cmds)


# ── Codec ─────────────────────────────────────────────────────────────────────

def test_codec_hex_prefixes_and_timestamp_overflow():
    assert codec.transform("hex_decode", "0x48656c6c6f")["output"] == "Hello"
    assert codec.transform("hex_decode", r"\x48\x69")["output"] == "Hi"
    with pytest.raises(ValueError):
        codec.transform("timestamp", "999999999999999999999")


# ── Post-exploitation ─────────────────────────────────────────────────────────

def test_linux_priv_crlf_suid_sudo_docker_and_writable():
    text = (
        "-rwsr-xr-x 1 root root 54000 /usr/bin/python3.11\r\n"
        "(ALL : ALL) SETENV: /usr/bin/vim, NOEXEC: /usr/bin/tar\r\n"
        "srw------- 1 root root 0 /var/run/docker.sock\r\n"
        "-rw-r--r-- 1 root root 1800 /etc/passwd\r\n"
    )
    res = postexploit.analyze_linux_priv(text)
    titles = [x["title"] for x in res["findings"]]
    assert any("python3.11" in t and "SUID" in t for t in titles)
    assert any("vim" in t and "sudo" in t.lower() for t in titles)
    assert any("tar" in t and "sudo" in t.lower() for t in titles)
    # Root-only docker.sock et /etc/passwd non modifiable ne doivent pas déclencher d'alerte
    assert not any("docker.sock" in t.lower() for t in titles)
    assert not any("modifiable" in t.lower() for t in titles)

    # Cas positifs : docker.sock accessible au groupe + /etc/passwd world-writable
    pos = postexploit.analyze_linux_priv(
        "srw-rw---- 1 root docker 0 /var/run/docker.sock\n"
        "-rw-rw-rw- 1 root root 1800 /etc/passwd\n"
    )
    pos_titles = [x["title"].lower() for x in pos["findings"]]
    assert any("docker" in t for t in pos_titles)
    assert any("modifiable" in t for t in pos_titles)


def test_windows_priv_always_install_elevated_negation():
    neg = postexploit.analyze_windows_priv(
        "AlwaysInstallElevated is not enabled\n"
        "AlwaysInstallElevated: disabled\n"
        "AlwaysInstallElevated = 0\n"
    )
    assert not any("AlwaysInstallElevated" in x["title"] for x in neg["checks"])

    pos = postexploit.analyze_windows_priv("AlwaysInstallElevated: 1\n")
    assert any("AlwaysInstallElevated" in x["title"] for x in pos["checks"])


def test_detect_flags_case_insensitive_and_tail():
    assert postexploit.detect_flags("flag{lower_case_value_123}")[0]["flag"] == "flag{lower_case_value_123}"
    long_buf = ("x" * 12000) + "\nHTB{tail_flag_999}\n"
    assert any(f["flag"] == "HTB{tail_flag_999}" for f in postexploit.detect_flags(long_buf))
    hex_upper = "0123456789ABCDEF0123456789ABCDEF"
    assert any(f["flag"] == hex_upper for f in postexploit.detect_flags(f"cat user.txt\n{hex_upper}\n"))


# ── Repeater ──────────────────────────────────────────────────────────────────

def test_repeater_host_validation_port_zero_and_dechunk():
    st = State(name="t", target="app.local", scope=["app.local"])
    with pytest.raises((ValueError, PermissionError)):
        repeater.validate(st, "GET", "http://app.local/", "Host: app.local@evil.com", "")
    with pytest.raises(ValueError):
        repeater.validate(st, "GET", "http://app.local:0/", "", "")
    with pytest.raises(ValueError):
        repeater.split_target("http://app.local:0/test")
    # Chunk négatif : doit s'arrêter immédiatement sans boucle infinie
    assert repeater._dechunk(b"-5\r\nabc\r\n") == b"-5\r\nabc\r\n"
    # Décompression bornée contre les bombes gzip
    big = gzip.compress(b"A" * (repeater.MAX_RESP_BODY + 20000))
    data, _note = repeater.decode_body(big, "gzip")
    assert len(data) <= repeater.MAX_RESP_BODY


def test_repeater_fuzz_prevalidates_before_sending(monkeypatch):
    st = State(name="t", target="app.local", scope=["app.local"])
    sent = []
    monkeypatch.setattr(repeater, "send", lambda *a, **kw: sent.append(a))
    with pytest.raises(PermissionError):
        repeater.fuzz(st, "GET", "http://§FUZZ§/", "", "", "app.local\nevil.com")
    assert sent == []


# ── Parsers ───────────────────────────────────────────────────────────────────

def test_nmap_tunnel_ssl_not_vulnerable_and_hostscript():
    xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <address addr="10.10.10.20" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="8443">
            <state state="open"/>
            <service name="http" tunnel="ssl" product="nginx" version="1.24"/>
            <script id="http-vuln-test" output="State: NOT VULNERABLE"/>
          </port>
        </ports>
        <hostscript>
          <script id="smb-vuln-ms17-010" output="State: VULNERABLE&#10;Risk factor: High"/>
        </hostscript>
      </host>
    </nmaprun>"""
    res = nmap_parser.parse_xml(xml)
    assert res.services[0].name == "ssl/http"
    assert not any("http-vuln-test" in f.title for f in res.findings)
    ms17 = [f for f in res.findings if "smb-vuln-ms17-010" in f.title]
    assert ms17 and ms17[0].host == "10.10.10.20"


def test_hashes_aes_kerberos_and_hashcat_wpa22000(tmp_path):
    st = State(name="ad", target="10.10.10.30")
    tgs = "$krb5tgs$18$svc_sql$CORP.LOCAL$*MSSQLSvc/dc.corp.local*$0123456789abcdef0123456789abcdef$abcdef0123456789abcdef0123456789abcdef01"
    asrep = "$krb5asrep$18$jdoe$CORP.LOCAL$0123456789abcdef0123456789abcdef$abcdef0123456789abcdef0123456789abcdef01"
    res_h = hashes_parser.parse(tmp_path / "roast", tgs + "\n" + asrep, st)
    kinds = {(c.user, c.kind) for c in res_h.creds}
    assert ("svc_sql", "hash Kerberoast") in kinds
    assert ("jdoe", "hash AS-REP") in kinds

    # Hashcat mode 22000 (WPA*02)
    mic = "a" * 32
    ap = "112233445566"
    sta = "aabbccddeeff"
    essid_hex = "4d7957694669"
    wpa_hash = f"WPA*02*{mic}*{ap}*{sta}*{essid_hex}*00*11*22"
    st_wifi = State(name="w", target="10.0.0.1", creds=[Cred(id="c1", user="MyWiFi", secret=wpa_hash, kind="hash WPA")])
    base = tmp_path / "hc"
    base.with_suffix(".cracked").write_text(f"{mic}:{ap}:{sta}:MyWiFi:SuperPass123\n", encoding="utf-8")
    res_hc = hashcat_parser.parse(base, "", st_wifi)
    assert any(pw == "SuperPass123" for _h, pw in res_hc.cracked)


def test_bounty_malformed_url_ffuf_and_searchsploit(tmp_path):
    st = State(name="b", target="example.com", scope=["example.com"])
    assert bounty_parser._in_scope("http://[bad-ipv6/", st) is False
    assert bounty_parser._in_scope("example.com:8443", st) is True

    # ffuf vhost sans IP dans state.services
    st_f = State(name="f", target="box.htb", domain="box.htb", scope=["box.htb"])
    res_f = ffuf_parser.parse_json(
        {
            "commandline": "ffuf -u http://box.htb -H 'Host: FUZZ.box.htb'",
            "results": [{"input": {"FUZZ": "dev"}, "url": "http://box.htb", "status": 200, "length": 120}],
        },
        state=st_f,
    )
    assert any("dev.box.htb" in u for u in res_f.urls)

    # searchsploit avec RESULTS_EXPLOIT: null
    st_s = State(name="s", target="10.0.0.1")
    base_s = tmp_path / "ss"
    base_s.with_suffix(".json").write_text('{"RESULTS_EXPLOIT": null}', encoding="utf-8")
    res_s = searchsploit_parser.parse(base_s, "", st_s)
    assert res_s.findings == []


def test_cvecheck_strips_command_header(tmp_path):
    st = State(name="c", target="10.0.0.1", services=[Service("10.0.0.1", 80, name="http")])
    base = tmp_path / "job"
    base.with_suffix(".check.json").write_text(
        '{"cve": "CVE-2025-0001", "host": "10.0.0.1", "port": 80, "confirm": "SECRET_TOKEN"}',
        encoding="utf-8",
    )
    res = cvecheck_parser.parse(base, "$ grep SECRET_TOKEN /tmp/out\nno match here\n", st)
    assert res.verdicts == [("CVE-2025-0001", "10.0.0.1", 80, False)]


# ── Pivot ─────────────────────────────────────────────────────────────────────

def test_pivot_validates_ips_ipv6_and_windows_netstat():
    assert pivot.classify_subnet("2001:db8::/64", ["10.10.11.0/24"])["kind"] == "interne"
    win_out = (
        "IPv4 Address. . . . . . . . . . . : 10.10.11.5\n"
        "Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
        "Active Connections\n"
        "  TCP    127.0.0.1:8080         0.0.0.0:0              LISTENING       1234\n"
        "  TCP    10.10.11.5:49152       999.1.2.3:445          ESTABLISHED     1234\n"
    )
    m = pivot.parse_network(win_out, reachable=["10.10.11.5"])
    assert any(l["port"] == 8080 and l["local_only"] for l in m["listening"])
    assert not any(t["ip"] == "999.1.2.3" for t in m["targets"])


# ── Sessions ──────────────────────────────────────────────────────────────────

def test_sessions_skips_dot_dirs_and_accepts_root_dot_entry(isolated_home, tmp_path):
    (sessions.saves_root() / ".tmp-partial").mkdir(parents=True, exist_ok=True)
    assert all(x["workspace"] != ".tmp-partial" for x in sessions.list_all())

    zpath = tmp_path / "sample.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("./", "")
        zf.writestr("state.json", '{"name": "demo"}')
    with zipfile.ZipFile(zpath, "r") as zf:
        members = sessions._safe_members(zf)
        assert any(info.filename == "state.json" for info, _rel in members)


# ── CVEs, Overview, Dashboard, Hostsfile, Report, AI, CLI ─────────────────────

def test_cves_kev_multihost_dedup():
    added = (date.today() - timedelta(days=5)).isoformat()
    entries = kev.parse({
        "vulnerabilities": [{
            "cveID": "CVE-2026-99999",
            "vendorProject": "Microsoft",
            "product": ".NET Framework",
            "vulnerabilityName": "Test .NET Issue",
            "dateAdded": added,
            "shortDescription": "Test.",
            "knownRansomwareCampaignUse": "Unknown",
            "notes": "",
            "cwes": [],
        }]
    })
    st = State(
        name="multi",
        target="10.10.11.0/24",
        services=[
            Service("10.10.11.5", 443, name="https", product="Microsoft IIS httpd", version="10.0"),
            Service("10.10.11.6", 443, name="https", product="Microsoft IIS httpd", version="10.0"),
        ],
    )
    found = cves.kev_findings(st, [], {}, {}, entries=entries, details=lambda _id: None)
    assert {(f.host, f.port) for f in found} == {("10.10.11.5", 443), ("10.10.11.6", 443)}


def test_overview_hostsfile_dashboard_report_ai_and_cli(tmp_path):
    assert overview.network_of("10.10.11.5/32") == "10.10.11.0/24"
    assert overview.network_of("2001:db8::1/128") == "2001:db8::/64"

    hf = tmp_path / "hosts"
    hf.write_text("10.10.11.5 dc01.corp.local\n", encoding="utf-8")
    st_h = State(name="h", target="10.10.11.5", hostnames=[HostName("DC01.CORP.LOCAL", "10.10.11.5", "ldap")])
    assert hostsfile.check(st_h, path=hf)["missing"] == 0

    st_d = State(
        name="d",
        target="10.10.11.5",
        webapps=[WebApp(url="http://10.10.11.5", host="10.10.11.5", port=80, name="WordPress", version="6.4", cpe="cpe:/a:wordpress:wordpress", source="whatweb")],
    )
    dash = dashboard.build(st_d, [], [], load_registry())
    assert any(a["kind"] == "cves" for a in dash["actions"])

    st_r = State(
        name="r",
        target="10.10.11.5",
        journal=[
            Entry(id="j1", ts=100.0, kind="job", text="nmap", command="nmap 10.10.11.5", status="cancelled", phase="recon"),
            Entry(id="j2", ts=101.0, kind="foothold", text="Accès initial", phase=""),
        ],
    )
    md_state = report.to_markdown(st_r, [{"id": "a", "started": None, "status": "done", "command": "id"}])
    assert "`id`" in md_state
    md_w = report.writeup(st_r, [{"id": "a", "started": None, "status": "done", "command": "id"}])
    assert "nmap 10.10.11.5" not in md_w
    assert "Accès initial" in md_w

    redacted, n = ai_mod.redact("Cookie: a=1; session=supersecretvalue; theme=dark\n")
    assert "supersecretvalue" not in redacted and n >= 1

    assert cli.port_free("127.0.0.1", 0) != ""
    assert cli.port_free("127.0.0.1", 70000) != ""


# ── Server & Remote ───────────────────────────────────────────────────────────

def test_remote_already_exposed_read_only_token_isolation(isolated_home):
    with TestClient(create_app("local-tok", host="0.0.0.0", port=8888)) as c:
        h_local = {"X-Token": "local-tok"}
        st = c.post("/api/remote/start", headers=h_local, json={"read_only": True}).json()
        assert st["read_only"] is True
        remote_tok = c.app.state.remote.token
        assert remote_tok and remote_tok != "local-tok"
        h_remote = {"X-Token": remote_tok}
        assert c.post("/api/workspaces", headers=h_remote, json={"name": "ro-deny", "target": "10.0.0.1"}).status_code == 403
        assert c.post("/api/workspaces", headers=h_local, json={"name": "local-ok", "target": "10.0.0.1"}).status_code == 201


def test_server_install_cancel_filehub_share_and_ws_binary(isolated_home):
    with TestClient(create_app("tok-audit")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
        # Annulation sur _install ne renvoie pas 404 Workspace introuvable
        assert c.delete("/api/workspaces/_install/jobs/nonexistent", headers=H).status_code == 200

        # Partage SMB personnalisé propagé par GET /filehub
        r_up = c.post("/api/workspaces/box/filehub/upload?filename=test.tmp", headers=H, content=b"abc")
        assert r_up.status_code == 201
        hub = c.get("/api/workspaces/box/filehub?port=8080&share=lootshare", headers=H).json()
        assert any(f["name"] == "test.tmp" for f in hub["files"])
        cmds = [x["cmd"] for x in hub["files"][0]["commands"]["windows"]]
        assert any("\\lootshare\\test.tmp" in x for x in cmds)

        # Trame binaire sur /ws ignorée sans fermer la connexion
        with c.websocket_connect("/ws?t=tok-audit") as ws:
            ws.send_bytes(b"\x00\x01\x02")
            ws.send_json({"type": "ping"})
