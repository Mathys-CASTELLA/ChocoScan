"""Tests de régression pour les bugs corrigés lors de l'audit complet de ChocoScan."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time

import pytest
from fastapi.testclient import TestClient

from chocoscan import fuzzext, kev, pivot, postexploit, repeater
from chocoscan.jobs import Job, JobManager, extract_failure_hint
from chocoscan.parsers import nmap, searchsploit
from chocoscan.registry import load_registry
from chocoscan.server import create_app
from chocoscan.workspace import HostName, Service, State, WebApp, Workspace

H = {"X-Token": "t"}


def test_postexploit_linux_home_secrets_command_is_executable_read():
    cmds = {c["label"]: c["cmd"] for c in postexploit.harvest_commands("linux")}
    home_cmd = cmds["Secrets du $HOME"]
    # Ne doit jamais tenter d'exécuter $d/.env directement comme commande shell
    assert "do head " in home_cmd or "do cat " in home_cmd


def test_extract_failure_hint_ignores_progress_bar_spam():
    raw = (
        "$ ffuf -u http://10.10.11.42/FUZZ -w /w\n"
        "\r\x1b[2K:: Progress: [10/100] :: Job [1/1] :: 10 req/sec ::\n"
        "\r\x1b[2K:: Progress: [20/100] :: Job [1/1] :: 10 req/sec ::\n"
        "HTTP/1.1 400 Bad Request\n"
        "Invalid URL\n"
        "\r\x1b[2K:: Progress: [30/100] :: Job [1/1] :: 10 req/sec ::\n"
        "\r\x1b[2K:: Progress: [40/100] :: Job [1/1] :: 10 req/sec ::\n"
    )
    summary, excerpt = extract_failure_hint(raw)
    assert "Progress:" not in summary
    assert "Progress:" not in excerpt
    assert "Invalid URL" in summary or "400 Bad Request" in summary


def test_extract_failure_hint_fallback_skips_progress_lines():
    raw = (
        "$ ffuf -u http://x/FUZZ\n"
        "custom failure line\n"
        "\r:: Progress: [50/100] ::\n"
        "\r:: Progress: [60/100] ::\n"
    )
    summary, excerpt = extract_failure_hint(raw)
    assert summary == "custom failure line"
    assert "Progress:" not in excerpt


def test_exec_shell_broken_pipe_raises_keyerror_not_500():
    class DeadStdin:
        def write(self, data: bytes):
            pass

        async def drain(self):
            raise BrokenPipeError("broken pipe")

    class FakeProc:
        stdin = DeadStdin()

    jm = JobManager()
    jm._procs["j1"] = FakeProc()  # type: ignore[assignment]
    with pytest.raises(KeyError):
        asyncio.run(jm.exec_shell("j1", "id", timeout=1.0))


def test_fuzzext_no_cross_host_pollution_and_uses_hostnames():
    st = State(
        name="multi",
        target="10.10.10.10",
        services=[
            Service("10.10.10.10", 80, name="http", product="Apache httpd", version="2.4"),
            Service("10.10.10.20", 80, name="http", product="Microsoft IIS httpd", version="10.0"),
        ],
        hostnames=[
            HostName(name="darktrust", ip="10.10.10.20", source="rdp-ntlm-info port 3389", kind="host", single=True),
        ],
    )
    # 10.10.10.10 ne doit pas hériter de l'IIS de 10.10.10.20
    assert fuzzext.profile(st, "http://10.10.10.10/")[0] == "php"
    # Le hostname standalone « darktrust » mappé sur 10.10.10.20 doit bien détecter IIS
    assert fuzzext.profile(st, "http://darktrust/")[0] == "aspx"
    # Et une appli web enregistrée sous « darktrust » doit matcher « 10.10.10.20 »
    st2 = State(
        name="single",
        target="10.10.11.42",
        hostnames=[HostName(name="darktrust", ip="10.10.11.42", source="ssl-cert port 443", kind="host", single=True)],
        webapps=[WebApp("https://darktrust", "darktrust", 443, "ASP.NET", "4.0.30319", "cpe:/a:microsoft:asp.net")],
    )
    assert fuzzext.profile(st2, "https://10.10.11.42/")[0] == "aspx"


def test_repeater_parse_response_skips_100_continue():
    raw = (
        b"HTTP/1.1 100 Continue\r\n\r\n"
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello after 100"
    )
    status, reason, headers, body = repeater.parse_response_bytes(raw)
    assert status == 200
    assert reason == "OK"
    assert body == b"hello after 100"


def test_repeater_send_raw_timeout_is_reported_as_timeout():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def hold():
        conn, _ = srv.accept()
        try:
            conn.recv(4096)
            time.sleep(0.5)
        finally:
            conn.close()
            srv.close()

    t = threading.Thread(target=hold, daemon=True)
    t.start()
    st = State(name="t", target="127.0.0.1", scope=["127.0.0.1"])
    entry = repeater.send_raw(st, "GET", f"http://127.0.0.1:{port}/slow", timeout=0.1)
    t.join(timeout=2)
    assert entry["response"]["status"] == 0
    assert "illisible" not in entry["response"]["error"].lower()
    assert entry["response"]["error"]


def test_repeater_exec_via_header_validates_method():
    with pytest.raises(ValueError):
        repeater.exec_via_header("http://127.0.0.1/", "X-C", "id", method="GET\r\nX-Inject: 1")
    with pytest.raises(ValueError):
        repeater.exec_via_header("http://127.0.0.1/", "X-C", "id", method="BAD METHOD")


def test_repeater_as_text_no_duplicate_host_and_send_includes_raw_false():
    entry = {
        "request": {"method": "GET", "url": "http://10.10.11.42/test", "headers": "Host: darktrust\nX-Test: 1",
                    "body": "", "raw": True},
        "response": {"status": 200, "reason": "OK", "headers": [], "body": "ok", "size": 2, "elapsed_ms": 5},
    }
    txt = repeater.as_text(entry)
    assert txt.lower().count("\nhost:") == 1
    assert "Host: darktrust" in txt
    assert "Host: 10.10.11.42" not in txt

    # send() sur erreur réseau renvoie quand même raw: False dans request
    st = State(name="t", target="127.0.0.1", scope=["127.0.0.1"])
    res = repeater.send(st, "GET", "http://127.0.0.1:1/")
    assert res["request"]["raw"] is False


def test_nmap_service_url_brackets_ipv6():
    svc = Service(host="2001:db8::1", port=8080, name="http")
    assert nmap.service_url(svc, "2001:db8::1") == "http://[2001:db8::1]:8080"
    svc443 = Service(host="::1", port=443, name="https")
    assert nmap.service_url(svc443, "::1") == "https://[::1]"


def test_kev_corrupted_non_dict_cache_does_not_crash(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    f = kev.cache_file()
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("[]", encoding="utf-8")
    kev._memo.clear()
    assert kev.cached() is None
    assert kev.catalog_info() == {}


def test_searchsploit_parser_skips_command_line_braces():
    console = (
        "$ searchsploit -j '{nginx}'\n"
        '{"SEARCH": "{nginx}", "RESULTS_EXPLOIT": [{"Title": "Nginx Demo", "EDB-ID": "12345", "Type": "remote", "Platform": "linux"}]}\n'
    )
    res = searchsploit.parse_text(console)
    assert len(res.findings) == 1
    assert res.findings[0].title == "Nginx Demo"


def test_ai_prompt_missing_job_log_returns_404_not_500(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    ws = Workspace("box")
    ws.create("10.10.11.42")
    ws.update(lambda st: setattr(st, "ai_mode", True))
    ws.jobs_dir.mkdir(parents=True, exist_ok=True)
    # .job.json présent, mais .log supprimé
    (ws.jobs_dir / "job-no-log.job.json").write_text(json.dumps({
        "id": "job-no-log", "workspace": "box", "tool": "nmap-quick", "tool_name": "Nmap",
        "argv": ["nmap"], "command": "nmap 10.10.11.42", "status": "done", "started": 1.0,
    }), encoding="utf-8")
    with TestClient(create_app("t")) as c:
        r = c.post("/api/workspaces/box/ai", headers=H, json={"kind": "job", "job": "job-no-log", "send": False})
        assert r.status_code == 404
        r2 = c.post("/api/workspaces/box/ai", headers=H, json={"kind": "triage", "job": "job-no-log", "send": False})
        assert r2.status_code == 404


def test_playbook_launch_routes_through_active_pivot(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    ws = Workspace("piv")
    ws.create("10.10.11.42")
    app = create_app("t")
    captured: list[list[str]] = []

    async def fake_start(ws_, tool_, argv, out_base, **kw):
        captured.append(list(argv))
        j = Job(id=out_base.name, workspace=ws_.name, tool=tool_.id, tool_name=tool_.name,
                argv=argv, status="done", returncode=0, started=time.time())
        app.state.jobs.jobs[j.id] = j
        return j

    monkeypatch.setattr(app.state.jobs, "start", fake_start)
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: "/usr/bin/proxychains4" if name == "proxychains4" else None)
    # Simuler un tunnel SOCKS actif et routage activé
    monkeypatch.setattr(pivot, "tunnels", lambda w, j: {
        "tunnels": [], "active": "piv1", "up": 1, "route_tools": True, "route_requested": True,
        "kind": "socks", "subnets": [], "socks": {"host": "127.0.0.1", "port": 1080},
    })
    tool = load_registry().get("nmap-quick")
    asyncio.run(app.state.runner.launch(ws, tool, {}, None))
    assert captured and captured[0][0] == "proxychains4"
    assert "-sT" in captured[0] and "-Pn" in captured[0]
