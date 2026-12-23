"""Écoute SSRF / injections aveugles : le serveur, le parseur, et le job de bout en bout."""

import json
import socket
import threading
import time
import urllib.request

import pytest
from fastapi.testclient import TestClient

from chocoscan import ssrf
from chocoscan.parsers import get_parser
from chocoscan.registry import load_registry
from chocoscan.server import create_app
from chocoscan.workspace import State, Workspace

H = {"X-Token": "t"}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _state():
    return State(name="box", target="10.10.11.5")


def test_the_handler_logs_method_path_headers_and_body_and_answers_ok():
    port = _free_port()
    from http.server import ThreadingHTTPServer
    srv = ThreadingHTTPServer(("127.0.0.1", port), ssrf._Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            req = urllib.request.Request(f"http://127.0.0.1:{port}/callback?id=1", data=b"hello",
                                         headers={"X-Test": "v"}, method="POST")
            with urllib.request.urlopen(req, timeout=5) as r:
                assert r.read() == b"ok" and r.status == 200
    finally:
        srv.shutdown()
        srv.server_close()
    line = next(l for l in buf.getvalue().splitlines() if l.startswith("HIT "))
    hit = json.loads(line[4:])
    assert hit["method"] == "POST" and hit["path"] == "/callback?id=1" and hit["body"] == "hello"
    assert hit["headers"]["X-Test"] == "v" and hit["src"] == "127.0.0.1"


def test_a_huge_body_is_capped():
    port = _free_port()
    from http.server import ThreadingHTTPServer
    srv = ThreadingHTTPServer(("127.0.0.1", port), ssrf._Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=b"A" * (ssrf.MAX_BODY * 2), method="POST")
            urllib.request.urlopen(req, timeout=5).read()
    finally:
        srv.shutdown()
        srv.server_close()
    hit = json.loads(next(l for l in buf.getvalue().splitlines() if l.startswith("HIT "))[4:])
    assert len(hit["body"]) <= ssrf.MAX_BODY


def test_parser_turns_hit_lines_into_findings():
    console = ("En écoute sur le port 8082 (toute requête HTTP est notée)\n"
              'HIT {"ts": 1700000000, "src": "10.10.11.5", "method": "GET", "path": "/x?a=1", '
              '"headers": {"Host": "10.10.14.5:8082", "User-Agent": "curl"}, "body": ""}\n'
              "garbage HIT line not json\n")
    res = get_parser("ssrf")(None, console, _state())
    assert len(res.findings) == 1
    f = res.findings[0]
    assert "GET /x?a=1 depuis 10.10.11.5" in f.title
    assert "Host : 10.10.14.5:8082" in f.detail and "User-Agent: curl" in f.detail
    assert f.severity == "high"


def test_registry_has_no_binary_dependency():
    tool = load_registry().get("ssrf-listener")
    assert tool.parser == "ssrf" and tool.needs == ""


def test_ssrf_findings_appear_live_while_the_listener_still_runs():
    ws = Workspace("box")
    ws.create("10.10.11.5")
    port = _free_port()
    with TestClient(create_app("t")) as client:
        r = client.post("/api/workspaces/box/jobs", headers=H,
                        json={"tool": "ssrf-listener", "values": {"ssrf_port": str(port), "ws_dir": ""}})
        assert r.status_code == 200, r.text
        job_id = r.json()["id"]
        for _ in range(50):
            log = client.get(f"/api/workspaces/box/jobs/{job_id}/log", headers=H).text
            if "En écoute" in log:
                break
            time.sleep(0.1)
        else:
            pytest.fail("le listener n'a pas démarré")
        urllib.request.urlopen(f"http://127.0.0.1:{port}/live-test", timeout=5).read()
        job, findings = None, []
        for _ in range(50):
            job = next(j for j in client.get("/api/workspaces/box/jobs", headers=H).json() if j["id"] == job_id)
            findings = [f for f in client.get("/api/workspaces/box", headers=H).json()["findings"]
                       if f["source"] == "ssrf"]
            if findings:
                break
            time.sleep(0.1)
        try:
            assert job["status"] == "running"       # pas besoin d'arrêter l'écoute pour voir le résultat
            assert len(findings) == 1 and "/live-test" in findings[0]["title"]
        finally:
            client.delete(f"/api/workspaces/box/jobs/{job_id}", headers=H)


def test_full_job_receives_a_real_request_and_the_finding_appears_after_stopping():
    ws = Workspace("box")
    ws.create("10.10.11.5")
    port = _free_port()
    with TestClient(create_app("t")) as client:
        r = client.post("/api/workspaces/box/jobs", headers=H,
                        json={"tool": "ssrf-listener", "values": {"ssrf_port": str(port), "ws_dir": ""}})
        assert r.status_code == 200, r.text
        job_id = r.json()["id"]
        for _ in range(50):
            log = client.get(f"/api/workspaces/box/jobs/{job_id}/log", headers=H).text
            if "En écoute" in log:
                break
            time.sleep(0.1)
        else:
            pytest.fail("le listener n'a pas démarré")
        urllib.request.urlopen(f"http://127.0.0.1:{port}/ssrf-test", timeout=5).read()
        time.sleep(0.2)
        client.delete(f"/api/workspaces/box/jobs/{job_id}", headers=H)
        # Le statut passe à « cancelled » tout de suite ; le parseur tourne ensuite dans un thread.
        for _ in range(50):
            job = next(j for j in client.get("/api/workspaces/box/jobs", headers=H).json() if j["id"] == job_id)
            if job["status"] != "running" and job["parsed"]:
                break
            time.sleep(0.1)
        assert job["parsed"] == "1 requête(s) reçue(s)"
        findings = [f for f in client.get("/api/workspaces/box", headers=H).json()["findings"] if f["source"] == "ssrf"]
    assert len(findings) == 1 and "/ssrf-test" in findings[0]["title"]
