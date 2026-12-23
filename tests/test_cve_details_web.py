"""Détails NVD des CVE (description, CVSS, CWE, références) et CVE des applis web (Langflow, LiteLLM…)."""
import argparse
import http.server
import json
import sys
import threading
import time
from pathlib import Path

import pytest

from chocoscan import cves, nvd, webapps
from chocoscan.cves import PROBABLE
from chocoscan.jobs import JobManager
from chocoscan.parsers import get_parser
from chocoscan.parsers.bounty import parse_httpx
from chocoscan.registry import load_registry
from chocoscan.report import autopilot_report
from chocoscan.workspace import Service, State, WebApp, Workspace, merge_webapps

FIX = Path(__file__).parent / "fixtures"


def langflow_item():
    """CVE-2025-3248 telle que le NVD la renvoie (copie réelle de l'API 2.0)."""
    return json.loads((FIX / "nvd_cve_2025_3248.json").read_text())["vulnerabilities"][0]


def litellm_item():
    return {"cve": {
        "id": "CVE-2099-0001", "published": "2099-01-02T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "LiteLLM before 1.61.0 allows SSRF."}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "version": "3.1", "baseScore": 8.6, "baseSeverity": "HIGH", "attackVector": "NETWORK",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"}}]},
        "weaknesses": [{"type": "Secondary", "description": [{"lang": "en", "value": "NVD-CWE-Other"}]},
                       {"type": "Primary", "description": [{"lang": "en", "value": "CWE-918"}]}],
        "references": [{"url": "https://github.com/BerriAI/litellm/commit/abc", "tags": ["Patch"]},
                       {"url": "https://huntr.com/bounties/x", "tags": ["Exploit", "Third Party Advisory"]},
                       {"url": "javascript:alert(1)", "tags": ["Exploit"]}],
        "configurations": [{"nodes": [{"negate": False, "cpeMatch": [{
            "vulnerable": True, "criteria": "cpe:2.3:a:litellm:litellm:*:*:*:*:*:*:*:*",
            "versionEndExcluding": "1.61.0"}]}]}]}}


# ── 1. Ce que le NVD renvoie déjà ─────────────────────────────────────────────

def test_parse_cve_keeps_full_nvd_details():
    c = nvd.parse_cve(langflow_item(), "langflow", "langflow")
    assert c.id == "CVE-2025-3248" and c.score == 9.8 and c.kev == "2025-05-05"
    assert c.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" and c.cvss_version == "3.1"
    assert set(c.cwes) == {"CWE-94", "CWE-306"}
    assert c.published == "2025-04-07"
    assert c.desc.startswith("Langflow versions prior to 1.3.0") and c.desc.endswith(".")   # pas coupée à 110
    assert len(c.refs) == 5 and "Exploit" in c.refs[0]["tags"]                             # exploits en premier
    assert {"url": "https://github.com/langflow-ai/langflow/pull/6911", "tags": ["Patch"]} in c.refs


def test_parse_cve_cwe_order_and_safe_links():
    c = nvd.parse_cve(litellm_item(), "litellm", "litellm")
    assert c.cwes == ["CWE-918"]                              # « NVD-CWE-Other » ignoré
    assert [r["url"] for r in c.refs] == ["https://huntr.com/bounties/x", "https://github.com/BerriAI/litellm/commit/abc"]
    assert c.exploits == ["https://huntr.com/bounties/x"]


def test_long_description_is_kept_up_to_the_limit():
    it = litellm_item()
    it["cve"]["descriptions"][0]["value"] = "x" * 10000
    assert len(nvd.parse_cve(it, "litellm", "litellm").desc) == nvd.MAX_DESC


def test_old_cache_without_details_is_refetched_but_still_used_offline(isolated_home):
    f = nvd.cache_file("f5", "nginx")
    f.parent.mkdir(parents=True)
    f.write_text(json.dumps({"fetched": time.time(), "cves": [{"id": "CVE-2021-23017", "desc": "old", "extra": 1}]}))
    assert nvd.cached("f5", "nginx", nvd.CACHE_TTL) is None            # ancien format : on recharge
    old = nvd.cached("f5", "nginx")                                    # hors ligne : mieux que rien
    assert old[0].id == "CVE-2021-23017" and old[0].refs == []


def test_fetch_writes_new_cache_format(isolated_home, monkeypatch):
    monkeypatch.setattr(nvd, "_http_get", lambda params: {"vulnerabilities": [langflow_item()], "totalResults": 1})
    nvd.fetch("langflow", "langflow")
    data = json.loads(nvd.cache_file("langflow", "langflow").read_text())
    assert data["format"] == nvd.CACHE_FORMAT
    again = nvd.cached("langflow", "langflow", nvd.CACHE_TTL)
    assert again[0].cvss_vector.startswith("CVSS:3.1/") and again[0].refs


def test_finding_carries_nvd_details():
    svc = Service(host="10.10.11.5", port=7860, product="Langflow", version="1.2.0", cpe=["cpe:/a:langflow:langflow:1.2.0"])
    c = nvd.parse_cve(langflow_item(), "langflow", "langflow")
    f = cves.finding_for(svc, c, PROBABLE, "dans la plage < 1.3.0", None)
    assert f.description == c.desc and f.cvss_vector == c.cvss_vector and f.cwes == c.cwes
    assert f.refs == c.refs and f.refs is not c.refs
    assert f.target == "10.10.11.5:7860 Langflow 1.2.0"
    assert "horizon3.ai" in f.exploit


# ── 2. Applis web derrière nginx ──────────────────────────────────────────────

def test_catalog_names():
    assert webapps.lookup("Langflow")[1:] == ("langflow", "langflow")
    assert webapps.lookup("LiteLLM")[1:] == ("litellm", "litellm")
    assert webapps.lookup("Microsoft-IIS")[1:] == ("microsoft", "internet_information_services")
    assert webapps.lookup("Joomla!")[2] == "joomla\\!"
    assert webapps.lookup("Bootstrap") is None
    assert webapps.clean_version("v1.2.0") == "1.2.0" and webapps.clean_version("latest") == ""


WHATWEB = (
    "\x1b[1m\x1b[34mhttp://spindle.htb\x1b[0m [200 OK] Country[RESERVED][\x1b[31mZZ\x1b[0m], "
    "HTTPServer[Ubuntu Linux][nginx/1.24.0 (Ubuntu)], IP[10.10.11.5], Title[Spindle, home], "
    "X-Powered-By[PHP/8.1.2-1ubuntu2.14], nginx[1.24.0]\n"
    "http://grafana.spindle.htb [302 Found] Grafana[8.2.0], HTTPServer[Grafana], RedirectLocation[/login]\n"
    "http://wp.spindle.htb [200 OK] MetaGenerator[WordPress 6.4.2], WordPress[6.4.2], JQuery[3.7.1]\n")


def test_whatweb_console_is_parsed():
    apps = webapps.from_whatweb(WHATWEB)
    got = {(a.host, a.name, a.version) for a in apps}
    assert got == {("spindle.htb", "nginx", "1.24.0"), ("spindle.htb", "PHP", "8.1.2"),
                   ("grafana.spindle.htb", "Grafana", "8.2.0"), ("wp.spindle.htb", "WordPress", "6.4.2")}
    nginx = next(a for a in apps if a.name == "nginx")
    assert nginx.extra == "(Ubuntu)" and nginx.cpe == "cpe:/a:f5:nginx" and nginx.port == 80


def test_whatweb_verbose_format():
    text = ("WhatWeb report for https://langflow.spindle.htb:8443\nStatus    : 200 OK\nTitle     : Langflow\n"
            "Summary   : HTTPServer[nginx/1.24.0], Langflow[1.2.0]\n")
    apps = webapps.from_whatweb(text)
    assert {(a.name, a.version, a.port) for a in apps} == {("nginx", "1.24.0", 8443), ("Langflow", "1.2.0", 8443)}


def test_httpx_tech_gives_webapps():
    base = Path("/nonexistent/x")
    st = State(name="t", target="spindle.htb", scope=["spindle.htb"])
    rows = [{"url": "http://ai.spindle.htb", "status_code": 200, "webserver": "nginx/1.24.0",
             "tech": ["Nginx:1.24.0", "Ollama:0.1.30", "Python"]},
            {"url": "http://evil.example", "tech": ["Nginx:1.0.0"]}]
    import chocoscan.parsers.bounty as b
    orig = b._jsonl
    b._jsonl = lambda base, suffix: rows
    try:
        res = parse_httpx(base, "", st)
    finally:
        b._jsonl = orig
    assert {(a.host, a.name, a.version) for a in res.webapps} == {("ai.spindle.htb", "nginx", "1.24.0"),
                                                                  ("ai.spindle.htb", "Ollama", "0.1.30")}


def fake_site(routes: dict):
    def fetch(url):
        path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
        r = routes.get(path)
        if r is None:
            return 404, {}, b""
        headers, body = r if isinstance(r, tuple) else ({}, r)
        return 200, headers, body if isinstance(body, bytes) else json.dumps(body).encode()
    return fetch


def test_probe_langflow_behind_nginx():
    fetch = fake_site({"/": ({"Server": "nginx/1.24.0 (Ubuntu)"}, b"<html><title>Langflow</title></html>"),
                       "/api/v1/version": {"version": "1.2.0", "main_version": "1.2.0", "package": "Langflow"}})
    rows = webapps.probe(fetch, "http://langflow.spindle.htb/flows")
    assert {(r["name"], r["version"]) for r in rows} == {("nginx", "1.24.0"), ("Langflow", "1.2.0")}
    assert all(r["url"] == "http://langflow.spindle.htb" for r in rows)


def test_probe_litellm_and_conditional_routes():
    calls = []
    routes = {"/": b"<title>LiteLLM API - Swagger UI</title>",
              "/health/readiness": {"status": "healthy", "litellm_version": "1.60.2"},
              "/api/version": {"version": "9.9.9"}}
    site = fake_site(routes)

    def fetch(url):
        calls.append(url)
        return site(url)
    rows = webapps.probe(fetch, "https://llm.spindle.htb")
    assert [(r["name"], r["version"]) for r in rows] == [("LiteLLM", "1.60.2")]
    assert not any(u.endswith("/api/version") for u in calls)          # pas d'Ollama sur la page : route sautée


def test_probe_ollama_and_openapi():
    fetch = fake_site({"/": b"Ollama is running", "/api/version": {"version": "0.1.30"}})
    assert [(r["name"], r["version"]) for r in webapps.probe(fetch, "http://10.10.11.5:11434")] == [("Ollama", "0.1.30")]
    fetch = fake_site({"/": b"<title>Swagger</title>", "/openapi.json": {"info": {"title": "Langflow", "version": "1.1.1"}}})
    assert [(r["name"], r["version"]) for r in webapps.probe(fetch, "http://x.htb")] == [("Langflow", "1.1.1")]


def test_probe_maltrail_par_son_pied_de_page():
    """Maltrail ne dit sa version nulle part ailleurs que dans son pied de page (pas de route
    d'API dédiée) : <footer>Powered by <b>Maltrail</b> · <span class="ver">3.7</span>…"""
    fetch = fake_site({"/": b'<html><head><title>Maltrail</title></head><body>'
                           b'<footer>Powered by <b>Maltrail</b> \xc2\xb7 <span class="ver">3.7</span> '
                           b'\xc2\xb7 <a href="#">Shortcuts</a></footer></body></html>'})
    assert [(r["name"], r["version"]) for r in webapps.probe(fetch, "http://10.10.10.5")] == [("Maltrail", "3.7")]


def test_probe_request_baskets_par_son_api_version():
    fetch = fake_site({"/": b"<html><head><title>Request Baskets</title></head></html>",
                       "/api/version": {"name": "request-baskets", "version": "1.2.1",
                                        "commit": "abc", "commit_short": "a", "source_code": "x"}})
    assert [(r["name"], r["version"]) for r in webapps.probe(fetch, "http://10.10.10.6")] == [("Request Baskets", "1.2.1")]


def test_merge_webapps_prefers_webver():
    st = State(name="t", target="x")
    a = webapps.make("http://lf.htb", "Langflow", "1.2.0", "webver")
    assert merge_webapps(st, [a]) == 1
    assert merge_webapps(st, [a]) == 0
    assert merge_webapps(st, [webapps.make("http://lf.htb", "Langflow", "1.0.0", "whatweb")]) == 0
    assert st.webapps[0].version == "1.2.0"
    assert merge_webapps(st, [webapps.make("http://lf.htb", "Langflow", "1.3.0", "webver")]) == 1
    assert st.webapps[0].version == "1.3.0"


def spindle_state():
    st = State(name="spindle", target="10.10.11.5", scope=["10.10.11.5", "spindle.htb"])
    st.services = [Service(host="10.10.11.5", port=80, name="http", product="nginx", version="1.24.0",
                           extrainfo="Ubuntu", cpe=["cpe:/a:igor_sysoev:nginx:1.24.0"])]
    merge_webapps(st, webapps.from_whatweb("http://langflow.spindle.htb [200 OK] HTTPServer[nginx/1.24.0], Title[Langflow]"))
    merge_webapps(st, webapps.from_webver([
        {"url": "http://langflow.spindle.htb", "name": "Langflow", "version": "1.2.0"},
        {"url": "http://llm.spindle.htb", "name": "LiteLLM", "version": "1.60.2"}]))
    return st


def test_web_targets_skip_what_nmap_already_covers():
    st = spindle_state()
    assert [(t.product, t.version) for t in cves.web_targets(st)] == [("Langflow", "1.2.0"), ("LiteLLM", "1.60.2")]
    assert {("langflow", "langflow"), ("litellm", "litellm"), ("f5", "nginx")} <= set(cves.products_needed(st))


def test_refresh_finds_cves_of_web_apps_behind_nginx():
    st = spindle_state()
    db = {"langflow:langflow": [nvd.parse_cve(langflow_item(), "langflow", "langflow")],
          "litellm:litellm": [nvd.parse_cve(litellm_item(), "litellm", "litellm")]}
    cves.refresh(st, lookup=lambda v, p: db.get(f"{v}:{p}"), known={})
    found = {f.cve: f for f in st.findings if f.source == "cve"}
    lf = found["CVE-2025-3248"]
    assert lf.confidence == PROBABLE and lf.kev and lf.host == "langflow.spindle.htb" and lf.port == 80
    assert lf.target == "http://langflow.spindle.htb Langflow 1.2.0" and lf.cwes and lf.refs
    assert found["CVE-2099-0001"].confidence == PROBABLE                # exploit public + attaque réseau


def test_webapps_survive_state_roundtrip(isolated_home):
    ws = Workspace("spindle")
    ws.create("10.10.11.5")
    ws.update(lambda st: merge_webapps(st, [webapps.make("http://lf.htb:7860", "Langflow", "1.2.0", "webver")]))
    st = ws.load()
    assert st.webapps == [WebApp(url="http://lf.htb:7860", host="lf.htb", port=7860, name="Langflow",
                                 version="1.2.0", cpe="cpe:/a:langflow:langflow", source="webver")]


def test_parsers_and_tools_are_registered(tmp_path):
    reg = load_registry()
    assert reg.get("whatweb").parser == "whatweb"
    assert reg.get("webver").parser == "webver"
    assert "webver" in [s.tool for s in reg.playbooks["recon-complete"].steps]
    out = tmp_path / "job"
    Path(f"{out}.json").write_text(json.dumps({"url": "http://lf.htb", "name": "Langflow", "version": "1.2.0"})
                                   + "\nnot json\n")
    res = get_parser("webver")(out, "", State(name="t", target="lf.htb", scope=["lf.htb"]))
    assert [(a.name, a.version) for a in res.webapps] == [("Langflow", "1.2.0")]
    res = get_parser("webver")(out, "", State(name="t", target="other.htb", scope=["other.htb"]))
    assert res.webapps == []                                            # hors scope


def test_report_lists_webapps_and_cve_details():
    st = spindle_state()
    cves.refresh(st, lookup=lambda v, p: [nvd.parse_cve(langflow_item(), v, p)] if p == "langflow" else [], known={})
    st.urls = ["http://langflow.spindle.htb"]

    class Run:
        started, ended, status, log, jobs = time.time(), time.time(), "done", [], []
    dash = {"counts": {"ports": 1, "urls": 1, "confirmed": 0, "creds": 0, "users": 0}, "actions": []}
    md = autopilot_report(st, Run(), [], dash, None)
    assert "Langflow 1.2.0 sur http://langflow.spindle.htb" in md
    assert "http://langflow.spindle.htb Langflow 1.2.0" in md and "CWE-" in md


# ── chocoscan webver de bout en bout, sur un faux Langflow local ──────────────

class _Langflow(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        routes = {"/": b"<html><title>Langflow</title></html>",
                  "/api/v1/version": b'{"version":"1.2.0","main_version":"1.2.0","package":"Langflow"}'}
        body = routes.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header("Server", "nginx/1.24.0")
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, *a):
        pass


@pytest.fixture
def langflow_site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Langflow)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_cmd_webver_end_to_end(isolated_home, langflow_site, tmp_path, capsys):
    ws = Workspace("lf")
    ws.create("127.0.0.1")
    ws.update(lambda st: st.urls.append(langflow_site))
    out = tmp_path / "webver.json"
    webapps.cmd_webver(argparse.Namespace(dir=str(ws.dir), out=str(out), header="", delay=0, max=10, insecure=True))
    rows = [json.loads(x) for x in out.read_text().splitlines()]
    assert {(r["name"], r["version"]) for r in rows} == {("nginx", "1.24.0"), ("Langflow", "1.2.0")}
    assert "Langflow 1.2.0 (GET /api/v1/version)" in capsys.readouterr().out


def test_webapps_found_by_a_job_trigger_cve_lookup(isolated_home, tmp_path):
    """Une appli web avec version trouvée par un job relance la recherche NVD, comme après nmap."""
    import asyncio

    from chocoscan.registry import Tool
    ws = Workspace("trig")
    ws.create("127.0.0.1")
    called = []
    mgr = JobManager()
    mgr.after_scan = lambda w: called.append(w.name)
    tool = Tool(id="fake-whatweb", name="Fake", phase="recon", parser="whatweb", cmd="python3 -c x")
    script = "print('http://127.0.0.1 [200 OK] HTTPServer[nginx/1.24.0], Langflow[1.2.0]')"

    async def go():
        job = await mgr.start(ws, tool, [sys.executable, "-c", script], mgr.new_out_base(ws, tool))
        return await asyncio.wait_for(mgr.wait(job.id), 20)
    job = asyncio.run(go())
    assert called == ["trig"], job.parsed
    assert {(a.name, a.version) for a in ws.load().webapps} == {("Langflow", "1.2.0"), ("nginx", "1.24.0")}
