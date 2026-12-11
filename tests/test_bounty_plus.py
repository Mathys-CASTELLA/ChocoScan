"""Bug bounty, suite : import du scope, nouveautés, takeover, analyse JS, captures, Burp."""

import argparse
import http.server
import json
import re
import threading
import time

import pytest
from fastapi.testclient import TestClient

from chocoscan import dashboard, scopeimport, webtools
from chocoscan.parsers import bounty
from chocoscan.registry import build_argv, load_registry
from chocoscan.report import bounty_report
from chocoscan.server import create_app
from chocoscan.workspace import Finding, State, Workspace

H = {"X-Token": "t"}


def bb_state(**kw):
    return State(name="bb", target="ex.com", scope=["ex.com"], exclude=["admin.ex.com"], mode="bounty", **kw)


# ── Import du scope ───────────────────────────────────────────────────────────

PROGRAM_TEXT = """
In scope
*.acme.com	Wildcard	Critical
https://app.acme.io/	Web application
fr.acme.com	Domain
com.acme.android	Android app
Out of scope
status.acme.com	Third-party
Please add the header X-Bug-Bounty: yourusername to all requests.
See our docs at docs.html and main.js.
"""


def test_scope_import_from_program_page():
    p = scopeimport.parse(PROGRAM_TEXT)
    assert p["format"] == "texte"
    assert p["scope"] == ["acme.com", "app.acme.io"]          # fr.acme.com : déjà couvert
    assert any("fr.acme.com" in n for n in p["notes"])
    assert p["exclude"] == ["status.acme.com"]
    assert p["header"] == "X-Bug-Bounty: yourusername"
    assert "com.acme.android" in p["ignored"]
    assert not any(x.endswith((".html", ".js")) for x in p["scope"])


def test_scope_import_hackerone_csv():
    csv_text = ("identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity\n"
                "*.shop.com,WILDCARD,Use header X-HackerOne: yourname,true,true,critical\n"
                "192.168.1.0/24,CIDR,,true,true,high\n"
                "legacy.shop.com,URL,,false,false,none\n"
                "com.shop.app,GOOGLE_PLAY_APP_ID,,true,true,high\n")
    p = scopeimport.parse(csv_text)
    assert p["format"] == "CSV HackerOne"
    assert p["scope"] == ["shop.com", "192.168.1.0/24"]
    assert p["exclude"] == ["legacy.shop.com"]
    assert p["header"] == "X-HackerOne: yourname"
    assert any("com.shop.app" in x for x in p["ignored"])


def test_scope_import_never_returns_invalid_entries():
    p = scopeimport.parse("in scope: example.com, -evil.com, 999.1.1.1, a" * 3)
    assert p["scope"] == ["example.com"]


# ── Prises de contrôle ────────────────────────────────────────────────────────

def test_takeover_parser(tmp_path):
    rows = [
        {"host": "old.ex.com", "cname": ["oldsite.herokuapp.com"], "status_code": "NXDOMAIN"},
        {"host": "blog.ex.com", "cname": ["acme.github.io"], "status_code": "NOERROR", "a": ["185.199.108.153"]},
        {"host": "gone.ex.com", "cname": ["lb.unknown-cdn.net"], "status_code": "NXDOMAIN"},
        {"host": "www.ex.com", "cname": ["lb.unknown-cdn.net"], "status_code": "NOERROR", "a": ["1.2.3.4"]},
        {"host": "admin.ex.com", "cname": ["x.s3.amazonaws.com"], "status_code": "NXDOMAIN"},     # exclu
        {"host": "api.ex.com", "status_code": "NOERROR", "a": ["1.2.3.4"]},                        # sans CNAME
    ]
    (tmp_path / "j.json").write_text("\n".join(json.dumps(r) for r in rows))
    res = bounty.parse_takeover(tmp_path / "j", "", bb_state())
    got = {f.host: (f.title.split(" :")[0], f.severity) for f in res.findings}
    assert got == {"old.ex.com": ("Prise de contrôle probable", "high"),
                   "blog.ex.com": ("CNAME vers GitHub Pages", got["blog.ex.com"][1]),
                   "gone.ex.com": ("CNAME orphelin", "medium")}
    assert "herokuapp.com" in res.findings[0].detail
    md = bounty_report(bb_state(), res.findings[0])
    assert "Prise de contrôle d'un sous-domaine" in md


def test_takeover_playbook_and_commands():
    reg = load_registry()
    assert [s.tool for s in reg.playbooks["takeover-bugbounty"].steps] == ["dnsx", "nuclei-takeover"]
    vals = {**reg.defaults, "subdomains_file": "s.txt", "out": "o"}
    dnsx = build_argv(reg.get("dnsx"), vals, None, "bounty", "X-Bug-Bounty: me")
    assert dnsx[:3] == ["dnsx", "-l", "s.txt"] and "-cname" in dnsx and "-rl" in dnsx
    nuc = build_argv(reg.get("nuclei-takeover"), vals, None, "bounty", "X-Bug-Bounty: me")
    assert nuc[nuc.index("-tags") + 1] == "takeover" and "X-Bug-Bounty: me" in nuc


# ── Analyse JavaScript ────────────────────────────────────────────────────────

JS = """
const API = "/api/v1/users";
fetch("https://ex.com/internal/debug?x=1");
const logo = "/static/logo.png";
const k = "AKIAABCDEFGHIJKLMNOP";
var config = {apiKey: "sk_live_abcdefghijklmnopqrstuv"};
var password = "password";
//# sourceMappingURL=app.js.map
"""


def test_analyse_js_finds_routes_secrets_and_sourcemap():
    items = webtools.analyse_js("https://ex.com/static/app.js", JS)
    routes = {i["value"]: i["api"] for i in items if i["type"] == "route"}
    assert routes["https://ex.com/api/v1/users"] is True
    assert "https://ex.com/internal/debug?x=1" in routes
    assert not any("logo.png" in r for r in routes)
    kinds = {i["kind"] for i in items if i["type"] == "secret"}
    assert "Clé d'accès AWS" in kinds and "Clé Stripe secrète" in kinds
    assert not any(i.get("value") == "password" for i in items)
    assert any(i["type"] == "sourcemap" and i["value"] == "https://ex.com/static/app.js.map" for i in items)


def test_jsscan_parser(tmp_path):
    rows = [
        {"type": "secret", "kind": "Clé d'accès AWS", "value": "AKIAABCDEFGHIJKLMNOP", "js": "https://ex.com/app.js"},
        {"type": "route", "value": "https://ex.com/api/v1/users", "api": True, "js": "https://ex.com/app.js"},
        {"type": "route", "value": "https://ex.com/about", "api": False, "js": "https://ex.com/app.js"},
        {"type": "route", "value": "https://admin.ex.com/api/x", "api": True, "js": "https://ex.com/app.js"},
        {"type": "route", "value": "https://evil.org/api", "api": True, "js": "https://ex.com/app.js"},
        {"type": "sourcemap", "value": "https://ex.com/app.js.map", "js": "https://ex.com/app.js", "status": 200},
    ]
    (tmp_path / "j.json").write_text("\n".join(json.dumps(r) for r in rows))
    res = bounty.parse_jsscan(tmp_path / "j", "", bb_state())
    assert res.endpoints == ["https://ex.com/api/v1/users", "https://ex.com/about"]
    titles = [f.title for f in res.findings]
    assert titles[0].startswith("Clé d'accès AWS possible dans app.js (AKIAAB…")
    assert "AKIAABCDEFGHIJKLMNOP" not in titles[0] and res.findings[0].severity == "high"
    assert "Route d'API dans app.js : /api/v1/users" in titles
    assert any(t.startswith("Source map exposée") for t in titles)
    assert "Route d'API" in bounty_report(bb_state(), next(f for f in res.findings if "Route" in f.title))


class _Handler(http.server.BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):  # noqa: N802
        _Handler.seen.append((self.path, self.headers.get("X-Bug-Bounty")))
        if self.path.endswith("/redir.js"):
            self.send_response(302)
            self.send_header("Location", "http://evil.invalid/x.js")
            self.end_headers()
            return
        body = {"/app.js": JS.replace("app.js.map", "app.js.map").encode(),
                "/static/app.js.map": b"{}"}.get(self.path.split("?")[0].replace("/static", "", 0), b"")
        if self.path.endswith("app.js"):
            body = b'fetch("/api/v2/orders"); const t = "ghp_' + b"a" * 36 + b'";\n//# sourceMappingURL=app.js.map'
        elif self.path.endswith(".map"):
            body = b"{}"
        self.send_response(200 if body else 404)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def local_site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    _Handler.seen = []
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def local_ws(isolated_home, base):
    ws = Workspace("loc")
    ws.create("127.0.0.1", mode="bounty")
    ws.update(lambda st: setattr(st, "header", "X-Bug-Bounty: me"))
    ws.add_endpoints([f"{base}/app.js", f"{base}/app.js?v=2", f"{base}/redir.js", "http://10.9.9.9/out.js",
                      f"{base}/page?id=1"])
    return ws


def test_cmd_js_end_to_end(isolated_home, local_site, tmp_path, capsys):
    ws = local_ws(isolated_home, local_site)
    out = tmp_path / "js.json"
    args = argparse.Namespace(dir=str(ws.dir), out=str(out), header="X-Bug-Bounty: me", delay=0, max=50, insecure=False)
    webtools.cmd_js(args)
    paths = [p for p, _ in _Handler.seen]
    assert paths.count("/app.js") == 1 and "/redir.js" in paths and "/app.js.map" in paths
    assert all(h == "me" for _, h in _Handler.seen), _Handler.seen      # en-tête du programme
    rows = [json.loads(x) for x in out.read_text().splitlines()]
    assert {r["type"] for r in rows} == {"secret", "route", "sourcemap"}
    assert f"{local_site}/api/v2/orders" in [r["value"] for r in rows]
    assert "302" in capsys.readouterr().out                             # redirection hors scope pas suivie


def test_cmd_burp_sends_only_scope_through_proxy(isolated_home, local_site, capsys):
    ws = local_ws(isolated_home, local_site)
    ws.update(lambda st: st.findings.append(Finding(source="urls", title="IDOR", url=f"{local_site}/page?id=1")))
    args = argparse.Namespace(dir=str(ws.dir), proxy=local_site, source="leads", header="X-Bug-Bounty: me",
                              delay=0, max=10)
    webtools.cmd_burp(args)
    assert [p for p, _ in _Handler.seen] == [f"{local_site}/page?id=1"]   # requête de proxy : URL absolue
    args.source = "js"
    _Handler.seen.clear()
    webtools.cmd_burp(args)
    assert not any("10.9.9.9" in p for p, _ in _Handler.seen)
    with pytest.raises(SystemExit):
        webtools.check_proxy("127.0.0.1")


def test_burp_scope_rules():
    st = State(name="x", target="ex.com", scope=["ex.com", "10.0.0.0/22", "1.2.3.4"], exclude=["admin.ex.com"])
    scope = webtools.burp_scope(st)["target"]["scope"]
    assert scope["advanced_mode"] is True
    inc = [r["host"] for r in scope["include"]]
    assert len(inc) == 1 + 4 + 1
    match = lambda host, rules: any(re.search(r, host) for r in rules)   # noqa: E731
    assert match("a.b.ex.com", inc) and match("ex.com", inc) and not match("ex.com.evil.org", inc)
    assert match("10.0.3.200", inc) and not match("10.0.4.1", inc) and match("1.2.3.4", inc)
    assert match("x.admin.ex.com", [r["host"] for r in scope["exclude"]])


# ── Captures ──────────────────────────────────────────────────────────────────

def test_captures_parser_keeps_files_inside_workspace(tmp_path):
    ws_dir = tmp_path / "ws"
    jobs = ws_dir / "jobs"
    (jobs / "j1-captures").mkdir(parents=True)
    shot = jobs / "j1-captures" / "a.png"
    shot.write_bytes(b"\x89PNG")
    rows = [{"url": "https://a.ex.com", "status_code": 200, "title": "Login", "screenshot_path": str(shot)},
            {"url": "https://b.ex.com", "status_code": 200, "screenshot_path": "/etc/passwd.png"},
            {"url": "https://admin.ex.com", "status_code": 200, "screenshot_path": str(shot)}]
    (jobs / "j1.json").write_text("\n".join(json.dumps(r) for r in rows))
    res = bounty.parse_captures(jobs / "j1", "", bb_state())
    assert res.captures == [{"url": "https://a.ex.com", "file": "jobs/j1-captures/a.png", "status": 200, "title": "Login"}]
    assert "https://a.ex.com" in res.urls


# ── Nouveautés et API ─────────────────────────────────────────────────────────

def test_news_are_recorded_and_marked_seen(isolated_home):
    with TestClient(create_app("t")) as c:
        assert c.post("/api/workspaces", headers=H, json={"name": "bb", "target": "ex.com", "mode": "bounty",
                                                          "exclude": ["admin.ex.com"]}).status_code == 201
        ws = Workspace("bb")
        ws.record_new("subdomain", ["a.ex.com", "admin.ex.com"], ts=100)
        ws.add_endpoints(["https://a.ex.com/x", "https://evil.org/y"])
        n = c.get("/api/workspaces/bb/nouveautes", headers=H).json()
        assert n["counts"] == {"subdomain": 1, "site": 0, "url": 1}           # exclus et hors scope filtrés
        assert c.get("/api/workspaces/bb/dashboard", headers=H).json()["bounty"]["news"]["subdomain"] == 1
        assert c.post("/api/workspaces/bb/nouveautes/vu", headers=H).status_code == 200
        assert c.get("/api/workspaces/bb/nouveautes", headers=H).json()["counts"] == {"subdomain": 0, "site": 0, "url": 0}
        ws.add_endpoints(["https://a.ex.com/x", "https://a.ex.com/new"])        # seule la nouvelle compte
        assert c.get("/api/workspaces/bb/nouveautes", headers=H).json()["items"]["url"][0]["item"] == "https://a.ex.com/new"


def test_scope_captures_and_burp_api(isolated_home):
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "bb", "target": "ex.com", "mode": "bounty"})
        r = c.post("/api/scope/parse", headers=H, json={"text": PROGRAM_TEXT})
        assert r.json()["exclude"] == ["status.acme.com"]
        assert c.post("/api/scope/parse", json={"text": "x"}).status_code in (401, 403)

        ws = Workspace("bb")
        shot = ws.dir / "jobs" / "j-captures" / "a.png"
        shot.parent.mkdir(parents=True)
        shot.write_bytes(b"\x89PNG\r\n")
        (ws.dir.parent / "secret.png").write_bytes(b"x")
        ws.update(lambda st: st.captures.extend([
            {"url": "https://a.ex.com", "file": "jobs/j-captures/a.png", "status": 200, "title": "A"},
            {"url": "https://b.ex.com", "file": "jobs/j-captures/missing.png", "status": 200, "title": "B"}]))
        caps = c.get("/api/workspaces/bb/captures", headers=H).json()
        assert [x["url"] for x in caps] == ["https://a.ex.com"]
        img = c.get("/api/workspaces/bb/captures/file?path=jobs/j-captures/a.png", headers=H)
        assert img.status_code == 200 and img.headers["content-type"] == "image/png"
        for bad in ("../secret.png", "/etc/passwd", "state.json", "jobs/j-captures/../../../secret.png"):
            assert c.get(f"/api/workspaces/bb/captures/file?path={bad}", headers=H).status_code == 404
        assert c.get("/api/workspaces/bb/captures/file?path=jobs/j-captures/a.png").status_code in (401, 403)

        burp = c.get("/api/workspaces/bb/burp-scope.json", headers=H).json()
        assert burp["target"]["scope"]["include"][0]["host"] == r"^(.*\.)?ex\.com$"


def test_dashboard_suggests_new_bounty_steps():
    reg = load_registry()
    st = bb_state(header="X-Bug-Bounty: me", subdomains=["a.ex.com"], urls=["https://a.ex.com"])
    old = time.time() - 10 * 86400
    jobs = [{"tool": t, "status": "done", "tool_name": t, "started": old} for t in ("subfinder", "httpx", "katana")]
    d = dashboard.build(st, jobs, [], reg, {"counts": {"subdomain": 2, "site": 0, "url": 5}}, js_count=3)
    labels = [a["label"] for a in d["actions"]]
    assert labels[0] == "Relancer la recon"
    assert "Chercher des prises de contrôle de sous-domaines" in labels
    assert "Analyser 3 fichier(s) JavaScript" in labels
    assert d["bounty"]["news"]["url"] == 5 and d["bounty"]["last_recon"] == old
    st.findings.append(Finding(source="takeover", title="Prise de contrôle probable : x.ex.com (Heroku)", severity="high"))
    labels = [a["label"] for a in dashboard.build(st, jobs, [], reg)["actions"]]
    assert "Vérifier 1 prise(s) de contrôle probable(s)" in labels[:2]


def test_same_secret_in_several_files_is_one_finding(tmp_path):
    rows = [{"type": "secret", "kind": "Clé d'accès AWS", "value": "AKIAIOSFODNN7EXAMPLE", "js": f"https://{h}.ex.com/main.js"}
            for h in ("www", "shop", "beta")]
    (tmp_path / "j.json").write_text("\n".join(json.dumps(r) for r in rows))
    res = bounty.parse_jsscan(tmp_path / "j", "", bb_state())
    assert len(res.findings) == 1 and "aussi dans 2 autre(s) fichier(s)" in res.findings[0].detail
    assert webtools.analyse_js("https://ex.com/a.js", 'k="AKIAIOSFODNN7EXAMPLE"')[0]["value"] == "AKIAIOSFODNN7EXAMPLE"
