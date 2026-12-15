"""Bug bounty centré sur le test manuel : comparateur A/B, tri des pistes, débit, recon planifiée, rapports."""

import argparse
import http.server
import json
import threading
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from chocoscan import dashboard, manualtests, scopeimport
from chocoscan.parsers import bounty
from chocoscan.registry import build_argv, cap_rate, load_registry
from chocoscan.server import create_app
from chocoscan.workspace import Finding, State, Workspace, parse_ab_request

H = {"X-Token": "t"}


# ── Débit du programme ────────────────────────────────────────────────────────

def test_cap_rate_only_slows_down():
    assert cap_rate(["-t", "10", "-rl", "20"], 5) == ["-t", "10", "-rl", "5"]
    assert cap_rate(["-rate", "20"], 50) == ["-rate", "20"]                     # jamais accéléré
    assert cap_rate(["--delay", "0.5"], 1) == ["--delay", "1"]
    assert cap_rate(["-t", "5", "--delay", "200ms"], 5) == ["-t", "5", "--delay", "1000ms"]   # délai par thread
    assert cap_rate(["-rl", "20"], 0.5) == ["-rlm", "30"]                       # moins d'1 req/s : par minute
    assert cap_rate(["-rl", "20"], 0) == ["-rl", "20"]


def test_rate_applies_in_bounty_mode_only():
    reg = load_registry()
    vals = {**reg.defaults, "urls_file": "u.txt", "out": "o"}
    nuc = build_argv(reg.get("nuclei"), vals, None, "bounty", "", 3)
    assert nuc[nuc.index("-rl") + 1] == "3"
    nuc = build_argv(reg.get("nuclei"), vals, None, "reel", "", 3)
    assert nuc[nuc.index("-rl") + 1] == "10"


def test_rate_read_from_program_page():
    assert scopeimport.find_rate("Please do not exceed 5 requests per second.") == 5
    assert scopeimport.find_rate("Rate limit: 120 requests per minute") == 2
    assert scopeimport.find_rate("max 10 req/s, or 2 rps on the API") == 2
    assert scopeimport.find_rate("Wait 5 s between login attempts") == 0
    p = scopeimport.parse("In scope\n*.ex.com\nRules: max 5 requests per second")
    assert p["rate"] == 5 and any("5 requête(s)/s" in n for n in p["notes"])


# ── Comparateur A/B ───────────────────────────────────────────────────────────

def test_parse_ab_request():
    assert parse_ab_request("https://ex.com/a") == ("GET", "https://ex.com/a", "")
    assert parse_ab_request("post https://ex.com/a {\"x\": 1}") == ("POST", "https://ex.com/a", "{\"x\": 1}")
    for bad in ("ftp://ex.com", "GET https://ex.com/a body", "GET"):
        with pytest.raises(ValueError):
            parse_ab_request(bad)


def r(status, body=b""):
    return {"status": status, "location": "", "body": body}


def test_verdicts():
    page = b"<h1>Commande 1234</h1><p>alice@test.com</p><p>12 rue des Lilas</p>"
    assert manualtests.verdict(r(200, page), r(200, page), r(401), "alice@test.com")[0] == "high"
    assert manualtests.verdict(r(200, page), r(403), r(200, page), "alice@test.com")[0] == "high"   # sans session
    assert manualtests.verdict(r(200, page), r(403), r(401), "alice@test.com")[0] == "ok"
    assert manualtests.verdict(r(302), r(200, page), r(200, page))[0] == "skip"
    home = b"<html>" + b"<p>Bienvenue sur la boutique</p>" * 50 + b"</html>"
    assert manualtests.verdict(r(200, home), r(200, home), r(200, home))[0] == "public"
    assert manualtests.verdict(r(200, page), r(200, page), r(401))[0] == "medium"                  # sans marqueur
    me_b = page.replace(b"alice", b"bob").replace(b"1234", b"5678")
    assert manualtests.verdict(r(200, page), r(200, me_b), r(401), "alice@test.com", "bob@test.com")[0] == "ok"


class Shop(http.server.BaseHTTPRequestHandler):
    """Mini-boutique : /orders/1 est une IDOR, /me est correct, /admin est protégé."""
    log: list = []

    def who(self):
        return {"session=A": "alice", "session=B": "bob"}.get(self.headers.get("Cookie", ""))

    def reply(self, status, body=b"", loc=""):
        self.send_response(status)
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        Shop.log.append((self.command, self.path, self.headers.get("Cookie"), self.headers.get("X-Bug-Bounty")))
        p = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(p.query).items()}
        user = self.who()
        if p.path == "/orders/1":
            return self.reply(200, b"<h1>Commande 1</h1><p>alice@test.com</p>") if user else self.reply(401, b"login")
        if p.path == "/me":
            return self.reply(200, f"<h1>Profil</h1><p>{user}@test.com</p>".encode()) if user else self.reply(401)
        if p.path == "/admin":
            return self.reply(200, b"<h1>Admin</h1><p>alice@test.com</p>") if user == "alice" else self.reply(403)
        if p.path == "/go":
            return self.reply(302, loc=q.get("next", "/"))
        if p.path == "/search":
            return self.reply(200, f"<html><body>Résultats pour {q.get('q', '')}</body></html>".encode())
        if p.path == "/safe":
            import html
            return self.reply(200, f"<html><body>{html.escape(q.get('q', ''))}</body></html>".encode())
        return self.reply(404)

    do_HEAD = do_GET

    def do_POST(self):  # noqa: N802
        Shop.log.append(("POST", self.path, self.headers.get("Cookie"), None))
        self.reply(200, b"ok")

    def log_message(self, *a):
        pass


@pytest.fixture
def shop():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Shop)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    Shop.log = []
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def shop_ws(base):
    ws = Workspace("shop")
    ws.create("127.0.0.1", mode="bounty")

    def apply(st):
        st.header = "X-Bug-Bounty: me"
        st.accounts = {"a_headers": "Cookie: session=A", "a_marker": "alice@test.com",
                       "b_headers": "Cookie: session=B", "b_marker": "bob@test.com"}
        st.ab_requests = [f"GET {base}/orders/1", f"{base}/me", f"GET {base}/admin",
                          f"POST {base}/orders/1/cancel {{}}", "GET http://10.9.9.9/x"]
    ws.update(apply)
    return ws


def test_cmd_ab_end_to_end(isolated_home, shop, tmp_path, capsys):
    ws = shop_ws(shop)
    out = tmp_path / "ab.json"
    args = argparse.Namespace(dir=str(ws.dir), out=str(out), header="X-Bug-Bounty: me", delay=0, max=50,
                              unsafe=False, insecure=False)
    manualtests.cmd_ab(args)
    rows = {urlsplit(x["url"]).path: x for x in map(json.loads, out.read_text().splitlines())}
    assert rows["/orders/1"]["level"] == "high"
    assert rows["/me"]["level"] == "ok" and rows["/admin"]["level"] == "ok"
    assert not any(m == "POST" for m, *_ in Shop.log)                       # POST pas envoyé sans --unsafe
    assert all(h == "me" for *_, h in Shop.log)                             # en-tête du programme partout
    printed = capsys.readouterr().out
    assert "hors scope" in printed and "POST ignorée" in printed
    assert "session=A" not in printed                                       # les sessions ne sortent pas

    res = bounty.parse_abcompare(tmp_path / "ab", "", ws.load())
    assert [f.severity for f in res.findings] == ["high"]
    assert res.findings[0].title == f"IDOR / contrôle d'accès cassé : GET {urlsplit(shop).netloc}/orders/1"


def test_cmd_leads_end_to_end(isolated_home, shop, tmp_path):
    ws = Workspace("leads")
    ws.create("127.0.0.1", mode="bounty")
    ws.update(lambda st: st.findings.extend([
        Finding(source="urls", title="Paramètre « next »", url=f"{shop}/go?next=/home"),
        Finding(source="urls", title="Paramètre « q »", url=f"{shop}/search?q=choco"),
        Finding(source="urls", title="Paramètre « q »", url=f"{shop}/safe?q=choco"),
        Finding(source="arjun", title="Paramètres cachés : debug", url=f"{shop}/search"),
        Finding(source="urls", title="Hors scope", url="http://10.9.9.9/?next=x")]))
    out = tmp_path / "l.json"
    manualtests.cmd_leads(argparse.Namespace(dir=str(ws.dir), out=str(out), header="", delay=0, max=50, insecure=False))
    rows = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines()]
    redirect = next(x for x in rows if x["test"] == "redirect")
    assert redirect["result"] == "confirmée" and "example.com" in redirect["location"]
    refl = {(urlsplit(x["url"]).path, x["param"]): x for x in rows if x["test"] == "reflet"}
    assert refl[("/search", "q")]["result"] == "sans encodage" and "<" in refl[("/search", "q")]["raw"]
    assert refl[("/safe", "q")]["result"] == "encodé"
    assert any(p.startswith("/search?debug=chc") for _, p, *_ in Shop.log)  # paramètre d'Arjun testé aussi
    assert not any("example.com" in p and "10.9.9.9" in p for _, p, *_ in Shop.log)
    assert all(m == "GET" for m, *_ in Shop.log)

    res = bounty.parse_leadcheck(tmp_path / "l", "", ws.load())
    titles = [f.title for f in res.findings]
    assert any(t.startswith("Redirection ouverte confirmée : « next »") for t in titles)
    assert any("« q » reflété sans encodage" in t and "/search" in t for t in titles)
    assert not any("/safe" in t for t in titles)


# ── API, tableau de bord, recon planifiée ─────────────────────────────────────

def test_ab_and_submissions_api(isolated_home):
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "bb", "target": "ex.com", "mode": "bounty",
                                                   "exclude": ["admin.ex.com"]})
        ok = {"a_headers": "Cookie: s=A", "b_headers": "Cookie: s=B", "a_marker": "alice",
              "requests": ["GET https://shop.ex.com/orders/1", "https://ex.com/me", ""]}
        assert c.put("/api/workspaces/bb/ab", headers=H, json=ok).json() == {"ok": True, "requests": 2}
        for bad in ({**ok, "requests": ["https://admin.ex.com/x"]}, {**ok, "requests": ["https://evil.org/x"]},
                    {**ok, "b_headers": "Cookie: s=A"}, {**ok, "a_headers": "Host: evil.org"},
                    {**ok, "requests": ["GET https://ex.com/a corps"]}):
            assert c.put("/api/workspaces/bb/ab", headers=H, json=bad).status_code == 400, bad
        st = c.get("/api/workspaces/bb", headers=H).json()
        assert st["accounts"]["a_marker"] == "alice" and len(st["ab_requests"]) == 2
        prev = c.post("/api/workspaces/bb/jobs", headers=H, json={"tool": "ab-compare", "preview": True}).json()
        assert "s=A" not in prev["command"]                                   # sessions jamais dans la commande

        assert c.patch("/api/workspaces/bb", headers=H, json={"rate_limit": 5}).json()["rate_limit"] == 5
        assert c.patch("/api/workspaces/bb", headers=H, json={"rate_limit": -1}).status_code == 400
        assert c.patch("/api/workspaces/bb", headers=H, json={"recon_every_days": 5}).status_code == 400
        prev = c.post("/api/workspaces/bb/jobs", headers=H, json={"tool": "nuclei", "preview": True}).json()
        assert " -rl 5 " in prev["command"]

        s1 = c.post("/api/workspaces/bb/submissions", headers=H, json={"title": "IDOR commandes", "platform": "HackerOne",
                                                                      "severity": "high", "status": "envoyé"}).json()
        c.post("/api/workspaces/bb/submissions", headers=H, json={"title": "Open redirect", "status": "doublon"})
        assert c.post("/api/workspaces/bb/submissions", headers=H, json={"title": "x", "status": "gagné"}).status_code == 400
        assert c.post("/api/workspaces/bb/submissions", headers=H, json={"title": "x", "link": "javascript:alert(1)"}).status_code == 400
        r = c.patch(f"/api/workspaces/bb/submissions/{s1['id']}", headers=H,
                    json={**s1, "status": "payé", "bounty": 750})
        assert r.json()["status"] == "payé" and r.json()["bounty"] == 750
        stats = c.get("/api/submissions", headers=H).json()["stats"]
        assert stats == {"sent": 2, "paid": 1, "duplicates": 1, "pending": 0, "duplicate_rate": 0.5, "total_bounty": 750,
                         "expected_bounty": 0}
        # un montant noté sur un rapport pas encore payé n'est pas compté comme reçu
        c.post("/api/workspaces/bb/submissions", headers=H, json={"title": "XSS", "status": "trié", "bounty": 300})
        stats = c.get("/api/submissions", headers=H).json()["stats"]
        assert stats["total_bounty"] == 750 and stats["expected_bounty"] == 300
        assert c.delete(f"/api/workspaces/bb/submissions/{s1['id']}", headers=H).status_code == 200
        assert c.get("/api/submissions", headers=H).json()["stats"]["sent"] == 2


def test_scheduled_recon_starts_only_when_due(isolated_home):
    app = create_app("t")
    with TestClient(app) as c:
        c.post("/api/workspaces", headers=H, json={"name": "bb", "target": "ex.com", "mode": "bounty"})
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.0.0.1"})
        assert c.portal.call(app.state.scheduled_recons) == []               # rien de planifié
        c.patch("/api/workspaces/bb", headers=H, json={"recon_every_days": 7})
        c.patch("/api/workspaces/box", headers=H, json={"recon_every_days": 7})   # mode CTF : ignoré
        assert c.portal.call(app.state.scheduled_recons) == ["bb"]
        runs = c.get("/api/workspaces/bb/playbooks", headers=H).json()
        assert runs[0]["playbook"] == "recon-bugbounty"


def test_dashboard_puts_manual_testing_first():
    reg = load_registry()
    st = State(name="bb", target="ex.com", scope=["ex.com"], mode="bounty", header="X-B: me",
               subdomains=["a.ex.com"], urls=["https://a.ex.com"],
               findings=[Finding(source="urls", title="Paramètre « next »", url="https://a.ex.com/?next=x")])
    jobs = [{"tool": t, "status": "done", "tool_name": t} for t in ("subfinder", "httpx", "katana")]
    labels = [a["label"] for a in dashboard.build(st, jobs, [], reg)["actions"]]
    assert labels[:2] == ["Trier 1 piste(s) : redirections et reflets", "Préparer le comparateur deux comptes (IDOR)"]
    st.findings.append(Finding(source="ab", title="IDOR / contrôle d'accès cassé : GET /orders/1", severity="high"))
    d = dashboard.build(st, jobs, [], reg)
    assert d["actions"][0]["label"] == "Vérifier 1 IDOR possible(s) à la main" and d["bounty"]["idor"] == 1
