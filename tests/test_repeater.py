"""Repeater HTTP : envoi manuel dans le scope, réponse lisible, historique rejouable, journal."""

import gzip
import http.server
import json
import threading

import pytest
from fastapi.testclient import TestClient

from chocoscan import repeater
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

H = {"X-Token": "t"}


class Echo(http.server.BaseHTTPRequestHandler):
    """Renvoie ce qu'il reçoit ; /redir redirige, /gz répond en gzip, /bin du binaire."""
    log: list = []

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw_body = self.rfile.read(n) if n else b""
        body = raw_body.decode("utf-8", "replace")
        Echo.log.append({"method": self.command, "path": self.path, "headers": dict(self.headers),
                         "body": body, "raw_body": raw_body})
        if self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "/landing")
            self.end_headers()
            return
        if self.path == "/redir-out":
            self.send_response(302)
            self.send_header("Location", "http://10.9.9.9/ailleurs")
            self.end_headers()
            return
        if self.path == "/gz":
            data = gzip.compress(b"compressed hello")
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path == "/bin":
            data = b"\x89PNG\x00\x01\x02"
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.end_headers()
            self.wfile.write(data)
            return
        status = 404 if self.path == "/missing" else 200
        out = json.dumps({"method": self.command, "path": self.path, "body": body,
                          "cookie": self.headers.get("Cookie"), "host": self.headers.get("Host")}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Echo", "1")
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = handle_any

    def log_message(self, *a):
        pass


@pytest.fixture
def echo():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Echo)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    Echo.log = []
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def client():
    Workspace("box").create("127.0.0.1", domain="box.htb")
    return TestClient(create_app(token="t"))


def send(client, **kw):
    return client.post("/api/workspaces/box/repeater/send", headers=H, json=kw)


# ── Envoi ─────────────────────────────────────────────────────────────────────

def test_send_get_and_read_response(client, echo):
    r = send(client, url=f"{echo}/api/users?id=1", headers="Cookie: session=abc\nX-Test: 1")
    assert r.status_code == 200, r.text
    e = r.json()
    resp = e["response"]
    assert resp["status"] == 200 and not resp["error"]
    assert ["X-Echo", "1"] in resp["headers"]
    body = json.loads(resp["body"])
    assert body["path"] == "/api/users?id=1" and body["cookie"] == "session=abc"
    assert e["request"]["method"] == "GET" and resp["elapsed_ms"] >= 0 and resp["size"] == len(resp["body"])


def test_send_post_body_and_content_length_recomputed(client, echo):
    r = send(client, method="post", url=f"{echo}/login",
             headers="Content-Type: application/json\nContent-Length: 3", body='{"user": "admin", "pass": "x"}')
    assert r.status_code == 200, r.text
    got = Echo.log[-1]
    assert got["method"] == "POST" and got["body"] == '{"user": "admin", "pass": "x"}'
    assert got["headers"]["Content-Length"] == str(len(got["body"]))      # pas l'ancienne valeur


def test_http_errors_are_responses_not_failures(client, echo):
    resp = send(client, url=f"{echo}/missing").json()["response"]
    assert resp["status"] == 404 and not resp["error"] and "missing" in resp["body"]


def test_program_header_is_added(client, echo):
    Workspace("box").update(lambda st: setattr(st, "header", "X-Bug-Bounty: moi"))
    send(client, url=f"{echo}/")
    assert Echo.log[-1]["headers"].get("X-Bug-Bounty") == "moi"


def test_redirects_shown_unless_follow(client, echo):
    resp = send(client, url=f"{echo}/redir").json()["response"]
    assert resp["status"] == 302 and ["Location", "/landing"] in resp["headers"]
    assert [x["path"] for x in Echo.log] == ["/redir"]
    resp = send(client, url=f"{echo}/redir", follow=True).json()["response"]
    assert resp["status"] == 200 and resp["final_url"].endswith("/landing")


def test_follow_never_leaves_scope(client, echo):
    resp = send(client, url=f"{echo}/redir-out", follow=True).json()["response"]
    assert resp["status"] == 302                                          # gardée, pas suivie
    assert [x["path"] for x in Echo.log] == ["/redir-out"]


def test_gzip_decoded_and_binary_as_base64(client, echo):
    resp = send(client, url=f"{echo}/gz", headers="Accept-Encoding: gzip, deflate, br").json()["response"]
    assert resp["body"] == "compressed hello"
    assert Echo.log[-1]["headers"]["Accept-Encoding"] == "gzip, deflate"   # br retiré : illisible sans dépendance
    resp = send(client, url=f"{echo}/bin").json()["response"]
    assert resp["binary"] and resp["body"] == "iVBORwABAg=="


def test_network_error_is_reported(client):
    resp = send(client, url="http://127.0.0.1:1/").json()["response"]
    assert resp["status"] == 0 and resp["error"]


# ── Upload de fichier (multipart/form-data) et Basic Auth ─────────────────────

PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01"   # octets non-UTF8 : force le binaire


@pytest.mark.parametrize("raw", [False, True])
def test_file_upload_builds_multipart_with_field_and_file(client, echo, raw):
    import base64 as b64
    r = send(client, method="post", url=f"{echo}/upload", body="description=preuve de concept",
             file_field="avatar", file_name='x".jpg"', file_content_type="image/jpeg",
             file_b64=b64.b64encode(PNG).decode(), raw=raw)
    assert r.status_code == 200, r.text
    got = Echo.log[-1]
    ctype = got["headers"]["Content-Type"]
    assert ctype.startswith("multipart/form-data; boundary=ChocoScanBoundary")
    boundary = ctype.split("boundary=")[1].encode()
    raw_body = got["raw_body"]
    assert b'name="description"' in raw_body and b"preuve de concept" in raw_body
    assert b'name="avatar"; filename="x\'.jpg\'"' in raw_body   # guillemet neutralisé, pas d'injection d'en-tête
    assert b"Content-Type: image/jpeg" in raw_body
    assert PNG in raw_body                                     # octets du fichier non ré-encodés
    assert raw_body.count(boundary) >= 2                        # ouverture + fermeture

    entry = r.json()
    assert entry["request"]["binary"] is True                  # le corps stocké est en base64 (contient des \x00)
    assert b64.b64decode(entry["request"]["body"]) == raw_body


def test_file_upload_invalid_base64_rejected(client, echo):
    r = send(client, method="post", url=f"{echo}/upload", file_field="f", file_b64="not-base64-!!")
    assert r.status_code == 400 and "base64" in r.json()["detail"].lower()
    assert Echo.log == []


def test_file_upload_too_big_rejected(client, echo):
    import base64 as b64
    big = b64.b64encode(b"a" * (1024 * 1024 + 1)).decode()
    r = send(client, method="post", url=f"{echo}/upload", file_field="f", file_b64=big)
    assert r.status_code == 400 and "gros" in r.json()["detail"]
    assert Echo.log == []


def test_basic_auth_added_when_no_authorization_header(client, echo):
    import base64 as b64
    send(client, url=f"{echo}/", basic_auth_user="admin", basic_auth_password="S3cret!")
    assert Echo.log[-1]["headers"]["Authorization"] == "Basic " + b64.b64encode(b"admin:S3cret!").decode()


def test_basic_auth_does_not_override_manual_header(client, echo):
    send(client, url=f"{echo}/", headers="Authorization: Bearer x", basic_auth_user="admin", basic_auth_password="p")
    assert Echo.log[-1]["headers"]["Authorization"] == "Bearer x"


# ── Scope ─────────────────────────────────────────────────────────────────────

def test_out_of_scope_refused_403_and_nothing_sent(client, echo):
    r = send(client, url="http://10.9.9.9/admin")
    assert r.status_code == 403
    assert repeater.load_history(Workspace("box")) == []


def test_excluded_host_refused(client, echo):
    Workspace("box").update(lambda st: setattr(st, "exclude", ["admin.box.htb"]))
    assert send(client, url="http://admin.box.htb/").status_code == 403


def test_host_header_must_be_in_scope(client, echo):
    assert send(client, url=f"{echo}/", headers="Host: evil.example.com").status_code == 403
    assert Echo.log == []
    r = send(client, url=f"{echo}/", headers="Host: dev.box.htb")         # vhost du scope : ok
    assert r.status_code == 200 and json.loads(r.json()["response"]["body"])["host"] == "dev.box.htb"


@pytest.mark.parametrize("kw", [
    {"url": "ftp://127.0.0.1/"},
    {"url": "http://127.0.0.1/a b"},
    {"url": "http://127.0.0.1/", "method": "GE T"},
    {"url": "http://127.0.0.1/", "headers": "pas un en-tête"},
    {"url": "http://127.0.0.1/", "headers": "X-A: b\x00c"},
])
def test_malformed_requests_rejected(client, kw):
    assert send(client, **kw).status_code == 400


# ── Requête brute ─────────────────────────────────────────────────────────────

def test_parse_raw_request():
    raw = ("POST /api/login?x=1 HTTP/1.1\r\nHost: box.htb\r\nCookie: a=b\r\nContent-Length: 13\r\n"
           "Connection: close\r\n\r\nuser=admin&p=")
    p = repeater.parse_raw(raw)
    assert p == {"method": "POST", "url": "http://box.htb/api/login?x=1", "headers": "Cookie: a=b", "body": "user=admin&p="}
    assert repeater.parse_raw("GET / HTTP/2\nHost: box.htb:443\n")["url"] == "https://box.htb:443/"
    assert repeater.parse_raw("GET / HTTP/1.1\nHost: box.htb", scheme="https")["url"] == "https://box.htb/"
    assert repeater.parse_raw("GET http://box.htb/a HTTP/1.1\nHost: dev.box.htb")["headers"] == "Host: dev.box.htb"
    for bad in ("", "salut", "GET / HTTP/1.1\nAccept: */*"):
        with pytest.raises(ValueError):
            repeater.parse_raw(bad)


def test_parse_endpoint(client):
    r = client.post("/api/workspaces/box/repeater/parse", headers=H, json={"raw": "GET /x HTTP/1.1\nHost: box.htb\n"})
    assert r.status_code == 200 and r.json()["url"] == "http://box.htb/x"
    assert client.post("/api/workspaces/box/repeater/parse", headers=H, json={"raw": "nope"}).status_code == 400


# ── Envoi brut (RAW) ────────────────────────────────────────────────────────

def test_raw_send_preserves_exact_path(client, echo):
    # Un chemin que urllib normaliserait/réencoderait : backslashes, « ? » multiples,
    # segments « .. ». En mode brut, il doit arriver octet pour octet côté serveur.
    target = "/api/..\\admin?x=1?y=2"
    r = send(client, url=f"{echo}{target}", raw=True)
    assert r.status_code == 200, r.text
    resp = r.json()["response"]
    assert resp["raw"] is True and resp["status"] == 200
    assert resp["request_line"] == f"GET {target} HTTP/1.1"
    assert Echo.log[-1]["path"] == target            # reçu tel quel, sans réencodage


def test_raw_default_host_and_program_header(client, echo):
    Workspace("box").update(lambda st: setattr(st, "header", "X-Bug-Bounty: moi"))
    send(client, url=f"{echo}/", raw=True)
    got = Echo.log[-1]
    assert got["headers"]["Host"] == echo.replace("http://", "")   # Host déduit de l'URL
    assert got["headers"]["X-Bug-Bounty"] == "moi"


def test_raw_post_body_and_content_length(client, echo):
    r = send(client, method="post", url=f"{echo}/login", raw=True,
             headers="Content-Type: application/json\nContent-Length: 3", body='{"u":"admin"}')
    assert r.status_code == 200, r.text
    got = Echo.log[-1]
    assert got["method"] == "POST" and got["body"] == '{"u":"admin"}'
    assert got["headers"]["Content-Length"] == "13"     # recalculé


def test_raw_scope_enforced(client, echo):
    r = send(client, url="http://10.9.9.9/admin", raw=True)
    assert r.status_code == 403
    assert repeater.load_history(Workspace("box")) == []
    assert send(client, url=f"{echo}/", headers="Host: evil.example.com", raw=True).status_code == 403


def test_raw_shows_error_response_body(client, echo):
    # Même un 404 (ou un 400 http.sys) doit remonter comme une réponse lisible, pas un « failed ».
    resp = send(client, url=f"{echo}/missing", raw=True).json()["response"]
    assert resp["status"] == 404 and not resp["error"] and "missing" in resp["body"]


def test_raw_network_error_reported(client):
    resp = send(client, url="http://127.0.0.1:1/", raw=True).json()["response"]
    assert resp["status"] == 0 and resp["error"]


def test_raw_gzip_decoded(client, echo):
    resp = send(client, url=f"{echo}/gz", raw=True).json()["response"]
    assert resp["body"] == "compressed hello"


def test_segment_warnings():
    assert repeater.segment_warnings("/a/b") == []
    long = "/" + "A" * (repeater.HTTP_SYS_SEGMENT_LIMIT + 1)
    warns = repeater.segment_warnings(long)
    assert len(warns) == 1 and "400" in warns[0]
    # La longueur mesurée est celle DÉCODÉE : %41 = 1 caractère « A ».
    assert repeater.segment_warnings("/" + "%41" * 100) == []
    assert len(repeater.segment_warnings("/" + "%41" * (repeater.HTTP_SYS_SEGMENT_LIMIT + 1))) == 1


def test_raw_send_warns_on_long_segment(client, echo):
    resp = send(client, url=f"{echo}/{'A' * 300}", raw=True).json()["response"]
    assert resp["warnings"] and "400" in resp["warnings"][0]


def test_split_target_keeps_bytes():
    assert repeater.split_target("http://box.htb/a\\b?x=1?y") == ("box.htb", 80, "http", "/a\\b?x=1?y", "box.htb")
    assert repeater.split_target("https://box.htb:8443")[:4] == ("box.htb", 8443, "https", "/")
    for bad in ("ftp://x/", "nope", "http:///"):
        with pytest.raises(ValueError):
            repeater.split_target(bad)


# ── Exec via en-tête (RCE path-based) ─────────────────────────────────────────

def test_exec_via_header_builds_raw_prefill(client):
    r = client.post("/api/workspaces/box/repeater/exec-via-header", headers=H,
                    json={"url": "http://box.htb/x.aspx", "header": "X-C", "payload": "whoami", "path": "/trigger.aspx"})
    assert r.status_code == 200, r.text
    p = r.json()
    assert p == {"method": "GET", "url": "http://box.htb/trigger.aspx",
                 "headers": "X-C: whoami", "body": "", "raw": True, "insecure": True}


def test_exec_via_header_rejects_bad_input(client):
    assert client.post("/api/workspaces/box/repeater/exec-via-header", headers=H,
                       json={"url": "http://box.htb/", "header": "bad header", "payload": "x"}).status_code == 400
    assert client.post("/api/workspaces/box/repeater/exec-via-header", headers=H,
                       json={"url": "http://box.htb/", "header": "X-C", "payload": "a\nb"}).status_code == 400


def test_raw_entry_as_text_keeps_exact_path():
    entry = {"id": "x", "ts": 0,
             "request": {"method": "GET", "url": "http://box.htb/a\\b?p=1?q=2", "headers": "X-C: whoami", "body": "", "raw": True},
             "response": {"status": 400, "reason": "Bad Request", "headers": [], "body": "Invalid URL", "size": 11, "elapsed_ms": 2}}
    text = repeater.as_text(entry)
    assert "GET /a\\b?p=1?q=2 HTTP/1.1" in text and "Host: box.htb" in text and "HTTP/1.1 400" in text


# ── Historique ────────────────────────────────────────────────────────────────

def test_history_replay_note_delete(client, echo):
    first = send(client, method="PUT", url=f"{echo}/item/1", body="v=1").json()
    send(client, url=f"{echo}/item/2")
    items = client.get("/api/workspaces/box/repeater", headers=H).json()["items"]
    assert [i["url"] for i in items] == [f"{echo}/item/2", f"{echo}/item/1"]     # plus récentes d'abord
    assert "body" not in items[0]
    full = client.get(f"/api/workspaces/box/repeater/{first['id']}", headers=H).json()
    assert full["request"]["body"] == "v=1" and full["request"]["method"] == "PUT"
    # Rejouer = renvoyer la requête gardée, éventuellement modifiée
    q = full["request"]
    again = send(client, method=q["method"], url=q["url"], headers=q["headers"], body="v=2").json()
    assert Echo.log[-1]["body"] == "v=2" and again["id"] != first["id"]
    assert client.patch(f"/api/workspaces/box/repeater/{first['id']}", headers=H, json={"note": "IDOR ?"}).status_code == 200
    items = client.get("/api/workspaces/box/repeater", headers=H).json()["items"]
    assert next(i for i in items if i["id"] == first["id"])["note"] == "IDOR ?"
    assert client.delete(f"/api/workspaces/box/repeater/{first['id']}", headers=H).status_code == 200
    assert client.get(f"/api/workspaces/box/repeater/{first['id']}", headers=H).status_code == 404
    assert client.delete("/api/workspaces/box/repeater", headers=H).json()["removed"] == 2
    assert client.get("/api/workspaces/box/repeater", headers=H).json()["items"] == []


def test_history_capped_and_bodies_shortened(client, monkeypatch):
    ws = Workspace("box")
    monkeypatch.setattr(repeater, "MAX_HISTORY", 3)
    for i in range(5):
        repeater.add_history(ws, {"id": f"e{i}", "ts": i, "request": {"method": "GET", "url": "http://box.htb/", "headers": "", "body": ""},
                                  "response": {"status": 200, "size": 1, "body": "x" * (repeater.KEEP_BODY + 10), "headers": []}})
    items = repeater.load_history(ws)
    assert [e["id"] for e in items] == ["e4", "e3", "e2"]
    assert len(items[0]["response"]["body"]) == repeater.KEEP_BODY and items[0]["response"]["truncated"]


def test_history_kept_in_workspace_folder(client, echo):
    send(client, url=f"{echo}/")
    assert (Workspace("box").dir / "repeater.json").exists()


def test_requires_token(client):
    assert client.get("/api/workspaces/box/repeater").status_code in (401, 403)
    assert client.get("/api/workspaces/nope/repeater", headers=H).status_code == 404


# ── Journal de bord ───────────────────────────────────────────────────────────

def test_pin_to_journal(client, echo):
    e = send(client, method="POST", url=f"{echo}/login", headers="Cookie: s=1", body="u=a").json()
    r = client.post(f"/api/workspaces/box/repeater/{e['id']}/pin", headers=H, json={"kind": "vuln", "text": "Injection SQL sur /login"})
    assert r.status_code == 201, r.text
    entry = Workspace("box").load().journal[-1]
    assert entry.kind == "vuln" and entry.text == "Injection SQL sur /login"
    assert "POST /login HTTP/1.1" in entry.detail and "Cookie: s=1" in entry.detail and "HTTP/1.1 200" in entry.detail
    r = client.post(f"/api/workspaces/box/repeater/{e['id']}/pin", headers=H, json={})
    assert r.status_code == 201 and r.json()["text"].startswith("Repeater : POST")
    assert client.post(f"/api/workspaces/box/repeater/{e['id']}/pin", headers=H, json={"kind": "flag"}).status_code == 400


# ── Historique : un fichier par requête ───────────────────────────────────────

def _entry(i, body="x"):
    return {"id": f"{i:010x}", "ts": i, "request": {"method": "GET", "url": f"http://box.htb/{i}", "headers": "", "body": ""},
            "response": {"status": 200, "reason": "OK", "headers": [], "body": body, "size": len(body), "elapsed_ms": 1}}


def test_un_envoi_ne_reecrit_pas_les_reponses_deja_gardees(client):
    """200 réponses de 250 Ko : chaque envoi relisait et réécrivait 50 Mo."""
    ws = Workspace("box")
    for i in range(5):
        repeater.add_history(ws, _entry(i, "A" * 50_000))
    assert (ws.dir / "repeater.json").stat().st_size < 5_000
    assert len(repeater.get_entry(ws, f"{3:010x}")["response"]["body"]) == 50_000


def test_l_ancien_historique_reste_lisible(client):
    ws = Workspace("box")
    old = [{**_entry(2, "deux"), "note": "ma note"}, _entry(1, "un")]
    (ws.dir / "repeater.json").write_text(json.dumps(old), encoding="utf-8")
    items = client.get("/api/workspaces/box/repeater", headers=H).json()["items"]
    assert [(x["url"], x["note"]) for x in items] == [("http://box.htb/2", "ma note"), ("http://box.htb/1", "")]
    repeater.add_history(ws, _entry(3))
    assert [e["ts"] for e in repeater.load_history(ws)] == [3, 2, 1]
    e = client.get(f"/api/workspaces/box/repeater/{2:010x}", headers=H).json()
    assert e["response"]["body"] == "deux" and e["note"] == "ma note"


def test_les_fichiers_partent_avec_leur_entree(client):
    ws = Workspace("box")
    for i in range(repeater.MAX_HISTORY + 5):
        repeater.add_history(ws, _entry(i))
    kept = {p.stem for p in (ws.dir / "repeater").iterdir()}
    assert kept == {e["id"] for e in repeater.load_history(ws)} and len(kept) == repeater.MAX_HISTORY
    assert repeater.set_note(ws, f"{50:010x}", "utile") and repeater.get_entry(ws, f"{50:010x}")["note"] == "utile"
    assert repeater.delete_entry(ws, f"{50:010x}") == 1 and repeater.get_entry(ws, f"{50:010x}") is None
    assert repeater.delete_entry(ws) == repeater.MAX_HISTORY - 1 and not list((ws.dir / "repeater").iterdir())


def test_un_historique_importe_ne_fait_lire_ni_effacer_aucun_autre_fichier(client):
    """Une cible importée (.zip d'un collègue) apporte son repeater.json : ses identifiants ne sont pas des chemins."""
    ws = Workspace("box")
    state = ws.state_file.read_bytes()
    (ws.dir / "repeater.json").write_text(json.dumps([{**_entry(1), "id": "../state"}]), encoding="utf-8")
    assert repeater.get_entry(ws, "../state") is None
    repeater.delete_entry(ws)
    assert ws.state_file.read_bytes() == state


def test_un_en_tete_en_double_est_signale(client, echo):
    """urllib n'en garde qu'un : sans le dire, un test de X-Forwarded-For en double était faussé."""
    r = send(client, url=f"{echo}/", headers="X-Test: 1\nX-Test: 2").json()["response"]
    assert "X-Test" in r["note"] and "brut" in r["note"]
    assert not send(client, url=f"{echo}/", headers="X-Test: 1\nX-Autre: 2").json()["response"]["note"]
    raw = send(client, url=f"{echo}/", headers="X-Test: 1\nX-Test: 2", raw=True).json()
    assert raw["request"]["headers"].count("X-Test") == 2 and not raw["response"]["note"]
