"""Entrées bizarres : l'API répond 4xx ou 502 avec un message clair, jamais 500."""

import http.server
import json
import threading

import pytest
from fastapi.testclient import TestClient

from chocoscan import ai, scopeimport
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

H = {"X-Token": "t"}


def client():
    return TestClient(create_app("t"), raise_server_exceptions=False)


def test_scope_parse_huge_csv_field():
    # Un champ de plus de 128 Ko faisait planter le lecteur CSV (_csv.Error)
    text = "identifier,asset_type\n" + "a" * 300_000
    assert scopeimport.parse_h1_csv(text) is None
    with client() as c:
        r = c.post("/api/scope/parse", headers=H, json={"text": "x" * 300_000})
        assert r.status_code == 200, r.text


def test_job_log_bad_ids_are_404():
    Workspace("box").create("10.10.11.5")
    with client() as c:
        for job_id in ["a" * 3000, "..", "%2e%2e", "a b", "x;id"]:
            r = c.get(f"/api/workspaces/box/jobs/{job_id}/log", headers=H)
            assert r.status_code == 404, (job_id, r.status_code)


@pytest.mark.parametrize("url", ["http://[::1", "http://127.0.0.1:abc/v1", "http://:80/v1"])
def test_ai_rejects_unusable_local_url(url):
    with client() as c:
        r = c.put("/api/ai", headers=H, json={"provider": "local", "base_url": url})
        assert r.status_code == 400, r.text


def test_ai_bad_saved_url_gives_502_not_500():
    # Une adresse enregistrée avant le correctif ne doit pas faire planter le test de connexion
    ai.save_config("local")
    cfg = ai.load_config()
    cfg["base_url"] = "http://[::1"
    ai._write(cfg)
    with client() as c:
        r = c.post("/api/ai/test", headers=H)
        assert r.status_code == 502 and "adresse invalide" in r.json()["detail"]


class Odd(http.server.BaseHTTPRequestHandler):
    reply = None
    status = 200

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        data = json.dumps(Odd.reply).encode()
        self.send_response(Odd.status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


@pytest.fixture
def odd_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Odd)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/v1"
    srv.shutdown()
    Odd.status = 200


@pytest.mark.parametrize("status,reply", [
    (200, []), (200, "texte"), (200, {"choices": ["pas un objet"]}),
    (200, {"choices": [{"message": {"content": ["liste"]}}]}), (500, ["erreur"]),
])
def test_ai_odd_local_server_replies(odd_server, status, reply):
    Odd.status, Odd.reply = status, reply
    ai.save_config("local", base_url=odd_server)
    with client() as c:
        r = c.post("/api/ai/test", headers=H)
        assert r.status_code == 502, r.text


def test_ai_local_content_parts(odd_server):
    Odd.reply = {"choices": [{"message": {"content": [{"type": "text", "text": "OK, "}, {"type": "text", "text": "connecté"}]}}]}
    ai.save_config("local", base_url=odd_server)
    with client() as c:
        r = c.post("/api/ai/test", headers=H)
        assert r.status_code == 200 and r.json()["text"] == "OK, connecté"


def test_ai_test_without_provider_is_400():
    # Aucune IA choisie : c'est un réglage manquant, pas une panne du fournisseur
    with client() as c:
        r = c.post("/api/ai/test", headers=H)
        assert r.status_code == 400 and "réglages" in r.json()["detail"]
