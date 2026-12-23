"""Tests web guidés, quêtes d'énumération et bouton du mode quête."""

import json
import re
import subprocess
import threading
from base64 import b64decode, b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import pytest
from fastapi.testclient import TestClient

from chocoscan import quests, webprobe
from chocoscan.parsers.bounty import parse_webprobe
from chocoscan.server import create_app
from chocoscan.webtools import opener
from chocoscan.workspace import Cred, Finding, Service, State

H = {"X-Token": "t"}


class Vuln(BaseHTTPRequestHandler):
    """Faux serveur : il simule les réactions, sans rien exécuter ni lire de vrai fichier."""

    def log_message(self, *args):
        pass

    def reply(self, text):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(text.encode())

    def answer(self, path, q):
        value = next(iter(q.values()), "")
        if path == "/lfi" and "etc/passwd" in value:
            return self.reply("root:x:0:0:root:/root:/bin/bash")
        if path == "/php" and value.startswith("php://filter"):
            return self.reply(b64encode(b"<?php include $_GET['page']; // ................ ?>").decode())
        if path == "/ssti":
            return self.reply(re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m[1]) * int(m[2])), value))
        if path == "/ping":
            m = re.search(r";echo chc\$\(\((\d+)\*(\d+)\)\)$", value)
            return self.reply(f"chc{int(m[1]) * int(m[2])}" if m else "pong")
        if path == "/ifs":                                    # filtre qui bloque les espaces
            if " " in value:
                return self.reply("filtré")
            m = re.search(r";echo\$\{IFS\}chc\$\(\((\d+)\*(\d+)\)\)$", value)
            return self.reply(f"chc{int(m[1]) * int(m[2])}" if m else "pong")
        if path == "/pyeval":                                 # eval() direct, pas de shell
            try:
                return self.reply(str(eval(value, {"__builtins__": {}})))
            except Exception:                                 # noqa: BLE001
                return self.reply("error")
        if path == "/xxe":                                    # simule un parseur XML vulnérable
            try:
                xml = b64decode(value + "=" * (-len(value) % 4)).decode("utf-8", "replace")
            except Exception:                                 # noqa: BLE001
                return self.reply("bad xml")
            m = re.search(r'SYSTEM "file://(.*?)"', xml)
            if m and m.group(1).endswith("passwd"):
                xml = re.sub(r"&\w+;", "root:x:0:0:root:/root:/bin/bash", xml)
            return self.reply(xml)
        self.reply("you said " + value)                      # reflet simple : ne doit rien déclencher

    def do_GET(self):
        u = urlsplit(self.path)
        self.answer(u.path, dict(parse_qsl(u.query)))

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"])).decode()
        self.answer(urlsplit(self.path).path, dict(parse_qsl(raw)))


@pytest.fixture(scope="module")
def base():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Vuln)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def run(url, data="", tests=webprobe.TESTS):
    state = State(name="x", target="127.0.0.1", scope=["127.0.0.1"])
    (target,) = webprobe.probe_targets(state, [], 10, url, data)
    return webprobe.Prober(opener(state=state)).run(target, tests)


@pytest.mark.parametrize("path,test", [("/lfi?page=about", "lfi"), ("/php?page=about", "lfi"),
                                       ("/ssti?name=bob", "ssti"), ("/ping?ip=1.1.1.1", "cmd"),
                                       ("/ifs?ip=1.1.1.1", "cmd"), ("/pyeval?x=1", "pyeval")])
def test_chaque_faille_est_reperee(base, path, test):
    assert [h["test"] for h in run(base + path)] == [test]


def test_injection_de_commande_passe_par_ifs_si_lespace_est_filtre(base):
    """Un WAF qui bloque juste le caractère espace ne bloque pas ${IFS} : la quête reste trouvée."""
    (hit,) = run(base + "/ifs?ip=1.1.1.1", tests=("cmd",))
    assert "${IFS}" in hit["payload"] and " " not in hit["payload"].split(";", 1)[-1]


def test_un_simple_reflet_ne_declenche_rien(base):
    assert run(base + "/safe?q=hello") == []


def test_post(base):
    (hit,) = run(base + "/ping", data="ip=1.1.1.1")
    assert hit["method"] == "POST" and hit["data"].startswith("ip=") and hit["url"] == base + "/ping"


def test_xxe_via_a_base64_encoded_xml_body(base):
    from urllib.parse import urlencode
    original = b64encode(b"<bugreport><title>Bob</title></bugreport>").decode()
    (hit,) = run(base + "/xxe", data=urlencode({"data": original}), tests=("xxe",))
    assert hit["test"] == "xxe" and "root:x:0:0" in hit["evidence"]
    assert b64decode(hit["payload"] + "=" * (-len(hit["payload"]) % 4)).startswith(b"<?xml")


def test_xxe_is_not_tried_on_a_plain_non_xml_parameter(base):
    assert run(base + "/xxe", data="data=hello", tests=("xxe",)) == []


def test_les_cibles_restent_dans_le_scope():
    state = State(name="x", target="10.10.10.3", scope=["10.10.10.3"], findings=[
        Finding("urls", "a", url="http://10.10.10.3/a.php?page=1"),
        Finding("urls", "b", url="http://ailleurs.com/a.php?page=1"),
        Finding("urls", "c", url="http://10.10.10.3/app.js?v=3"),
        Finding("arjun", "Paramètres : id, debug", url="http://10.10.10.3/api")])
    got = [(t.name, urlsplit(t.url).path) for t in webprobe.probe_targets(state, [], 10)]
    assert got == [("page", "/a.php"), ("id", "/api"), ("debug", "/api")]


def test_la_commande_et_le_parseur(base, tmp_path):
    state = State(name="x", target="127.0.0.1", scope=["127.0.0.1"])
    out = tmp_path / "job.json"
    out.write_text(json.dumps(run(base + "/ping", data="ip=1")[0]) + "\n")
    (f,) = parse_webprobe(tmp_path / "job", "", state).findings
    assert f.source == "verif" and f.severity == "high" and f.request["method"] == "POST"
    assert f.request["body"].startswith("ip=")


# ── Quêtes d'énumération ──────────────────────────────────────────────────────

def box():
    return State(name="x", target="10.10.10.3", scope=["10.10.10.3"], urls=["http://10.10.10.3"],
                 services=[Service("10.10.10.3", 80, name="http"), Service("10.10.10.3", 445)],
                 findings=[Finding("ffuf", "200 /.git/HEAD", url="http://10.10.10.3/.git/HEAD", status=200),
                           Finding("ffuf", "200 /login.php", url="http://10.10.10.3/login.php", status=200),
                           Finding("urls", "p", url="http://10.10.10.3/i.php?page=a")],
                 creds=[Cred(id="1", user="bob", secret="pw")])


def enum(state):
    return [q for q in quests.build(state)["quests"] if q["cat"] == "enum"]


def test_quetes_selon_ce_que_l_enumeration_montre():
    got = enum(box())
    assert {q["tool"] for q in got} >= {"git-dumper", "web-probe", "smb-grab"}
    assert any(q["goto"] == "creds" for q in got)
    assert any(q["request"] and q["request"]["url"].endswith("/login.php") for q in got)
    assert all(q["why"] for q in got)


def test_rien_sur_une_cible_vierge_ni_apres_le_shell():
    assert enum(State(name="x", target="10.10.10.3")) == []
    state = box()
    assert not [q for q in quests.build(state, [{"connected": True}])["quests"] if q["cat"] == "enum"]


def test_reaction_devient_une_quete_prioritaire():
    state = box()
    state.findings.append(Finding("verif", "Injection de commandes probable : « ip »", url="http://10.10.10.3/p",
                                  request={"test": "cmd", "method": "POST", "url": "http://10.10.10.3/p",
                                           "body": "ip=1", "headers": ""}))
    first = enum(state)[0]
    assert first["severity"] == "high" and first["request"]["body"] == "ip=1"


def test_bouton_mode_quete_et_identifiants_avec_slash():
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.3"})
        assert c.get("/api/workspaces/box", headers=H).json()["quests_on"] is True
        assert c.patch("/api/workspaces/box", headers=H, json={"quests_on": False}).status_code == 200
        assert c.get("/api/workspaces/box", headers=H).json()["quests_on"] is False
        # Un identifiant de quête avec « / » (fichier modifiable) se coche et se masque
        r = c.post("/api/workspaces/box/quests/side%3Awrite%3A%2Fetc%2Fpasswd", headers=H, json={"done": True})
        assert r.status_code == 200, r.text
        assert c.delete("/api/workspaces/box/quests/side%3Awrite%3A%2Fetc%2Fpasswd", headers=H).status_code == 200
