"""Mode IA : réglages et clé API, masquage des secrets, aperçu, appels aux fournisseurs (simulés)."""

import http.server
import json
import os
import stat
import threading
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from chocoscan import ai
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Finding, Workspace

H = {"X-Token": "t"}
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXZhbGV1cg"


@pytest.fixture(autouse=True)
def no_env_keys(monkeypatch):
    for p in ai.PROVIDERS.values():
        for name in p["env"]:
            monkeypatch.delenv(name, raising=False)


def make_ws(ai_mode=True, mode="bounty"):
    ws = Workspace("cible")
    ws.create("shop.example.com", mode=mode, header="X-Bug-Bounty: chercheur-mathys")

    def apply(st):
        st.ai_mode = ai_mode
        st.creds.append(Cred(id="c1", user="admin", secret="Sup3rS3cret!", kind="mot de passe", service="ssh"))
        st.accounts = {"a_headers": "Cookie: session=alice-7f3a9b", "a_marker": "alice@x.io",
                       "b_headers": "Authorization: Bearer bobtoken-91c2ff", "b_marker": ""}
        st.findings.append(Finding(source="js", title="Clé AWS possible dans app.js",
                                   detail=f"AKIAABCDEFGHIJKLMNOP et jwt {JWT}", url="https://shop.example.com/app.js"))
    ws.update(apply)
    return ws


# ── Réglages ──────────────────────────────────────────────────────────────────

def test_key_saved_private_and_never_returned():
    pub = ai.save_config("gemini", key="AIzaTESTkey-1234567890abcdefghijklmnop")
    assert pub["ready"] and pub["provider"] == "gemini" and pub["model"] == "gemini-3.8-flash"
    assert pub["providers"]["gemini"]["key_hint"] == "…mnop"
    assert "AIzaTEST" not in json.dumps(pub)
    if os.name != "nt":   # Windows : pas de droits POSIX, le dossier perso n'est lisible que par toi
        mode = stat.S_IMODE(os.stat(ai.config_file()).st_mode)
        assert mode == 0o600
    # Changer de modèle sans renvoyer la clé la garde
    ai.save_config("gemini", model="gemini-4-argon")
    assert ai.load_config()["keys"]["gemini"].startswith("AIzaTEST")
    pub = ai.save_config("gemini", clear_key=True)
    assert not pub["ready"] and not pub["providers"]["gemini"]["key_set"]


def test_env_key_fallback(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-envkey-abcdefghijklmnopqrstuvwxyz")
    ai.save_config("deepseek")
    pub = ai.public_config()
    assert pub["ready"] and pub["providers"]["deepseek"]["key_from_env"]


@pytest.mark.parametrize("kw", [{"provider": "openai"}, {"provider": "gemini", "model": "a b"},
                                {"provider": "local", "base_url": "file:///etc/passwd"},
                                {"provider": "claude", "key": "court"}])
def test_bad_settings_refused(kw):
    with pytest.raises(ValueError):
        ai.save_config(**kw)


# ── Masquage ──────────────────────────────────────────────────────────────────

def test_redact_known_and_generic_secrets():
    text = ("Authorization: Bearer abcdefgh12345 cookie=xyz98765 password=hunter22 "
            f"{JWT} AKIAABCDEFGHIJKLMNOP sk-ant-api03-abcdefghijklmnopqrstuvwxyz "
            "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0 "
            "$krb5asrep$23$bob@CORP:abcdef0123456789 mon-secret-perso")
    out, n = ai.redact(text, ["mon-secret-perso"])
    for s in ("abcdefgh12345", "xyz98765", "hunter22", JWT, "AKIAABCDEFGHIJKLMNOP", "sk-ant-api03",
              "31d6cfe0d16ae931", "krb5asrep$23$bob", "mon-secret-perso"):
        assert s not in out
    assert "Authorization: Bearer [MASQUÉ]" in out and n >= 9


# Ce que ChocoScan sait déjà reconnaître dans un fichier de la cible ne doit pas partir chez un fournisseur d'IA
@pytest.mark.parametrize("text, secret", [
    ("cle = sk_" + "live_" + "a1B2" * 6, "a1B2a1B2"),
    ("glpat-" + "abcdEFGH12345678xyzw", "abcdEFGH1234"),
    ("//registry.npmjs.org/:_authToken=npm_" + "a1B2c3D4" * 4 + "zzzz", "a1B2c3D4"),
    ("HUGGING=hf_" + "aB3d" * 8 + "xy", "aB3daB3d"),
    ("DefaultEndpointsProtocol=https;AccountName=box;AccountKey=" + "QUJD" * 20 + "==;EndpointSuffix=x", "QUJDQUJD"),
    ("DATABASE_URL=postgres://app:Sup3r%40S3cret@10.0.0.2/db", "Sup3r%40S3cret"),
    ("DB_PASSWORD=hunter22", "hunter22"),
    ("define('DB_PASSWORD', 'S3cr3tWP!');", "S3cr3tWP!"),
    ("app.secret_key = 'un-secret-flask'", "un-secret-flask"),
    ("aws_secret_access_key = " + "wJalrXUt" * 5, "wJalrXUt"),
    ("sshpass -p 'Zorro123' ssh bob@box.htb", "Zorro123"),
    ("Mot de passe : Chocolat2024!", "Chocolat2024!"),
])
def test_redact_masks_what_the_scanner_recognizes(text, secret):
    out, n = ai.redact(f"Sortie du job :\n{text}\nfin")
    assert secret not in out and n >= 1
    assert "Sortie du job" in out and "fin" in out


def test_redact_keeps_the_host_of_a_uri_and_ordinary_words():
    out, _ = ai.redact("mysql://root:admin@db.box.htb/app\nPages : /administrator, /admin.php")
    assert "@db.box.htb/app" in out and "/administrator" in out and "root:admin@" not in out


def test_redact_goes_past_the_scanner_limit():
    text = "\n".join(f"SRV{i}_PASSWORD=Secret{i}xyz" for i in range(1200))
    out, _ = ai.redact(text)
    assert "xyz" not in out



def test_preview_sends_nothing_and_hides_secrets():
    make_ws()
    with TestClient(create_app("t")) as c:
        r = c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "next"})
        assert r.status_code == 200
        p = r.json()
        assert "prompt" in p and "text" not in p and p["masked"] >= 1
        for s in ("Sup3rS3cret!", "alice-7f3a9b", "bobtoken-91c2ff", "chercheur-mathys", "AKIAABCDEFGHIJKLMNOP", JWT):
            assert s not in p["prompt"]
        assert "bug bounty" in p["prompt"] and "shop.example.com" in p["prompt"]
        r = c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "report", "source": "js",
                                                             "title": "Clé AWS possible dans app.js",
                                                             "url": "https://shop.example.com/app.js"})
        assert "Brouillon" in r.json()["prompt"] and "chercheur-mathys" not in r.json()["prompt"]
        assert not Workspace("cible").load().ai_notes


def test_ai_mode_must_be_on_and_toggled_by_patch():
    make_ws(ai_mode=False, mode="ctf")
    with TestClient(create_app("t")) as c:
        assert c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "next"}).status_code == 400
        assert c.patch("/api/workspaces/cible", headers=H, json={"ai_mode": True}).json()["ai_mode"] is True
        assert c.get("/api/workspaces/cible", headers=H).json()["mode"] == "ctf"     # le mode reste le même
        assert c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "next"}).status_code == 200
        assert c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "question"}).status_code == 400
        assert c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "job", "job": "x"}).status_code == 404
        r = c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "next", "send": True})
        assert r.status_code == 400 and "réglages" in r.json()["detail"]


# ── Fournisseurs simulés ──────────────────────────────────────────────────────

class Fake(http.server.BaseHTTPRequestHandler):
    seen: list = []
    reply: dict = {}

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Fake.seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
        data = json.dumps(Fake.reply).encode()
        self.send_response(Fake.status if hasattr(Fake, "status") else 200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


@pytest.fixture
def fake_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    Fake.seen = []
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    if hasattr(Fake, "status"):
        del Fake.status


def test_gemini_call_and_note_saved(fake_server, monkeypatch):
    monkeypatch.setattr(ai, "GEMINI_URL", fake_server + "/v1beta")
    Fake.reply = {"candidates": [{"content": {"parts": [{"text": "réflexion", "thought": True},
                                                        {"text": "1. Vérifie la clé avec aws sts"}]},
                                  "finishReason": "STOP"}]}
    ai.save_config("gemini", key="AIzaTESTkey-1234567890abcdefghijklmnop")
    make_ws()
    with TestClient(create_app("t")) as c:
        r = c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "finding", "source": "js", "send": True,
                                                             "title": "Clé AWS possible dans app.js",
                                                             "url": "https://shop.example.com/app.js"})
        assert r.status_code == 200, r.text
        note = r.json()
        assert note["text"] == "1. Vérifie la clé avec aws sts" and note["model"] == "gemini-3.8-flash"
        path, headers, body = Fake.seen[0]
        assert path == "/v1beta/models/gemini-3.8-flash:generateContent"
        assert headers["x-goog-api-key"].startswith("AIzaTEST")
        assert "AKIAABCDEFGHIJKLMNOP" not in json.dumps(body)
        st = Workspace("cible").load()
        assert st.ai_notes[0]["id"] == note["id"]
        assert c.delete(f"/api/workspaces/cible/ai/notes/{note['id']}", headers=H).json()["ok"]
        assert not Workspace("cible").load().ai_notes


def test_deepseek_and_local_openai_format(fake_server, monkeypatch):
    monkeypatch.setattr(ai, "DEEPSEEK_URL", fake_server)
    Fake.reply = {"choices": [{"message": {"content": "Lance ffuf"}, "finish_reason": "stop"}]}
    ai.save_config("deepseek", key="sk-deepseek-abcdefghijklmnopqrstuv")
    out = ai.ask(ai.load_config(), "question")
    assert out["text"] == "Lance ffuf" and out["model"] == "deepseek-flash"
    path, headers, body = Fake.seen[-1]
    assert path == "/chat/completions" and headers["authorization"] == "Bearer sk-deepseek-abcdefghijklmnopqrstuv"
    assert body["messages"][0]["role"] == "system"
    ai.save_config("local", model="qwen3:8b", base_url=fake_server + "/v1")
    out = ai.ask(ai.load_config(), "question")
    path, headers, body = Fake.seen[-1]
    assert path == "/v1/chat/completions" and "authorization" not in headers and body["model"] == "qwen3:8b"


def test_provider_errors_are_readable(fake_server, monkeypatch):
    monkeypatch.setattr(ai, "DEEPSEEK_URL", fake_server)
    Fake.status, Fake.reply = 401, {"error": {"message": "Authentication Fails"}}
    ai.save_config("deepseek", key="sk-deepseek-abcdefghijklmnopqrstuv")
    with pytest.raises(ai.AIError, match="clé API refusée"):
        ai.ask(ai.load_config(), "x")
    ai.save_config("local", base_url="http://127.0.0.1:9/v1")
    with pytest.raises(ai.AIError, match="Impossible de joindre"):
        ai.ask(ai.load_config(), "x")


class FakeAnthropic:
    calls = []
    stop = "end_turn"

    def __init__(self, **kw):
        self.kw = kw
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))
        self.messages = SimpleNamespace(create=self._create)

    def _create(self, **params):
        FakeAnthropic.calls.append((self.kw, params))
        return SimpleNamespace(stop_reason=FakeAnthropic.stop, model=params["model"],
                               content=[SimpleNamespace(type="thinking", thinking=""),
                                        SimpleNamespace(type="text", text="Piste IDOR sur /orders")])


def test_claude_uses_sdk_with_fallbacks_and_handles_refusal(monkeypatch):
    import anthropic
    monkeypatch.setattr(anthropic, "Anthropic", FakeAnthropic)
    FakeAnthropic.calls, FakeAnthropic.stop = [], "end_turn"
    ai.save_config("claude", key="sk-ant-api03-test-abcdefghijklmnop")
    out = ai.ask(ai.load_config(), "x")
    assert out["text"] == "Piste IDOR sur /orders" and out["model"] == "claude-opus-5-5"
    kw, params = FakeAnthropic.calls[-1]
    assert kw["api_key"] == "sk-ant-api03-test-abcdefghijklmnop"
    assert params["fallbacks"] == "default" and params["betas"] == ["server-side-fallback-2026-07-01"]
    for model in ai.PROVIDERS["claude"]["models"]:             # repli serveur pour chaque modèle proposé, sauf Haiku
        ai.save_config("claude", model=model)
        ai.ask(ai.load_config(), "x")
        assert ("fallbacks" in FakeAnthropic.calls[-1][1]) == ("haiku" not in model), model
    FakeAnthropic.stop = "refusal"
    with pytest.raises(ai.AIError, match="refusé"):
        ai.ask(ai.load_config(), "x")


def test_job_explanation_uses_log_tail(monkeypatch):
    ws = make_ws(mode="ctf")
    (ws.jobs_dir / "j1.job.json").write_text(json.dumps({"id": "j1", "tool": "nmap", "tool_name": "nmap",
                                                         "command": "nmap -sV 10.0.0.1", "status": "done"}))
    (ws.jobs_dir / "j1.log").write_text("\x1b[32m22/tcp open ssh\x1b[0m\npassword=Sup3rS3cret!\n")
    with TestClient(create_app("t")) as c:
        p = c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "job", "job": "j1"}).json()
    assert "22/tcp open ssh" in p["prompt"] and "\x1b" not in p["prompt"] and "Sup3rS3cret" not in p["prompt"]
    assert p["title"] == "Explication : nmap"


def test_context_puts_high_impact_findings_first():
    from chocoscan.workspace import State
    st = State(name="x", target="t.example", mode="bounty")
    st.findings = [Finding(source="httpx", title=f"200 https://h{i}.t.example") for i in range(60)]
    st.findings.append(Finding(source="ab", title="IDOR GET /orders?id=2", severity="high"))
    ctx = ai.context(st)
    assert "les 40 plus importants" in ctx
    assert ctx.index("IDOR GET /orders") < ctx.index("200 https://h0")


# ── Objectif, pas à pas guidé, tri d'une sortie ───────────────────────────────

LINPEAS = """\x1b[1;31m╔══════════╣ SUID - Check easy privesc\x1b[0m
-rwsr-xr-x 1 root root 1.2M /usr/bin/find
╔══════════╣ Sudo version
Sudo version 1.8.31
DB_PASSWORD=Sup3rS3cret!
"""


def test_objective_resets_steps_and_reaches_prompt():
    make_ws(mode="ctf")
    with TestClient(create_app("t")) as c:
        assert c.patch("/api/workspaces/cible", headers=H, json={"ai_objective": "x" * 301}).status_code == 400
        st = c.patch("/api/workspaces/cible", headers=H, json={"ai_objective": "  obtenir un shell  "}).json()
        assert st["ai_objective"] == "obtenir un shell"
        p = c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "next"}).json()["prompt"]
        assert "Objectif fixé : obtenir un shell" in p and "Objectif : obtenir un shell." in p
    ws = Workspace("cible")
    ws.update(lambda st: st.ai_steps.append({"n": 1, "id": "a", "ts": 1.0, "text": "## Étape 1 : nmap", "outcome": ""}))
    with TestClient(create_app("t")) as c:
        c.patch("/api/workspaces/cible", headers=H, json={"ai_objective": "obtenir un shell"})   # même objectif
        assert len(Workspace("cible").load().ai_steps) == 1
        c.patch("/api/workspaces/cible", headers=H, json={"ai_objective": "passer root"})
        assert Workspace("cible").load().ai_steps == []


def test_triage_pasted_linpeas_masks_secrets():
    make_ws(mode="ctf")
    with TestClient(create_app("t")) as c:
        assert c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "triage"}).status_code == 400
        p = c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "triage", "text": LINPEAS}).json()
    assert "/usr/bin/find" in p["prompt"] and "GTFOBins" in p["prompt"] and "passer root" in p["prompt"]
    assert "Sup3rS3cret" not in p["prompt"] and "\x1b" not in p["prompt"]
    assert p["title"] == "Pistes : sortie collée"


def test_guided_steps_loop(fake_server, monkeypatch):
    monkeypatch.setattr(ai, "DEEPSEEK_URL", fake_server)
    ai.save_config("deepseek", key="sk-deepseek-abcdefghijklmnopqrstuv")
    ws = make_ws(mode="ctf")
    (ws.jobs_dir / "20261211-100000-nmap-aaaa.job.json").write_text(json.dumps(
        {"id": "20261211-100000-nmap-aaaa", "tool": "nmap", "tool_name": "nmap", "command": "nmap -sV t",
         "status": "done", "started": 10.0}))
    (ws.jobs_dir / "20261211-100000-nmap-aaaa.log").write_text("80/tcp open http Apache 2.4.49\n")
    with TestClient(create_app("t")) as c:
        c.patch("/api/workspaces/cible", headers=H, json={"ai_objective": "obtenir un shell"})
        Fake.reply = {"choices": [{"message": {"content": "## Étape 1 : vérifier CVE-2021-41773"}, "finish_reason": "stop"}]}
        r = c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "step", "send": True})
        assert r.status_code == 200, r.text
        sent = Fake.seen[-1][2]["messages"][1]["content"]
        assert "## Étape 1 :" in sent and "Apache 2.4.49" in sent and "Étapes déjà faites" not in sent
        st = Workspace("cible").load()
        assert [s["n"] for s in st.ai_steps] == [1] and st.ai_steps[0]["outcome"] == ""
        # Résultat noté avec la demande suivante : il part dans le prompt et reste sur l'étape 1
        Fake.reply = {"choices": [{"message": {"content": "## Étape 2 : reverse shell"}, "finish_reason": "stop"}]}
        p = c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "step", "outcome": "curl renvoie /etc/passwd"}).json()
        assert "Résultat noté : curl renvoie /etc/passwd" in p["prompt"] and "## Étape 2 :" in p["prompt"]
        assert "Apache 2.4.49" not in p["prompt"]           # job plus ancien que l'étape 1
        assert Workspace("cible").load().ai_steps[0]["outcome"] == ""   # l'aperçu n'enregistre rien
        c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "step", "outcome": "curl renvoie /etc/passwd", "send": True})
        st = Workspace("cible").load()
        assert [s["n"] for s in st.ai_steps] == [1, 2] and st.ai_steps[0]["outcome"] == "curl renvoie /etc/passwd"
        steps = c.patch("/api/workspaces/cible/ai/steps/last", headers=H, json={"outcome": "shell www-data"}).json()
        assert steps[-1]["outcome"] == "shell www-data"
        assert c.delete("/api/workspaces/cible/ai/steps", headers=H).json()["ok"]
        assert c.patch("/api/workspaces/cible/ai/steps/last", headers=H, json={"outcome": "x"}).status_code == 404


# ── Capture d'écran (mode vision) ─────────────────────────────────────────────

PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="


def test_image_preview_sends_no_image_and_validates(monkeypatch):
    make_ws(mode="ctf")
    ai.save_config("gemini", key="AIzaTESTkey-1234567890abcdefghijklmnop")
    with TestClient(create_app("t")) as c:
        p = c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "image", "question": "Quels tests ?"}).json()
        assert p["title"] == "Capture : Quels tests ?" and "capture d'écran" in p["prompt"] and "image" not in p
        post = lambda **kw: c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "image", "send": True, **kw})
        assert post(image=PNG, media_type="image/bmp").status_code == 400          # type refusé
        assert post(media_type="image/png").status_code == 400                     # pas d'image
        assert post(image="pas du base64 !!", media_type="image/png").status_code == 400
        monkeypatch.setattr(ai, "MAX_IMAGE_BYTES", 10)
        r = post(image=PNG, media_type="image/png")
        assert r.status_code == 400 and "lourde" in r.json()["detail"]


def test_image_reaches_gemini_and_openai_format(fake_server, monkeypatch):
    monkeypatch.setattr(ai, "GEMINI_URL", fake_server + "/v1beta")
    monkeypatch.setattr(ai, "DEEPSEEK_URL", fake_server)
    Fake.reply = {"candidates": [{"content": {"parts": [{"text": "Formulaire de connexion : tester une injection SQL"}]}}]}
    ai.save_config("gemini", key="AIzaTESTkey-1234567890abcdefghijklmnop")
    make_ws(mode="ctf")
    with TestClient(create_app("t")) as c:
        r = c.post("/api/workspaces/cible/ai", headers=H, json={"kind": "image", "send": True, "image": PNG,
                                                             "media_type": "image/png", "question": "login"})
        assert r.status_code == 200, r.text
        parts = Fake.seen[-1][2]["contents"][0]["parts"]
        assert parts[0] == {"inline_data": {"mime_type": "image/png", "data": PNG}} and "text" in parts[1]
        note = r.json()
        assert note["kind"] == "image" and "image" not in json.dumps(Workspace("cible").load().ai_notes[0]["ref"])
    # Format OpenAI (DeepSeek, Ollama…) : image_url avec une URL data:
    Fake.reply = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}
    ai.save_config("deepseek", key="sk-deepseek-abcdefghijklmnopqrstuv")
    ai.ask(ai.load_config(), "x", image=("image/png", PNG))
    content = Fake.seen[-1][2]["messages"][1]["content"]
    assert content[0]["type"] == "text" and content[1]["image_url"]["url"] == f"data:image/png;base64,{PNG}"


def test_image_reaches_claude_before_text(monkeypatch):
    import anthropic
    monkeypatch.setattr(anthropic, "Anthropic", FakeAnthropic)
    FakeAnthropic.calls, FakeAnthropic.stop = [], "end_turn"
    ai.save_config("claude", key="sk-ant-api03-test-abcdefghijklmnop")
    ai.ask(ai.load_config(), "x", image=("image/jpeg", PNG))
    content = FakeAnthropic.calls[-1][1]["messages"][0]["content"]
    assert content[0] == {"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": PNG}}
    assert content[1] == {"type": "text", "text": "x"}
    ai.ask(ai.load_config(), "y")                       # sans image : un seul bloc texte
    assert FakeAnthropic.calls[-1][1]["messages"][0]["content"] == [{"type": "text", "text": "y"}]


# ── Paquet « anthropic » facultatif ───────────────────────────────────────────

def test_claude_without_its_package_says_what_to_install(monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "anthropic", None)                  # comme s'il n'était pas installé
    ai.save_config("claude", key="sk-ant-api03-test-abcdefghijklmnop")
    pub = ai.public_config()
    assert not pub["ready"] and "anthropic" in pub["providers"]["claude"]["install"]
    assert not any(pub["providers"][p]["install"] for p in ("gemini", "deepseek", "local"))
    with pytest.raises(ai.AIError, match="install.* anthropic"):
        ai.ask(ai.load_config(), "x")
    with TestClient(create_app("t")) as c:
        r = c.post("/api/ai/test", headers=H)
    assert r.status_code == 400 and "install anthropic" in r.json()["detail"]
    monkeypatch.setattr(sys, "prefix", "/home/k/.local/share/pipx/venvs/chocoscan")
    assert ai.missing_package("claude").endswith("pipx inject chocoscan anthropic")
    ai.save_config("local")                                              # les autres marchent sans
    assert ai.public_config()["ready"]
