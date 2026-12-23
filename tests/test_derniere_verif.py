"""Dernière vérification : boutons qui ne pouvaient pas marcher, résultats faux ou perdus."""
import asyncio
import json
import os
import shutil
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from chocoscan import defaultcreds, hashes, jobs as jobs_mod, registry, sessions, ssrf, webupload
from chocoscan import workspace as workspace_mod
from chocoscan.parsers import get_parser
from chocoscan.registry import build_argv, load_registry
from chocoscan.server import create_app
from chocoscan.workspace import Service, State, Workspace

H = {"X-Token": "t"}
APP_JS = Path(workspace_mod.__file__).with_name("static") / "app.js"


@pytest.fixture
def client():
    with TestClient(create_app("t")) as c:
        yield c


@pytest.fixture
def ws():
    w = Workspace("box")
    w.create("127.0.0.1")
    return w


def state():
    return State(name="box", target="10.0.0.1", scope=["10.0.0.1"])


# ── Mots de passe par défaut (hydra) ──────────────────────────────────────────

@pytest.mark.parametrize("service", sorted(defaultcreds.HYDRA_CREDS))
def test_chaque_bouton_mots_de_passe_par_defaut_a_sa_liste(client, ws, service):
    r = client.post("/api/workspaces/box/jobs", headers=H, json={"tool": f"defaultcreds-{service}", "preview": True})
    assert r.status_code == 200, r.text
    assert f"_defaultcreds_{service}.txt" in r.json()["command"]
    assert f"{service}://127.0.0.1" in r.json()["command"]


@pytest.mark.parametrize("service", ["vnc", "redis"])
def test_service_sans_utilisateur_recoit_une_liste_de_mots_de_passe(tmp_path, service):
    """hydra refuse -C (login:mot de passe) pour VNC et Redis : il lui faut -P."""
    argv = build_argv(load_registry().get(f"defaultcreds-{service}"),
                      {**load_registry().defaults, "target": "10.0.0.1", f"defaultcreds_{service}": "/l.txt"})
    assert argv[1:3] == ["-P", "/l.txt"]
    lines = defaultcreds.ensure_combo_file(tmp_path, service).read_text().splitlines()
    assert lines == [p for _, p in defaultcreds.HYDRA_CREDS[service]]


def test_hydra_sans_login_est_lu():
    console = ("$ hydra -P l.txt redis://127.0.0.1\n"
               "[6398][redis] host: 127.0.0.1   password: redis\n"
               "[22][ssh] host: 127.0.0.1   login: root   password: a b\n"
               "[21][ftp] host: 127.0.0.1   login: ftp\n")
    got = [(c.user, c.secret, c.service) for c in get_parser("hydra")(Path("/x"), console, state()).creds]
    assert got == [("", "redis", "redis (127.0.0.1)"), ("root", "a b", "ssh (127.0.0.1)"), ("ftp", "", "ftp (127.0.0.1)")]


@pytest.mark.skipif(not (shutil.which("hydra") and shutil.which("redis-server")), reason="hydra ou redis absent")
def test_vrai_hydra_contre_un_vrai_redis(tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = str(s.getsockname()[1])
    srv = subprocess.Popen(["redis-server", "--port", port, "--requirepass", "foobared", "--save", ""],
                           cwd=tmp_path, stdout=subprocess.DEVNULL)
    try:
        time.sleep(0.5)
        argv = build_argv(load_registry().get("defaultcreds-redis"), {
            **load_registry().defaults, "target": "127.0.0.1", "redis_port": port,
            "defaultcreds_redis": str(defaultcreds.ensure_combo_file(tmp_path, "redis"))})
        out = subprocess.run(argv, cwd=tmp_path, capture_output=True, text=True, timeout=60).stdout
    finally:
        srv.terminate()
        srv.wait()
    assert [c.secret for c in get_parser("hydra")(tmp_path, out, state()).creds] == ["foobared"]


class _Site(BaseHTTPRequestHandler):
    auth = False

    def do_GET(self):
        ok = not self.auth or self.headers.get("Authorization") == "Basic YWRtaW46YWRtaW4="     # admin:admin
        self.send_response(200 if ok else 401)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.mark.parametrize("auth,found", [(False, []), (True, [("admin", "admin")])])
def test_page_ouverte_a_tous_ne_valide_aucun_mot_de_passe(ws, capsys, auth, found):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), type("S", (_Site,), {"auth": auth}))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    from argparse import Namespace
    try:
        defaultcreds.cmd_default_creds_http(Namespace(dir=str(ws.dir), url=f"http://127.0.0.1:{srv.server_port}/",
                                                      app="tomcat", out="", delay=0, insecure=False))
    finally:
        srv.shutdown()
        srv.server_close()
    creds = get_parser("defaultcreds")(Path("/x"), capsys.readouterr().out, state()).creds
    assert [(c.user, c.secret) for c in creds] == found


# ── hashcat 7 : best64.rule s'appelle best66.rule ─────────────────────────────

@pytest.mark.parametrize("present,used", [("best66.rule", "best66.rule"), ("best64.rule", "best64.rule"), (None, "best64.rule")])
def test_regles_hashcat_selon_la_version_installee(tmp_path, monkeypatch, present, used):
    monkeypatch.setattr(registry, "HASHCAT_RULES", tmp_path)
    if present:
        (tmp_path / present).write_text(":\n")
    reg = load_registry()
    argv = build_argv(reg.get("hashcat"), {**reg.defaults, "hash_mode": "1000", "hashfile": "h", "out": "o"}, ["best64"])
    assert Path(argv[argv.index("-r") + 1]).name == used


# ── Identifiants ──────────────────────────────────────────────────────────────

def cred(user, secret, kind="mot de passe"):
    return hashes.new_cred(user=user, secret=secret, kind=kind)


def test_deux_mots_de_passe_qui_ne_different_que_par_la_casse_sont_gardes():
    st = state()
    assert hashes.merge_creds(st, [cred("bob", "Password1"), cred("BOB", "password1"), cred("bob", "Password1")]) == 2


def test_un_hash_reste_reconnu_quelle_que_soit_la_casse():
    st = state()
    nt = "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert hashes.merge_creds(st, [cred("bob", nt, "hash NTLM"), cred("bob", "aad3b435b51404eeaad3b435b51404ee:" + nt.upper(), "hash NTLM")]) == 1
    assert hashes.apply_cracked(st, [(nt.upper(), "Été2024")]) == 1
    assert hashes.apply_cracked(st, [(nt, "Été2024")]) == 0
    assert [c.secret for c in st.creds if c.kind == "mot de passe"] == ["Été2024"]
    assert st.creds[0].note == "cassé"


def test_un_gros_domaine_est_range_sans_comparer_chaque_paire(monkeypatch):
    calls = [0]
    real = hashes.normalize
    monkeypatch.setattr(hashes, "normalize", lambda *a: calls.__setitem__(0, calls[0] + 1) or real(*a))
    st = state()
    hashes.merge_creds(st, [cred(f"u{i}", f"{i:032x}", "hash NTLM") for i in range(1000)])
    hashes.apply_cracked(st, [(f"{i:032x}", f"mdp{i}") for i in range(500)])
    assert len(st.creds) == 1500
    assert calls[0] < 10_000


# ── La ligne « $ commande » n'est pas un résultat ─────────────────────────────

def test_rsync_et_kubernetes_ignorent_la_commande():
    got = get_parser("rsync")(Path("/x"), "$ rsync -av --list-only rsync://10.0.0.1:873/\nshare          \tPublic\n", state())
    assert [f.title for f in got.findings] == ["Module rsync : share"]
    for kind, head, row in (("secrets", "NAMESPACE NAME TYPE DATA AGE", "default tok Opaque 1 2d"),
                            ("pods", "NAMESPACE NAME READY STATUS RESTARTS AGE", "default tok 1/1 Running 0 2d")):
        got = get_parser("k8s")(Path("/x"), f"$ kubectl get {kind} -A\n{head}\n{row}\n", state())
        assert got.findings[0].title.endswith(": 1") and "kubectl" not in got.findings[0].detail


def test_aucun_analyseur_ne_trouve_quoi_que_ce_soit_dans_la_commande_seule(ws, tmp_path):
    reg = load_registry()
    values = {**reg.defaults, "target": "10.0.0.1", "url": "http://10.0.0.1/a?b=c", "domain": "corp.local",
              "user": "corp\\bob", "password": "Passw0rd"}
    for tool in reg.tools.values():
        if not tool.parser:
            continue
        for opts in [[], *[[o["id"]] for o in tool.options]]:
            argv = build_argv(tool, {**{v: "x1" for v in tool.variables}, **values, "out": str(tmp_path / "o")}, opts)
            res = get_parser(tool.parser)(tmp_path / "o", "$ " + " ".join(argv) + "\n", ws.load())
            assert not (res.findings or res.creds or res.users or res.services or res.subdomains or res.endpoints), \
                (tool.id, opts, res)


# ── Contournement d'upload ────────────────────────────────────────────────────

@pytest.mark.parametrize("reply,want", [
    ('ok <a href="/uploads/12_shell.phtml">', "http://h/uploads/12_shell.phtml"),
    ('{"path":"\\/data\\/shell.php5"}', "http://h/data/shell.php5"),
    ("stored as http://h/f/shell.phar", "http://h/f/shell.phar"),
    ("saved: files/shell.php", "http://h/admin/files/shell.php"),
])
def test_le_chemin_annonce_par_le_serveur_est_essaye(reply, want):
    assert webupload.guesses("http://h/admin/up.php", "", reply, "shell.php")[0] == want


def test_le_fichier_n_est_jamais_cherche_sur_un_autre_hote():
    urls = webupload.guesses("http://h/up.php", "", "http://autre.tld/shell.php //autre.tld/shell.php", "shell.php")
    assert urls and all(u.startswith("http://h/") for u in urls)


# ── Écoute SSRF ───────────────────────────────────────────────────────────────

@pytest.fixture
def listener(capsys):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), ssrf._Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def send(raw: bytes) -> bytes:
        with socket.create_connection(srv.server_address, timeout=5) as s:
            s.sendall(raw)
            s.shutdown(socket.SHUT_WR)
            out = b""
            while data := s.recv(65536):
                out += data
        return out

    send.hits = lambda: [json.loads(ln[4:]) for ln in capsys.readouterr().out.splitlines() if ln.startswith("HIT ")]
    yield send
    srv.shutdown()
    srv.server_close()


def test_ecoute_ssrf_lit_un_corps_en_morceaux(listener):
    listener(b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;a=b\r\n world\r\n0\r\n\r\n")
    assert [h["body"] for h in listener.hits()] == ["hello world"]


@pytest.mark.parametrize("length", ["abc", "-5", ""])
def test_ecoute_ssrf_note_une_requete_mal_formee(listener, length):
    reply = listener(f"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: {length}\r\n\r\n".encode())
    assert reply.startswith(b"HTTP/1.1 200") and len(listener.hits()) == 1


def test_ecoute_ssrf_garde_un_corps_coupe(listener):
    listener(b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 50\r\n\r\ndebut")
    assert [h["body"] for h in listener.hits()] == ["debut"]


def test_ecoute_ssrf_un_gros_corps_ne_cree_pas_de_fausse_requete(listener):
    body = b"A" * ssrf.MAX_BODY + b"GET /faux HTTP/1.1\r\n\r\n"
    listener(b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    assert [h["path"] for h in listener.hits()] == ["/x"]


def test_ecoute_ssrf_discrete_et_head_sans_corps(listener):
    reply = listener(b"HEAD /x HTTP/1.1\r\nHost: a\r\n\r\n")
    assert b"Python" not in reply and reply.endswith(b"\r\n\r\n")


# ── Noms de cible ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("name", ["..", ".", ".cache", "x\n", "_install"])
def test_nom_de_cible_qui_sortirait_du_dossier_ou_serait_invisible(client, name):
    r = client.post("/api/workspaces", headers=H, json={"name": name, "target": "10.0.0.1"})
    assert r.status_code == 400
    with pytest.raises(ValueError):
        sessions._check_name(name)


# ── Copie d'une cible : ses jobs sont les siens ───────────────────────────────

def test_une_copie_restauree_ne_montre_pas_les_jobs_de_l_original(ws):
    async def scenario():
        manager = jobs_mod.JobManager()
        tool = registry.Tool(id="t", name="T", phase="recon", cmd="x")
        job = await manager.start(ws, tool, ["true"], manager.new_out_base(ws, tool))
        await manager.wait(job.id)
        saved = sessions.save(ws, "s")
        sessions.restore("box", saved["id"], into="copie")
        manager.jobs[job.id].status = "running"
        return job.id, manager.list_jobs(Workspace("copie")), manager.list_jobs(ws)
    job_id, copy, mine = asyncio.run(scenario())
    assert [(j["id"], j["workspace"], j["status"]) for j in copy] == [(job_id, "copie", "done")]
    assert [(j["workspace"], j["status"]) for j in mine] == [("box", "running")]


@pytest.mark.skipif(os.name == "nt", reason="signaux POSIX")
def test_arret_refuse_par_le_systeme(client, ws, monkeypatch):
    """Outil lancé par sudo : l'arrêt échoue, l'interface doit le dire et le job reste en cours."""
    manager = client.app.state.jobs
    job = jobs_mod.Job(id="20260101-000000-t-abcd", workspace="box", tool="t", tool_name="T", argv=["sudo", "x"], started=1.0)
    manager.jobs[job.id] = job
    manager._procs[job.id] = type("P", (), {"pid": 1})()

    def refuse(*a):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(jobs_mod.os, "killpg", refuse)
    r = client.delete(f"/api/workspaces/box/jobs/{job.id}", headers=H)
    manager._procs.clear()
    assert r.status_code == 409 and "sudo" in r.json()["detail"]
    assert job.status == "running"


# ── Recherche de CVE interrompue par l'arrêt du serveur ───────────────────────

def test_recherche_cve_interrompue_peut_etre_relancee(client, ws):
    ws.update(lambda st: (st.services.append(Service("127.0.0.1", 80, version="1", product="x")),
                          st.cve_lookup.update(status="running", message="recherche sur le NVD…")))
    lookup = client.get("/api/workspaces/box", headers=H).json()["cve_lookup"]
    assert lookup["status"] == "offline" and "interrompue" in lookup["message"]
    actions = client.get("/api/workspaces/box/dashboard", headers=H).json()["actions"]
    assert any(a["kind"] == "cves" for a in actions)


# ── Installation finie pendant une coupure ────────────────────────────────────

def test_etat_d_une_installation(client):
    manager, inst = client.app.state.jobs, Workspace("_install")
    inst.jobs_dir.mkdir(parents=True)
    job = jobs_mod.Job(id="20260101-000000-install-abcd", workspace="_install", tool="install", tool_name="I",
                       argv=["true"], started=1.0, status="done", returncode=0)
    manager._save_meta(inst, job)
    (inst.jobs_dir / f"{job.id}.log").write_text("$ true\nfini\n")
    got = client.get(f"/api/install/jobs/{job.id}", headers=H).json()
    assert got["job"]["status"] == "done" and "fini" in got["log"]
    for bad in ("inconnu", "20260101-000000-install-0000"):
        assert client.get(f"/api/install/jobs/{bad}", headers=H).status_code == 404


@pytest.mark.skipif(not shutil.which("node"), reason="node absent")
def test_le_navigateur_termine_chaque_installation_une_seule_fois():
    src = APP_JS.read_text(encoding="utf-8")
    fn = src[src.index("// ── Suivi des installations"):]
    fn = fn[:fn.index("// ── Fin du suivi")]
    script = """
const ANSI = /x^/g, done = [], logs = { a: { textContent: "" }, b: { textContent: "" } };
const answers = { a: { job: { id: "a", status: "done" }, log: "tout a" }, b: { job: { id: "b", status: "running" }, log: "début b" } };
const api = async (p) => answers[p.split("/").pop()];
const toast = () => {};
%s
(async () => {
  await trackInstall({ id: "a", command: "x" }, logs.a, async (j) => done.push(j.id));   // déjà finie avant la réponse
  await trackInstall({ id: "b", command: "y" }, logs.b, async (j) => done.push(j.id));
  answers.b.job.status = "failed"; answers.b.log = "tout b";
  await syncInstalls();                                                                // reconnexion
  await finishInstall({ id: "b", status: "failed" });                                  // message en retard
  console.log(JSON.stringify({ done, a: logs.a.textContent, b: logs.b.textContent }));
})();
""" % fn
    out = json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout)
    assert out == {"done": ["a", "b"], "a": "tout a", "b": "tout b"}
