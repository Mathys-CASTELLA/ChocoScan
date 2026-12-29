"""Mots de passe par défaut selon le service détecté : pas une attaque par force brute,
juste une petite liste de classiques documentés (tomcat:s3cret, root:toor, sa:sa...)."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace as NS

import pytest

from chocoscan import defaultcreds
from chocoscan.hashes import merge_creds, new_cred
from chocoscan.parsers import defaultcreds as dc_parser
from chocoscan.parsers import hydra as hydra_parser
from chocoscan.quests import build
from chocoscan.registry import build_argv, load_registry
from chocoscan.workspace import Service, State, Workspace


# ── Identifiants réseau (hydra -C) ────────────────────────────────────────────

def test_guess_kind_reconnait_les_services_reseau_connus():
    assert defaultcreds.guess_kind(Service(host="h", port=22, name="ssh")) == "ssh"
    assert defaultcreds.guess_kind(Service(host="h", port=3306, name="mysql")) == "mysql"
    assert defaultcreds.guess_kind(Service(host="h", port=5432, name="postgresql")) == "postgres"
    assert defaultcreds.guess_kind(Service(host="h", port=1433, name="ms-sql-s")) == "mssql"
    assert defaultcreds.guess_kind(Service(host="h", port=80, name="http")) is None


def test_combo_text_est_au_format_login_colon_password():
    text = defaultcreds.combo_text("ssh")
    assert "root:root\n" in text
    assert "root:toor\n" in text
    # VNC/Redis : pas d'utilisateur, hydra refuse -C et attend les mots de passe seuls (-P)
    assert defaultcreds.combo_text("vnc").startswith("password\n")


def test_ensure_combo_file_ecrit_une_fois_et_reste_stable(tmp_path):
    p1 = defaultcreds.ensure_combo_file(tmp_path, "mssql")
    content = p1.read_text(encoding="utf-8")
    assert "sa:sa\n" in content
    mtime1 = p1.stat().st_mtime_ns
    p2 = defaultcreds.ensure_combo_file(tmp_path, "mssql")
    assert p2 == p1 and p2.stat().st_mtime_ns == mtime1          # pas réécrit si déjà à jour


@pytest.mark.parametrize("tool_id,kind,port_var,port,service", [
    ("defaultcreds-ssh", "ssh", "ssh_port", "22", "ssh"),
    ("defaultcreds-ftp", "ftp", "ftp_port", "21", "ftp"),
    ("defaultcreds-mysql", "mysql", "db_port", "3306", "mysql"),
    ("defaultcreds-postgres", "postgres", "pg_port", "5432", "postgres"),
    ("defaultcreds-mssql", "mssql", "mssql_port", "1433", "mssql"),
    ("defaultcreds-vnc", "vnc", "vnc_port", "5900", "vnc"),
    ("defaultcreds-redis", "redis", "redis_port", "6379", "redis"),
])
def test_chaque_outil_hydra_construit_la_bonne_commande(tool_id, kind, port_var, port, service):
    reg = load_registry()
    tool = reg.get(tool_id)
    assert tool is not None and tool.needs == "hydra" and tool.phase == "access"
    argv = build_argv(tool, {"target": "10.10.10.95", port_var: port,
                              f"defaultcreds_{kind}": "/tmp/combo.txt", "options": ""})
    assert argv == ["hydra", "-I", "-P" if kind in ("vnc", "redis") else "-C", "/tmp/combo.txt", "-s", port, "-t", "4", f"{service}://10.10.10.95"]


def test_hydra_parser_extrait_les_identifiants_trouves():
    console = ("Hydra v9.5 starting\n[DATA] max 4 tasks\n"
               "[21][ftp] host: 10.10.10.95   login: anonymous   password: anonymous\n"
               "1 of 1 target successfully completed\n")
    res = hydra_parser.parse(None, console, None)
    assert len(res.creds) == 1
    c = res.creds[0]
    assert c.user == "anonymous" and c.secret == "anonymous" and "ftp" in c.service


def test_hydra_ssh_range_le_mot_de_passe_trouve_et_dit_ou_il_marche():
    """Un « Hydra SSH » réussi ne laissait rien dans Identifiants."""
    assert load_registry().get("hydra-ssh").parser == "hydra"
    st = State("box", "10.10.10.95")
    st.creds = [new_cred(user="bob", secret="password123", kind="mot de passe", source="notes.txt")]
    console = ("$ hydra -l bob -P rockyou.txt -f -I -t 4 ssh://10.10.10.95\n"
               "[22][ssh] host: 10.10.10.95   login: bob   password: password123\n"
               "[21][ftp] host: 10.10.10.95   login: anonymous   password: anonymous\n")
    creds = hydra_parser.parse(None, console, st).creds
    assert [(c.user, c.source, c.valid, c.access) for c in creds] == [
        ("bob", "hydra", True, {"ssh": "ok"}), ("anonymous", "hydra", None, {})]     # anonyme : rien à réutiliser
    assert merge_creds(st, creds) == 1
    assert (st.creds[0].source, st.creds[0].valid, st.creds[0].access) == ("notes.txt", True, {"ssh": "ok"})


def test_redis_sans_mot_de_passe_est_une_trouvaille():
    """hydra s'arrête en erreur (vraie sortie de hydra 9.5) : ce n'est pas un échec."""
    console = ("$ hydra -P /ws/_defaultcreds_redis.txt -s 6379 -t 4 redis://10.10.10.95\n"
               "[DATA] attacking redis://10.10.10.95:6379/\n[!] The server 10.10.10.95 does not require password.\n")
    st = State("box", "10.10.10.95")
    st.findings = hydra_parser.parse(None, console, st).findings
    assert [f.title for f in st.findings] == ["Redis sans mot de passe sur 10.10.10.95"]
    quests = build(st)
    assert "redis-cli" in json.dumps(quests)


def test_hydra_parser_sans_succes_ne_trouve_rien():
    assert hydra_parser.parse(None, "1 of 1 target completed, 0 valid passwords found\n", None).creds == []


# ── Tomcat Manager (HTTP Basic Auth, pur Python) ──────────────────────────────

class _TomcatManager(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if auth == "Basic " + base64.b64encode(b"tomcat:s3cret").decode():
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<html>Tomcat Manager</html>")
        else:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Tomcat Manager"')
            self.end_headers()


@pytest.fixture
def tomcat_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _TomcatManager)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def test_default_creds_http_trouve_tomcat_s3cret_le_vrai_mot_de_passe_de_jerry(tmp_path, isolated_home, tomcat_server, capsys):
    ws = Workspace("jerry")
    ws.create("127.0.0.1", scope=["127.0.0.1"])
    out = tmp_path / "out"
    url = f"http://127.0.0.1:{tomcat_server.server_port}/manager/html"
    defaultcreds.cmd_default_creds_http(NS(dir=str(ws.dir), url=url, app="tomcat", out=str(out), insecure=False, delay=0))
    printed = capsys.readouterr().out
    assert f"{defaultcreds.MARK}tomcat:tomcat:s3cret:{url}" in printed

    res = dc_parser.parse(None, printed, None)
    assert len(res.creds) == 1
    assert res.creds[0].user == "tomcat" and res.creds[0].secret == "s3cret"


def test_default_creds_http_hors_scope_refuse(tmp_path, isolated_home):
    ws = Workspace("jerry2")
    ws.create("127.0.0.1", scope=["127.0.0.1"])
    with pytest.raises(SystemExit):
        defaultcreds.cmd_default_creds_http(NS(dir=str(ws.dir), url="http://8.8.8.8/manager/html",
                                                app="tomcat", out=str(tmp_path / "out"), insecure=False, delay=0))


def test_aucun_identifiant_valide_ne_cree_pas_de_marqueur(tmp_path, isolated_home, capsys):
    """Un serveur qui refuse tout (401 permanent) ne doit jamais produire de faux positif."""
    class AlwaysDeny(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(401)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), AlwaysDeny)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ws = Workspace("nope")
        ws.create("127.0.0.1", scope=["127.0.0.1"])
        url = f"http://127.0.0.1:{srv.server_port}/manager/html"
        defaultcreds.cmd_default_creds_http(NS(dir=str(ws.dir), url=url, app="tomcat",
                                                out=str(tmp_path / "out"), insecure=False, delay=0))
        printed = capsys.readouterr().out
        assert defaultcreds.MARK not in printed
        assert dc_parser.parse(None, printed, None).creds == []
    finally:
        srv.shutdown()


def test_defaultcreds_tool_registered_without_hydra_dependency():
    tool = load_registry().get("defaultcreds-tomcat")
    assert tool is not None and tool.phase == "access" and not tool.needs
