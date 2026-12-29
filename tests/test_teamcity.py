"""TeamCity : reconnu derrière son erreur 401, version lue sur sa page de connexion, mots de passe de sa configuration."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, modes

from chocoscan import codec, docsecrets, postexploit, teamcity as teamcity_mod, webapps
from chocoscan.nsscrypt import TripleDES
from chocoscan.workspace import State, Workspace

LOGIN = (b'<html><head><title>Log in to TeamCity &mdash; TeamCity</title></head><body><form id="loginPage"></form>'
         b'<div class="footer"><span class="vWord">Version</span>&nbsp;2023.11.3 (build 147512)</div></body></html>')


class TeamCity(BaseHTTPRequestHandler):
    """La racine refuse, comme le vrai : 401 sans page, seuls les en-têtes disent ce que c'est."""
    def do_GET(self):
        page = LOGIN if self.path == "/login.html" else b"Authentication required"
        self.send_response(200 if page is LOGIN else 401)
        if page is not LOGIN:
            self.send_header("TeamCity-Node-Id", "MAIN_SERVER")
            self.send_header("WWW-Authenticate", 'Basic realm="TeamCity"')
            self.send_header("WWW-Authenticate", 'Bearer realm="TeamCity"')
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, *args):
        pass


@pytest.fixture
def teamcity():
    server = ThreadingHTTPServer(("127.0.0.1", 0), TeamCity)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_webver_donne_la_version_pour_le_nvd(teamcity, tmp_path):
    ws = Workspace("box")
    ws.create("127.0.0.1")
    ws.update(lambda st: st.urls.append(teamcity))
    out = tmp_path / "webver"
    webapps.cmd_webver(SimpleNamespace(dir=str(ws.dir), header="", insecure=True, delay=0, max=5, out=f"{out}.json"))
    from chocoscan.parsers.webapps import parse_webver
    [app] = parse_webver(out, "", State(name="box", target="127.0.0.1")).webapps
    assert (app.name, app.version, app.cpe, app.url) == ("TeamCity", "2023.11.3", "cpe:/a:jetbrains:teamcity", teamcity)


def site(pages, headers=None):
    calls = []

    def fetch(url):
        path = "/" + url.split("/", 3)[3]
        calls.append(path)
        status, body = pages.get(path, (404, b""))
        return status, (headers or {}) if path == "/" else {}, body
    return fetch, calls


def names(fetch):
    return [(r["name"], r["version"]) for r in webapps.probe(fetch, "http://ci.box.htb")]


def test_racine_qui_redirige_vers_la_page_de_connexion():
    fetch, calls = site({"/": (200, LOGIN)})
    assert names(fetch) == [("TeamCity", "2023.11.3")] and "/login.html" not in calls


@pytest.mark.parametrize("texte, version", [
    (b"Version 2024.03.1 (build 156270)", "2024.03.1"),
    (b"<b>Version</b>\n  2026.1 (build 220001)", "2026.1"),
])
def test_autres_ecritures_de_la_version(texte, version):
    fetch, _ = site({"/": (401, b""), "/login.html": (200, texte)}, {"TeamCity-Node-Id": "MAIN_SERVER"})
    assert names(fetch) == [("TeamCity", version)]


def test_page_de_connexion_sans_version_ou_injoignable():
    headers = {"WWW-Authenticate": 'Basic realm="TeamCity"'}
    assert names(site({"/": (401, b""), "/login.html": (200, b"<html></html>")}, headers)[0]) == []
    assert names(site({"/": (401, b"")}, headers)[0]) == []


def test_un_autre_site_n_est_pas_interroge():
    fetch, calls = site({"/": (401, b""), "/login.html": (200, LOGIN)}, {"WWW-Authenticate": 'Basic realm="Restricted"'})
    assert names(fetch) == [] and "/login.html" not in calls


# ── Mots de passe de sa configuration ─────────────────────────────────────────

def scramble(password: str) -> str:
    """Comme TeamCity sans clé personnalisée : 3DES-ECB, clé fixe, bourrage PKCS5, en hexadécimal après « zxx »."""
    key = bytes(b & 0xFF for b in (61, 22, 11, 57, 110, 89, -20, -1, 0, 99, 111, -120, 55, 4, -9, 10, 11, 45, 71, -89, 21,
                                   -99, 54, 51))
    data = password.encode()
    pad = 8 - len(data) % 8
    enc = Cipher(TripleDES(key), modes.ECB()).encryptor()
    return "zxx" + (enc.update(data + bytes([pad]) * pad) + enc.finalize()).hex()


def vcs_root(user: str, password: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<vcs-root xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" type="jetbrains.git">
  <name>Scripts</name>
  <param name="authMethod" value="PASSWORD" />
  <param name="branch" value="refs/heads/main" />
  <param name="secure:password" value="{scramble(password)}" />
  <param name="url" value="https://git.box.htb/ops/scripts.git" />
  <param name="username" value="{user}" />
</vcs-root>
"""


@pytest.mark.parametrize("password", ["Hiver2026!", "x", "12345678", "clé très longue & accentuée"])
def test_relire_un_mot_de_passe(password):
    assert teamcity_mod.unscramble(scramble(password)) == password


@pytest.mark.parametrize("value", ["", "zxx", "zxx1234", "zxxZZ", "motdepasse", "zxx" + "00" * 8, "zxx" + "ab" * 24])
def test_valeur_illisible_ou_chiffree_avec_une_cle_personnalisee(value):
    assert teamcity_mod.unscramble(value) is None


def test_fichier_rapatrie_le_compte_va_avec_son_mot_de_passe(tmp_path):
    (tmp_path / "Scripts.xml").write_text(vcs_root("svc_git", "Hiver2026!"), encoding="utf-8")
    (tmp_path / "credentials.json").write_text('{"9f1c": "%s"}' % scramble("Jeton-API-77"), encoding="utf-8")
    hits = docsecrets.scan_path(tmp_path)
    assert [(h["file"], h["user"], h["secret"], h["kind"]) for h in hits] == [
        ("Scripts.xml", "svc_git", "Hiver2026!", "mot de passe"), ("credentials.json", "", "Jeton-API-77", "mot de passe")]


def test_deux_fichiers_affiches_a_la_suite():
    """La sortie de findstr ou de cat : chaque mot de passe garde le compte le plus proche."""
    text = vcs_root("svc_git", "Hiver2026!") + vcs_root("svc_deploy", "Printemps2026!")
    assert teamcity_mod.accounts(text) == [("svc_git", "Hiver2026!"), ("svc_deploy", "Printemps2026!")]
    lines = [f"C:\\TeamCity\\config\\{i}.xml:{line}" for i, part in enumerate(text.split("<?xml")) for line in part.splitlines()
             if "zxx" in line or "username" in line]
    assert teamcity_mod.accounts("\n".join(lines)) == [("svc_git", "Hiver2026!"), ("svc_deploy", "Printemps2026!")]


def test_compte_dans_une_variable_non_pris():
    assert teamcity_mod.accounts(vcs_root("%env.GIT_USER%", "Hiver2026!")) == [("", "Hiver2026!")]


def test_decodeur():
    res = codec.transform("teamcity", scramble("Hiver2026!"))
    assert res["output"] == "Hiver2026!"
    res = codec.transform("teamcity", vcs_root("svc_git", "Hiver2026!"))
    assert res["output"] == "svc_git : Hiver2026!"
    with pytest.raises(ValueError, match="clé personnalisée"):
        codec.transform("teamcity", "zxx" + "ab" * 24)
    with pytest.raises(ValueError, match="zxx"):
        codec.transform("teamcity", "bonjour")


@pytest.mark.parametrize("os_name", ["linux", "windows"])
def test_commande_pour_trouver_ces_fichiers(os_name):
    [cmd] = [c for c in postexploit.harvest_commands(os_name) if "TeamCity" in c["label"]]
    assert "zxx" in cmd["cmd"] and "username" in cmd["cmd"]


def test_analyser_une_sortie_collee():
    text = vcs_root("svc_git", "$Hiver2026;") + f'<db url="x" password="{scramble("Autre2026!")}"/>'
    creds = postexploit.findings_to_creds(postexploit.scan_secrets(text))
    assert [(c["user"], c["secret"], c["kind"]) for c in creds] == [
        ("svc_git", "$Hiver2026;", "mot de passe"), ("password", "Autre2026!", "mot de passe")]
    assert ("svc_git", "$Hiver2026;", "mot de passe") in docsecrets.scan_text(text)
