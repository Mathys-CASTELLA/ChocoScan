"""TeamCity : reconnu derrière son erreur 401, version lue sur sa page de connexion."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from chocoscan import webapps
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
