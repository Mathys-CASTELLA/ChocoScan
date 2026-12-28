"""Mots propres au site de la cible, pour la wordlist sur mesure."""
import threading
import time
from argparse import Namespace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from chocoscan import sitewords
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

HOME = """<html><head><title>Chocolaterie Mirabelle</title><meta name="author" content="Équipe Zéphyr">
<style>.bandeau{}</style><script>var secretvariable = 1</script></head><body><!-- commentaire -->
<h1>Welcome to Mirabelle</h1><p>Contact our team about the projects. praline</p>
<a href="/equipe#haut">x</a> <a href="/logout">x</a> <a href="/plan.pdf">x</a> <a href="http://ailleurs.example/">x</a>
<a href="http://[cassé">x</a></body></html>"""


def test_les_mots_du_site_sans_les_mots_courants_ni_le_code():
    words = sitewords.count_words(HOME)
    assert words.most_common(1)[0][0] == "mirabelle"
    assert {"chocolaterie", "zephyr", "praline"} <= set(words)
    assert not {"welcome", "contact", "team", "projects", "secretvariable", "bandeau", "commentaire"} & set(words)


def test_les_liens_restent_sur_le_site():
    assert sitewords.links(HOME, "http://10.0.0.5/") == ["http://10.0.0.5/equipe"]


def test_ce_qui_n_est_pas_affiche_ne_compte_pas():
    words = sitewords.count_words(
        "<!DOCTYPE bizarrerie><h2 class='x'>Praline <b>Zéphyr</b></h2><svg/><p>nougatine</p>"
        "<META content='Marcelle Dupuis' NAME=author><noscript>invisible</noscript><!-- <p>brouillon</p> -->"
        "<TEMPLATE>modele</TEMPLATE><h3>Réglisse<script>var codedutitre</script></h3><h1>sansfin<p>caramel<script>var jamaisfermee = 1; <p>dedans</p>")
    assert set(words) == {"praline", "zephyr", "nougatine", "marcelle", "dupuis", "reglisse", "sansfin", "caramel"}
    assert words["praline"] == words["reglisse"] == 10 and words["caramel"] == 1                       # titre + nom propre, simple mot


@pytest.mark.parametrize("piece", ["<script>", "<!--", "<svg>", "<h1>", "<h1 ", "<title ", "<meta ", "<meta name=author ", "<a ", "<a href=",
                                   "<a href=/x>", "<a href=/%d>", "<", ">", "&", "&#x", "a", "a1", "href ", "content='"])
def test_une_page_piegee_ne_fige_pas(piece):
    n = sitewords.MAX_TEXT // len(piece)
    page = "".join(piece % i for i in range(n)) if "%d" in piece else piece * n
    start = time.monotonic()
    sitewords.count_words(page)
    sitewords.links(page, "http://10.0.0.5/")
    assert time.monotonic() - start < 5


@pytest.fixture
def site():
    asked = []

    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            body = (HOME if self.path == "/" else "<p>Aubergine Aubergine</p>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", asked
    srv.shutdown()


def run(ws, pages=15):
    sitewords.cmd_site_words(Namespace(dir=str(ws.dir), pages=pages, header="", delay=0, insecure=True))


def test_lire_le_site_puis_le_proposer_dans_osint(site, capsys):
    url, asked = site
    ws = Workspace("mots")
    ws.create("127.0.0.1")
    ws.update(lambda st: st.urls.append(url))
    run(ws)
    assert asked == ["/", "/equipe"]                              # ni /logout, ni le PDF, ni l'autre site
    assert "[+]" in capsys.readouterr().out
    with TestClient(create_app("t")) as c:
        words = c.get("/api/workspaces/mots/osint", headers={"X-Token": "t"}).json()["site_words"]
    assert words[0] == "mirabelle" and "aubergine" in words and len(words) <= sitewords.MAX_WORDS
    asked.clear()
    run(ws, pages=1)
    assert asked == ["/"]


def test_sans_site_le_message_dit_quoi_faire():
    ws = Workspace("sanssite")
    ws.create("10.0.0.5")
    with pytest.raises(SystemExit, match="Aucun site web"):
        run(ws)
