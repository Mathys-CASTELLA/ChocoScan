"""Pendant qu'un outil lent répond, l'interface et les autres consoles ne se figent pas."""
import asyncio
import subprocess
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from chocoscan import autopilot, cli, exploits, toolinstall
from chocoscan.playbooks import Run
from chocoscan.registry import Tool
from chocoscan.server import create_app
from chocoscan.workspace import Finding, Workspace

H = {"X-Token": "t"}


@pytest.fixture
def searchsploit_lent(monkeypatch):
    """searchsploit qui ne répond pas (30 s) : la liste dit où on l'a attendu."""
    ou = []

    def fetch(_ws, _edb):
        try:
            asyncio.get_running_loop()
            ou.append("dans la boucle du serveur : tout est figé")
        except RuntimeError:
            ou.append("à part")
        raise subprocess.TimeoutExpired("searchsploit", 30)
    monkeypatch.setattr(exploits, "fetch", fetch)
    return ou


def box():
    ws = Workspace("box")
    ws.create("10.10.10.3")
    ws.update(lambda st: st.findings.append(Finding("cve", "faille", cve="CVE-9999-0005", host="10.10.10.3", port=21,
                                                    confidence="confirmé", detail="EDB-49757")))
    return ws


def test_tenter_l_acces_ne_fige_pas_l_interface(searchsploit_lent):
    box()
    with TestClient(create_app("t"), raise_server_exceptions=False) as c:
        r = c.post("/api/workspaces/box/access/attempt", headers=H, json={"cve": "CVE-9999-0005", "host": "10.10.10.3", "port": 21})
    assert r.status_code == 400
    assert searchsploit_lent == ["à part"]


def test_le_pilote_continue_si_searchsploit_ne_repond_pas(searchsploit_lent):
    # L'erreur remontait jusqu'au pilote, qui s'arrêtait là : ni élévation, ni fin normale
    run = Run(id="r", playbook="auto", name="Pilote", workspace="box")
    assert asyncio.run(autopilot.attempt_access(SimpleNamespace(_emit=lambda _run: None), box(), run)) is False
    assert "Récupération EDB-49757" in run.log[-1]
    assert searchsploit_lent == ["à part"]


def test_apt_repond_pendant_que_la_page_s_ouvre(monkeypatch, linux_mode):
    # La page attendait la réponse de apt pour s'afficher (une à trois secondes) : la question part au lancement
    questions, reponses = [], []
    monkeypatch.setattr(toolinstall, "_apt_query", lambda packages: questions.append(packages) or set(packages))
    monkeypatch.setattr(Tool, "installed", property(lambda self: False))
    monkeypatch.setattr(cli, "port_free", lambda host, port: "")

    def sert(app, **_options):
        for _ in range(100):
            if questions:
                break
            time.sleep(0.05)
        posees = len(questions)
        with TestClient(app) as c:
            reponses.append((posees, c.get("/api/tools", headers={"X-Token": app.state.token}).json()))
    monkeypatch.setattr("uvicorn.run", sert)
    cli.cmd_gui(SimpleNamespace(host="127.0.0.1", port=8765, no_browser=True))
    posees, tools = reponses[0]
    assert posees == 1 and "nmap" in tools["apt_batch"]["packages"]
    assert len(questions) == 1                                 # la page n'a plus rien à demander
