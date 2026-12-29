"""swaks : interroger un serveur mail, et écrire à une adresse du lab, jamais en dehors du scope."""
import shlex

import pytest
from fastapi.testclient import TestClient

from chocoscan import quests
from chocoscan.server import create_app
from chocoscan.workspace import Service, State

H = {"X-Token": "t"}
MAIL = {"mail_to": "bob@choco.htb", "mail_from": "test@choco.htb"}


@pytest.fixture
def run():
    """Aperçu de la commande : rien n'est lancé, rien n'est envoyé."""
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5", "domain": "choco.htb"})

        def preview(tool, options=None, mode=None, **values):
            body = {"tool": tool, "values": {**MAIL, **values}, "preview": True}
            return c.post("/api/workspaces/box/jobs", headers=H,
                          json={**body, **({"options": options} if options is not None else {}), **({"mode": mode} if mode else {})})
        yield preview


def argv(response):
    assert response.status_code == 200, response.text
    return shlex.split(response.json()["command"])


def test_interroger_le_serveur_n_envoie_rien(run):
    """Avec ou sans STARTTLS, swaks s'arrête après le destinataire : le message n'est jamais transmis."""
    for options in ([], ["tls"]):
        cmd = argv(run("swaks-check", options=options))
        assert cmd[cmd.index("--quit-after") + 1] == "RCPT" and "--body" not in cmd
        assert cmd[cmd.index("--server") + 1] == "10.10.11.5" and cmd[cmd.index("--port") + 1] == "25"


def test_envoyer_un_message(run):
    cmd = argv(run("swaks-send", mail_subject="Bonjour à toi", mail_body="ligne 1\\nligne 2", smtp_port="587"))
    assert cmd == ["swaks", "--server", "10.10.11.5", "--port", "587", "--to", "bob@choco.htb", "--from", "test@choco.htb",
                   "--h-Subject", "Bonjour à toi", "--body", "ligne 1\\nligne 2"]


def test_joindre_un_fichier(run, tmp_path):
    doc = tmp_path / "note de service.txt"
    doc.write_text("bonjour", encoding="utf-8")
    cmd = argv(run("swaks-attach", mail_file=str(doc)))
    assert cmd[-2:] == ["--attach", f"@{doc}"]
    r = run("swaks-attach", mail_file=str(tmp_path / "absent.txt"))
    assert r.status_code == 400 and "introuvable" in r.json()["detail"]


@pytest.mark.parametrize("to", ["quelqu.un@gmail.com", "bob@choco.htb.evil.com", "bob@autrechoco.htb"])
def test_jamais_hors_du_scope(run, to):
    """Un serveur mal réglé relaierait vers Internet : le message n'atteint que le domaine de la cible."""
    for tool in ("swaks-send", "swaks-attach"):
        r = run(tool, mail_to=to, mail_file="/etc/hostname")
        assert r.status_code == 403 and to.split("@")[1] in r.json()["detail"] and "scope" in r.json()["detail"]
    argv(run("swaks-check", mail_to=to))                              # rien ne part : la question se pose sans risque


@pytest.mark.parametrize("to", ["bob@mail.choco.htb", "root@localhost", "BOB@CHOCO.HTB"])
def test_adresses_de_la_cible(run, to):
    assert to in argv(run("swaks-send", mail_to=to))


@pytest.mark.parametrize("values", [
    {"mail_to": ""}, {"mail_to": "bob"}, {"mail_to": "--help"}, {"mail_to": "-x@choco.htb"},
    {"mail_to": "bob@choco.htb,eve@choco.htb"}, {"mail_from": "a b@choco.htb"}, {"mail_from": ""},
    {"mail_subject": "-tls"}, {"mail_body": "--data"}, {"smtp_port": "25; id"}, {"smtp_port": "70000"}])
def test_valeur_que_swaks_lirait_de_travers(run, values):
    r = run("swaks-send", **values)
    assert r.status_code == 400 and r.json()["detail"]


def test_pas_en_bug_bounty(run):
    for tool in ("swaks-check", "swaks-send", "swaks-attach"):
        assert run(tool, mode="bounty", mail_file="/etc/hostname").status_code == 403


def test_chaque_morceau_est_explique(run):
    for tool in ("swaks-check", "swaks-send"):
        parts = run(tool, options=[]).json()["explain"]
        assert all(p["text"] for p in parts), parts


def test_la_quete_apparait_avec_le_port_25():
    def port(*ports):
        st = State(name="b", target="10.0.0.1", services=[Service("10.0.0.1", p, name="x") for p in ports])
        return next((q["values"]["smtp_port"] for q in quests.build(st)["quests"] if q.get("tool") == "swaks-check"), "")
    assert (port(25, 587), port(587, 80), port(80)) == ("25", "587", "")
