"""
Un exploit web lancé sur l'IP d'une box qui renvoie vers un nom (http://10.10.11.5 -> http://box.htb) ne reçoit que
la redirection : ChocoScan prévient, et propose de viser le nom (vu sur HTB Darkness).
"""
import asyncio
import shutil
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from chocoscan import autopilot, exploits, hostsfile
from chocoscan.jobs import Job, JobManager
from chocoscan.server import create_app
from chocoscan.workspace import Finding, HostName, State, Workspace, merge_hostnames

H = {"X-Token": "t"}
IP = "10.10.11.5"
WEB = "import requests\nrequests.get(f'http://{sys.argv[1]}/')\n"
FTP = "import socket\ns = socket.create_connection((sys.argv[1], 21))\n"


def box(*names, hosts=f"{IP} box.htb\n", **kw):
    """La fiche d'une box dont le port 80 renvoie vers box.htb, et ce que contient /etc/hosts."""
    hostsfile.HOSTS_PATH.write_text(hosts, encoding="utf-8")
    st = State(name="b", target=IP, scope=[IP], **kw)
    merge_hostnames(st, names or [HostName("box.htb", IP, "redirection HTTP port 80", "domain")])
    return st


# ── Reconnaître un script qui vise l'IP ───────────────────────────────────────

def test_une_url_sur_l_ip_vise_le_nom():
    found = exploits.aim(box(), ["--target", f"http://{IP}/app?x=1", "-v"])
    assert found["args"] == ["--target", "http://box.htb/app?x=1", "-v"]
    assert found["names"] == ["box.htb"] and found["ready"] and not found["hint"]
    assert IP in found["message"] and "box.htb" in found["message"]


@pytest.mark.parametrize("arg, attendu", [
    (f"--url=http://{IP}:80/", "--url=http://box.htb:80/"),
    (f"HTTP://admin:pw@{IP}/", "HTTP://admin:pw@box.htb/"),
])
def test_les_autres_ecritures_de_l_url(arg, attendu):
    assert exploits.aim(box(), [arg])["args"] == [attendu]


@pytest.mark.parametrize("arg", [
    f"http://{IP}:8080/",                     # un autre site, qui ne redirige pas
    f"https://{IP}/",                         # le port 443 non plus
    f"http://{IP}0/", f"http://2{IP}/",       # une autre machine
    "http://box.htb/",                        # vise déjà le nom
    "10.10.14.3", "4444",
])
def test_rien_a_signaler(arg):
    assert exploits.aim(box(), [arg], WEB) is None


def test_l_ip_seule_ne_compte_que_pour_un_script_web():
    assert exploits.aim(box(), [IP, "4444"], WEB)["args"] == ["box.htb", "4444"]
    assert exploits.aim(box(), [IP], FTP) is None


def test_l_ip_seule_quand_le_port_vise_est_connu():
    assert exploits.aim(box(), [IP], WEB, port=80)["args"] == ["box.htb"]
    assert exploits.aim(box(), [IP], WEB, port=8080) is None


@pytest.mark.parametrize("code", [
    "from urllib.request import urlopen\n", "import os, requests\n", "import httplib2\n", "import http.client\n",
    's.send(b"GET / HTTP/1.1\\r\\n\\r\\n")\n', "curl -s http://$1/\n", "require 'net/http'\nNet::HTTP.get(uri)\n",
    "Invoke-WebRequest $url\n",
])
def test_scripts_qui_parlent_http(code):
    assert exploits.aim(box(), [IP], code)


def test_box_sans_redirection():
    st = box(HostName("dc.box.htb", IP, "certificat TLS port 443", "host"))
    assert exploits.aim(st, [f"http://{IP}/"], WEB) is None


# ── Viser le nom, seulement s'il mène à la box ────────────────────────────────

def test_nom_absent_du_fichier_hosts():
    found = exploits.aim(box(hosts="127.0.0.1 localhost\n"), [f"http://{IP}/"])
    assert not found["ready"] and "box.htb" in found["hint"] and str(hostsfile.HOSTS_PATH) in found["hint"]


def test_nom_reste_sur_l_ancienne_ip():
    found = exploits.aim(box(hosts="10.10.11.99 box.htb\n"), [f"http://{IP}/"])
    assert not found["ready"] and "10.10.11.99" in found["hint"]


def test_nom_exclu_du_scope_jamais_propose():
    assert exploits.aim(box(exclude=["box.htb"]), [f"http://{IP}/"]) is None


# ── La redirection reste connue quand le nom l'était déjà ─────────────────────

def test_redirection_vers_le_domaine_ad_deja_trouve():
    """Darkness : contrôleur de domaine et site IIS sur la même machine, donc un seul nom."""
    st = box(HostName("box.htb", IP, "LDAP port 389", "domain"),
             HostName("box.htb", IP, "redirection HTTP port 80", "domain"))
    assert exploits.aim(st, [f"http://{IP}/"])["names"] == ["box.htb"]
    assert hostsfile.best_domain(st) == "box.htb"


def test_redirection_sur_plusieurs_ports():
    scan = [HostName("box.htb", IP, "redirection HTTP port 8080", "domain"),
            HostName("box.htb", IP, "redirection HTTP port 80", "domain")]
    st = box(*scan)
    merge_hostnames(st, scan)                 # deuxième scan : rien de plus
    assert exploits.aim(st, [f"http://{IP}/"]) and exploits.aim(st, [f"http://{IP}:8080/"])
    assert st.hostnames[0].source == "redirection HTTP port 8080, redirection HTTP port 80"


# ── Lancer un script : prévenir, puis viser ce qui a été choisi ───────────────

@pytest.fixture
def launched(monkeypatch):
    """Les commandes parties. Rien n'est vraiment lancé."""
    commands = []

    async def start(self, ws, tool, argv, out_base, *, extra_env=None, use_pty=None):
        commands.append(argv)
        return Job(id="x1", workspace=ws.name, tool=tool.id, tool_name=tool.name, argv=argv, started=time.time(),
                   status="running")
    monkeypatch.setattr(JobManager, "start", start)
    return commands


@pytest.fixture
def client(launched):
    """La box, son site qui renvoie vers box.htb (présent dans /etc/hosts), et un PoC web dans l'Atelier."""
    hostsfile.HOSTS_PATH.write_text(f"{IP} box.htb\n", encoding="utf-8")
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": IP})

        def seed(st):
            st.urls = [f"http://{IP}"]
            merge_hostnames(st, [HostName("box.htb", IP, "redirection HTTP port 80", "domain")])
        Workspace("box").update(seed)
        c.put("/api/workspaces/box/exploits/poc.py", headers=H, json={"content": WEB})
        yield c


def run(client, args, **body):
    r = client.post("/api/workspaces/box/exploits/poc.py/run", headers=H, json={"args": args, **body})
    assert r.status_code == 200, r.text
    return r.json()


def test_lancer_sur_l_ip_previent_sans_rien_lancer(client, launched):
    r = run(client, f"--target http://{IP}/app {{lhost}}", interpreter="python3")
    assert r["redirect"]["names"] == ["box.htb"] and r["redirect"]["ready"]
    assert "id" not in r and launched == []


def test_choisir_le_nom(client, launched):
    assert run(client, f"--target http://{IP}/app", aim="name")["id"]
    assert launched[0][-2:] == ["--target", "http://box.htb/app"]


def test_garder_l_ip(client, launched):
    assert run(client, f"--target http://{IP}/app", aim="ip")["id"]
    assert launched[0][-1] == f"http://{IP}/app"


def test_choisir_le_nom_ne_suffit_pas_s_il_ne_mene_pas_a_la_box(client, launched):
    hostsfile.HOSTS_PATH.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    assert not run(client, f"http://{IP}/", aim="name")["redirect"]["ready"]
    assert launched == []


def test_arguments_a_garder_dans_le_champ(client):
    """Le champ passe sur le nom, et garde ses variables : {lhost} change avec le VPN."""
    r = run(client, "--target http://{target}/ --lhost {lhost} -c 'id; ls'")
    assert r["redirect"]["args"] == "--target http://box.htb/ --lhost '{lhost}' -c 'id; ls'"


def test_url_vise_le_nom_sans_rien_demander(client, launched):
    assert run(client, "-u {url}")["id"]
    assert launched[0][-1] == "http://box.htb"


def test_url_reste_sur_l_ip_si_le_nom_manque_dans_hosts(client, launched):
    hostsfile.HOSTS_PATH.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    assert "ajoute-le" in run(client, "-u {url}")["redirect"]["hint"]
    assert run(client, "-u {url}", aim="ip")["id"] and launched[0][-1] == f"http://{IP}"


# ── « Tenter l'accès » et « Adapter à la cible » : le port de la faille est connu ──

@pytest.fixture
def edb(client, tmp_path, monkeypatch):
    """Un exploit web d'Exploit-DB, proposé pour une faille du port 80 et une du port 8080."""
    script = tmp_path / "50000.py"
    script.write_text(WEB, encoding="utf-8")
    monkeypatch.setattr(exploits, "locate", lambda _id: script)
    Workspace("box").update(lambda st: st.findings.extend(
        Finding("cve", "faille web", cve=f"CVE-9999-{port:04}", host=IP, port=port, confidence="confirmé", detail="EDB-50000")
        for port in (80, 8080)))
    return client


def attempt(client, port, **body):
    r = client.post("/api/workspaces/box/access/attempt", headers=H,
                    json={"cve": f"CVE-9999-{port:04}", "host": IP, "port": port, **body})
    assert r.status_code == 200, r.text
    return r.json()


def test_tenter_l_acces_previent_puis_vise_le_nom(edb, launched):
    assert attempt(edb, 80)["redirect"]["names"] == ["box.htb"] and launched == []
    assert attempt(edb, 80, aim="name")["file"] == "50000.py"
    assert launched[0][-1] == "box.htb"


def test_tenter_l_acces_sur_un_port_qui_ne_redirige_pas(edb, launched):
    assert "redirect" not in attempt(edb, 8080)
    assert launched[0][-1] == IP


def adapt(client, name="poc.py", **params):
    r = client.get(f"/api/workspaces/box/exploits/{name}/adapt", headers=H, params=params)
    assert r.status_code == 200, r.text
    return {f["role"]: f["suggested"] for f in r.json()["fields"]}, " ".join(r.json()["notes"])


def test_adapter_un_exploit_web_propose_le_nom(client):
    client.put("/api/workspaces/box/exploits/poc.py", headers=H,
               json={"content": 'import requests\nRHOST = "127.0.0.1"\nurl = "http://127.0.0.1/"\n'})
    fields, notes = adapt(client)
    assert fields == {"rhost": "box.htb", "url": "http://box.htb"} and f"{IP} redirige vers box.htb" in notes
    assert adapt(client, port=8080)[0]["rhost"] == IP                       # ce site-là ne redirige pas
    hostsfile.HOSTS_PATH.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    fields, notes = adapt(client)
    assert fields == {"rhost": IP, "url": f"http://{IP}"} and "ajoute-le" in notes


def test_adapter_un_exploit_qui_ne_parle_pas_http(client):
    client.put("/api/workspaces/box/exploits/ftp.py", headers=H, json={"content": 'import socket\nRHOST = "127.0.0.1"\n'})
    fields, notes = adapt(client, "ftp.py")
    assert fields == {"rhost": IP} and "redirige" not in notes


# ── PoC lancé depuis les quêtes ───────────────────────────────────────────────

def test_poc_d_une_quete(client, launched, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name, path=None: "/usr/bin/python3")
    poc = Workspace("box").dir / "pocs" / "50000.py"
    poc.parent.mkdir()
    poc.write_text(f"#!/usr/bin/env python3\n{WEB}", encoding="utf-8")

    def go(args=IP, **body):
        return client.post("/api/workspaces/box/quests/exploit", headers=H, json={"path": str(poc), "args": args, **body})
    asked = go().json()["redirect"]
    assert asked["names"] == ["box.htb"] and asked["args"] == "box.htb" and launched == []
    # Le nom n'est pas dans le scope, mais il mène à l'IP qui y est : c'est elle qu'on atteint
    assert "box.htb" not in Workspace("box").load().scope
    assert go(aim="name").json()["id"] and launched[-1][-1] == "box.htb"
    assert go(aim="ip").json()["id"] and launched[-1][-1] == IP
    assert go("8.8.8.8", aim="name").status_code == 400 and len(launched) == 2      # le scope reste vérifié


# ── Pilote automatique : personne à qui demander ──────────────────────────────

@pytest.mark.parametrize("hosts, vise, dit", [
    (f"{IP} box.htb\n", "box.htb", "box.htb"),
    ("127.0.0.1 localhost\n", IP, "ajoute-le"),
])
def test_le_pilote_vise_le_nom_quand_il_mene_a_la_box(edb, launched, monkeypatch, hosts, vise, dit):
    async def finished(self, job_id):
        return None
    monkeypatch.setattr(JobManager, "wait", finished)
    hostsfile.HOSTS_PATH.write_text(hosts, encoding="utf-8")
    run_ = SimpleNamespace(log=[], jobs=[])
    runner = SimpleNamespace(jobs=JobManager(), _emit=lambda _run: None)
    assert asyncio.run(autopilot.attempt_access(runner, Workspace("box"), run_))
    assert launched[0][-1] == vise
    assert any(f"{IP} redirige vers box.htb" in line and dit in line for line in run_.log)
