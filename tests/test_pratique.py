"""Confort en CTF : LHOST choisi une fois, alerte VPN, box redémarrée avec une autre IP."""
import pytest
from fastapi.testclient import TestClient

from chocoscan import revshells, routes
from chocoscan.server import create_app
from chocoscan.sessions import list_saves
from chocoscan.workspace import Cred, Finding, HostName, Service, State, Workspace, retarget

H = {"X-Token": "t"}
ETH = {"iface": "eth0", "ip": "10.0.2.15", "prefix": 24}
TUN = {"iface": "tun0", "ip": "10.10.14.7", "prefix": 23}


# ── LHOST ────────────────────────────────────────────────────────────────────

def test_lire_les_interfaces(monkeypatch):
    out = ("1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0@if3    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0\n"
           "5: tun0    inet 10.10.14.7 peer 10.10.14.8/32 scope global tun0\n")
    monkeypatch.setattr(revshells.subprocess, "run", lambda *a, **k: type("P", (), {"stdout": out})())
    assert revshells.interfaces() == [ETH, {"iface": "tun0", "ip": "10.10.14.7", "prefix": 32}]
    assert revshells.detect_lhost() == "10.10.14.7"


@pytest.mark.parametrize("saved, target, addrs, kind", [
    ("", "10.10.11.5", [ETH, TUN], None),                      # automatique, VPN monté
    ("10.10.14.7", "10.10.11.5", [ETH, TUN], None),
    ("", "10.10.11.5", [ETH], "vpn"),                          # VPN coupé
    ("10.10.14.3", "10.10.11.5", [ETH, TUN], "perime"),        # tun0 a changé d'adresse
    ("10.0.2.15", "10.129.3.4", [ETH, TUN], "pas-vpn"),        # enregistré avant de lancer le VPN
    ("10.0.2.15", "192.168.56.10", [ETH, TUN], None),          # lab local : eth0 est peut-être juste
    ("", "10.0.2.40", [ETH], None),                            # cible sur le réseau local
    ("kali.local", "box.htb", [ETH], None),                    # noms : rien à vérifier
    ("127.0.0.1", "127.0.0.1", [ETH], None),                   # lab sur la machine
    ("10.10.14.3", "10.10.11.5", [], None),                    # adresses illisibles (Windows)
])
def test_quand_le_lhost_cloche(saved, target, addrs, kind):
    warning = revshells.lhost_warning(saved, target, addrs)
    assert (warning and warning["kind"]) == kind


def test_api_lhost(monkeypatch):
    monkeypatch.setattr(routes.access, "interfaces", lambda: [ETH, TUN])
    monkeypatch.setattr(routes.access, "detect_lhost", lambda: "10.10.14.7")
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
        url = "/api/workspaces/box/lhost"
        assert c.get(url, headers=H).json()["lhost"] == "10.10.14.7"
        assert c.patch("/api/workspaces/box", headers=H, json={"lhost": "10.10.14.3"}).status_code == 200
        info = c.get(url, headers=H).json()
        assert (info["lhost"], info["saved"], info["warning"]["kind"]) == ("10.10.14.3", "10.10.14.3", "perime")
        c.patch("/api/workspaces/box", headers=H, json={"lhost": ""})            # retour à l'automatique
        assert c.get(url, headers=H).json()["saved"] == ""
        for bad in ("1.2.3.4; id", "$(id)", "a b"):                               # va dans des commandes
            assert c.patch("/api/workspaces/box", headers=H, json={"lhost": bad}).status_code == 400, bad
        assert c.get(url).status_code in (401, 403)


# ── La box a une nouvelle IP ─────────────────────────────────────────────────

def test_seule_l_adresse_entiere_change():
    st = State("box", "10.10.10.5", scope=["10.10.10.5", "box.htb"], urls=["http://10.10.10.5:8080/x", "http://10.10.10.50/"],
               services=[Service("10.10.10.5", 80), Service("10.10.10.50", 80)],
               findings=[Finding("ffuf", "page", url="http://10.10.10.5/admin", host="10.10.10.5", port=80,
                                 proofs=[{"excerpt": "10.10.10.5"}])],
               hostnames=[HostName("box.htb", "10.10.10.5")], quest_done=["entry:cve:X:10.10.10.5:80"],
               creds=[Cred(id="c", user="bob", secret="pw")], notes="vu sur 10.10.10.5")
    retarget(st, "10.10.11.9")
    assert st.target == "10.10.11.9" and st.scope == ["10.10.11.9", "box.htb"]
    assert st.urls == ["http://10.10.11.9:8080/x", "http://10.10.10.50/"]
    assert [s.host for s in st.services] == ["10.10.11.9", "10.10.10.50"]
    assert st.findings[0].url == "http://10.10.11.9/admin" and st.findings[0].host == "10.10.11.9"
    assert st.hostnames[0].ip == "10.10.11.9" and st.quest_done == ["entry:cve:X:10.10.11.9:80"]
    assert st.notes == "vu sur 10.10.10.5" and st.findings[0].proofs == [{"excerpt": "10.10.10.5"}]


def test_changer_l_ip_garde_tout_et_sauvegarde_avant():
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.5"})
        ws = Workspace("box")
        ws.update(lambda st: st.creds.append(Cred(id="c", user="bob", secret="pw")))
        ws.add_endpoints(["http://10.10.10.5/a"])
        assert c.patch("/api/workspaces/box", headers=H, json={"target": "pas une cible !"}).status_code == 400
        assert c.patch("/api/workspaces/box", headers=H, json={"target": "10.10.10.5"}).status_code == 200
        assert not list_saves("box")                                              # rien n'a changé
        r = c.patch("/api/workspaces/box", headers=H, json={"target": "10.10.11.9"})
        assert r.status_code == 200, r.text
        st = ws.load()
        assert st.target == "10.10.11.9" and st.scope == ["10.10.11.9"] and st.creds[0].user == "bob"
        assert st.journal[0].kind == "start" and "10.10.11.9" in st.journal[-1].text
        assert ws.endpoints() == ["http://10.10.11.9/a"]
        assert len(list_saves("box")) == 1


def test_pas_de_changement_d_ip_pendant_qu_un_job_tourne(monkeypatch):
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.5"})
        monkeypatch.setattr(c.app.state.jobs, "busy", lambda *a: True)
        assert c.patch("/api/workspaces/box", headers=H, json={"target": "10.10.11.9"}).status_code == 409
        assert Workspace("box").load().target == "10.10.10.5"


# ── Les outils ajoutés ───────────────────────────────────────────────────────

def test_les_fichiers_rapatries_sont_pre_remplis_et_exiges():
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.5"})
        run = lambda tool, **v: c.post("/api/workspaces/box/jobs", headers=H,  # noqa: E731
                                       json={"tool": tool, "values": v, "preview": True}).json()["command"]
        r = c.post("/api/workspaces/box/jobs", headers=H, json={"tool": "secretsdump-local", "values": {"sam_file": ""}})
        assert r.status_code == 400 and "sam.save" in r.json()["detail"]
        loot = Workspace("box").dir / "loot"
        loot.mkdir(exist_ok=True)
        for name in ("sam.save", "system.save", "shadow"):
            (loot / name).write_bytes(b"x")
        assert str(loot / "sam.save") in run("secretsdump-local", sam_file="")
        assert str(loot / "shadow") in run("shadow-crack")
        assert "/tmp/autre" in run("shadow-crack", shadow_file="/tmp/autre")


def test_sherlock_refuse_un_pseudo_qui_serait_une_option():
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.5"})
        for bad in ("--proxy=x", "a b", ""):
            r = c.post("/api/workspaces/box/jobs", headers=H,
                       json={"tool": "osint-sherlock", "values": {"pseudo": bad}, "preview": True})
            assert r.status_code == 400, bad
        ok = c.post("/api/workspaces/box/jobs", headers=H,
                    json={"tool": "osint-sherlock", "values": {"pseudo": "root.me_fan"}, "preview": True})
        assert ok.json()["command"].startswith("sherlock root.me_fan")
