import os
import threading

import pytest

from chocoscan import filecache
from chocoscan.workspace import (DomUser, Finding, Service, Workspace, check_scope,
                                 host_in_scope, merge_results)


def test_create_and_reload():
    ws = Workspace("htb-box")
    ws.create("10.10.11.5", domain="box.htb")
    st = ws.load()
    assert st.scope == ["10.10.11.5", "box.htb"]
    assert Workspace.list_all() == ["htb-box"]


@pytest.mark.parametrize("name", ["../etc", "a/b", "", "x" * 65])
def test_invalid_names_rejected(name):
    with pytest.raises(ValueError):
        Workspace(name)


@pytest.mark.parametrize("host,ok", [
    ("10.10.11.5", True), ("10.10.11.6", False), ("10.10.10.0/24", True),
    ("box.htb", True), ("dev.box.htb", True), ("evilbox.htb", False), ("google.com", False),
])
def test_scope(host, ok):
    assert host_in_scope(host, ["10.10.11.5", "10.10.10.0/24", "box.htb"]) is ok


def test_check_scope_blocks_out_of_scope_url_and_options():
    with pytest.raises(PermissionError):
        check_scope({"url": "http://8.8.8.8/"}, ["10.10.11.5"])
    with pytest.raises(PermissionError):
        check_scope({"target": "-iL /etc/passwd"}, ["10.10.11.5"])
    with pytest.raises(ValueError):
        check_scope({"query": "--update"}, ["10.10.11.5"])
    check_scope({"url": "http://dev.box.htb:8080/x", "target": "10.10.11.5"}, ["10.10.11.5", "box.htb"])


def test_merge_deduplicates_and_enriches():
    ws = Workspace("m")
    st = ws.create("10.0.0.1")
    merge_results(st, services=[Service("10.0.0.1", 80, name="http")],
                  urls=["http://10.0.0.1"], findings=[Finding("x", "a")])
    merge_results(st, services=[Service("10.0.0.1", 80, name="http", product="nginx", version="1.18")],
                  urls=["http://10.0.0.1"], findings=[Finding("x", "a")])
    assert len(st.services) == 1 and st.services[0].product == "nginx"
    assert st.urls == ["http://10.0.0.1"] and len(st.findings) == 1


def test_state_from_other_version_still_loads():
    """Un state.json écrit par une autre version (champ en plus) ne doit pas rendre la cible illisible."""
    import json
    ws = Workspace("autre-version")
    ws.create("10.10.11.5")
    p = ws.state_file
    d = json.loads(p.read_text())
    d["champ_futur"] = {"x": 1}
    d["services"] = [{"host": "10.10.11.5", "port": 80, "protocol": "tcp", "nouveau": True}]
    p.write_text(json.dumps(d))
    st = ws.load()
    assert st.target == "10.10.11.5"
    assert st.services[0].port == 80


# ── Fichiers lus pendant qu'ils s'écrivent ────────────────────────────────────

def test_windows_refuse_un_instant_de_remplacer_la_fiche(monkeypatch):
    """Sous Windows, on ne remplace pas un fichier qu'un autre fil est en train de lire : les résultats du job étaient perdus."""
    ws = Workspace("box")
    ws.create("10.10.10.3")
    vrai, refus = os.replace, []

    def occupe(src, dst):
        if len(refus) < 3:
            refus.append(dst)
            raise PermissionError(13, "Accès refusé")
        vrai(src, dst)
    monkeypatch.setattr(os, "replace", occupe)
    monkeypatch.setattr(filecache, "WINDOWS", True, raising=False)
    ws.update(lambda st: setattr(st, "notes", "gardée"))
    assert len(refus) == 3 and ws.load().notes == "gardée"


def test_lire_la_fiche_pendant_qu_un_job_l_ecrit():
    ws = Workspace("box")
    ws.create("10.10.10.3")
    ws.update(lambda st: st.findings.extend(Finding(source="ffuf", title=f"/p{i}", detail="x" * 300) for i in range(800)))
    fini, erreurs = threading.Event(), []

    def lire():
        while not fini.is_set():
            try:
                assert len(ws.load().findings) == 800
            except Exception as e:
                erreurs.append(repr(e))
    fils = [threading.Thread(target=lire) for _ in range(3)]
    for f in fils:
        f.start()
    try:
        for i in range(60):
            ws.update(lambda st, i=i: setattr(st, "notes", str(i)))
    finally:
        fini.set()
        for f in fils:
            f.join()
    assert erreurs == [] and ws.load().notes == "59"


def test_les_listes_des_outils_ne_sont_reecrites_que_si_elles_changent():
    ws = Workspace("box")
    ws.create("10.10.10.3")
    ws.update(lambda st: (st.users.append(DomUser(name="alice")), st.urls.append("http://10.10.10.3")))
    listes = (ws.users_file, ws.subdomains_file, ws.urls_file)
    for f in listes:
        os.utime(f, (1, 1))
    ws.update(lambda st: setattr(st, "notes", "x"))
    assert [f.stat().st_mtime for f in listes] == [1, 1, 1]
    ws.update(lambda st: st.users.append(DomUser(name="bob")))
    assert ws.users_file.read_text().split() == ["alice", "bob"] and ws.urls_file.stat().st_mtime == 1


@pytest.mark.skipif(os.name == "nt", reason="Windows ne remplace pas un fichier ouvert")
def test_un_outil_qui_lit_une_liste_la_lit_entiere():
    """kerbrute ou hydra en cours pendant qu'un autre job trouve un compte : la liste était vidée puis réécrite sous ses yeux."""
    ws = Workspace("box")
    ws.create("10.10.10.3")
    ws.update(lambda st: st.users.extend(DomUser(name=f"u{i}") for i in range(3000)))
    with open(ws.users_file) as liste:
        assert liste.readline() == "u0\n"
        ws.update(lambda st: setattr(st, "users", [DomUser(name="autre")]))
        assert len(liste.read().split()) == 2999


def test_patient_reessaie_un_remplacement_refuse_sous_windows(monkeypatch):
    """Sous Windows, remplacer un fichier qu'un autre fil lit est refusé un instant : on réessaie au lieu d'abandonner."""
    monkeypatch.setattr(filecache, "WINDOWS", True)
    appels = {"n": 0}

    def action():
        appels["n"] += 1
        if appels["n"] < 3:
            raise PermissionError("[WinError 5] occupé")
        return "ok"
    assert filecache.patient(action) == "ok" and appels["n"] == 3


def test_read_text_windows_ouvre_en_partageant_la_suppression(monkeypatch, tmp_path):
    """La lecture passe par l'ouverture FILE_SHARE_DELETE : c'est elle qui laisse swap() remplacer le fichier
    pendant qu'on le lit. Sous Linux on remplace l'ouverture Win32 par un os.open normal, juste pour tester le branchement."""
    f = tmp_path / "state.json"
    f.write_text("héllo", encoding="utf-8")
    vus = []
    monkeypatch.setattr(filecache, "WINDOWS", True)
    monkeypatch.setattr(filecache, "_win_shared_fd", lambda p, flags: (vus.append(str(p)), os.open(p, os.O_RDONLY))[1])
    assert filecache.read_text(f) == "héllo" and vus == [str(f)]


def test_read_text_windows_se_rabat_sur_une_lecture_normale(monkeypatch, tmp_path):
    """Si l'ouverture partagée est indisponible (API absente), on lit quand même le fichier."""
    f = tmp_path / "state.json"
    f.write_text("secours", encoding="utf-8")
    monkeypatch.setattr(filecache, "WINDOWS", True)

    def indispo(p, flags):
        raise AttributeError("pas de CreateFileW ici")
    monkeypatch.setattr(filecache, "_win_shared_fd", indispo)
    assert filecache.read_text(f) == "secours"
