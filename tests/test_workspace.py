import os
import time
import threading
from pathlib import Path

import pytest

from chocoscan import filecache
from chocoscan.server import create_app
from chocoscan.workspace import (Cred, DomUser, Finding, Service, State, Workspace, check_scope,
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


# Un nom lu dans une page de la cible finit dans des commandes à copier et dans msfconsole
@pytest.mark.parametrize("host", ["x;id;.box.htb", "$(id).box.htb", "a b.box.htb", "x'.box.htb", "a\n.box.htb", "x/y.box.htb"])
def test_un_nom_avec_des_caracteres_de_commande_n_est_jamais_dans_le_scope(host):
    assert host_in_scope(host, ["box.htb"]) is False
    with pytest.raises(PermissionError):
        check_scope({"target": host}, ["box.htb"])


def test_un_nom_avec_un_souligne_reste_dans_le_scope():
    assert host_in_scope("_ldap._tcp.dc-01.box.htb", ["box.htb"])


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


@pytest.mark.skipif(os.name == "nt", reason="Windows ne remplace pas un fichier ouvert : garantie propre à Linux")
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
            time.sleep(0.001)      # un outil relit la liste par à-coups, pas en continu sans jamais lâcher le fichier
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


def test_read_text_relit_apres_un_refus_sous_windows(monkeypatch, tmp_path):
    """Sous Windows, lire pile pendant le remplacement est refusé un instant : read_text réessaie et finit par lire."""
    f = tmp_path / "state.json"
    f.write_text("contenu", encoding="utf-8")
    monkeypatch.setattr(filecache, "WINDOWS", True)
    vrai_read, essais = type(f).read_text, {"n": 0}

    def parfois_occupe(self, *a, **k):
        essais["n"] += 1
        if essais["n"] < 3:
            raise PermissionError("[WinError 5] occupé")
        return vrai_read(self, *a, **k)
    monkeypatch.setattr(type(f), "read_text", parfois_occupe)
    assert filecache.read_text(f) == "contenu" and essais["n"] == 3


def test_sauver_la_fiche_ne_perd_rien_si_le_remplacement_est_refuse(monkeypatch):
    """Windows peut refuser de remplacer la fiche qu'un autre fil lit : on l'écrit alors en place plutôt que de perdre le job."""
    ws = Workspace("box")
    ws.create("10.10.10.3")

    def refuse(tmp, path):
        raise PermissionError(13, "Accès refusé")
    monkeypatch.setattr(filecache, "swap", refuse)
    ws.update(lambda st: setattr(st, "notes", "gardée malgré le refus"))
    assert ws.load().notes == "gardée malgré le refus"
    assert not ws.state_file.with_suffix(".tmp").exists()      # le fichier temporaire ne traîne pas


@pytest.mark.skipif(os.name == "nt", reason="droits Unix")
def test_le_dossier_de_chocoscan_est_ferme_aux_autres_comptes(tmp_path, monkeypatch):
    """Les fiches contiennent des mots de passe en clair, et le dossier était lisible par toute la machine."""
    old = tmp_path / "moi" / ".chocoscan"                    # créé par une version précédente
    old.mkdir(parents=True, mode=0o755)
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "moi")
    monkeypatch.delenv("CHOCOSCAN_HOME")
    create_app("t")
    assert old.stat().st_mode & 0o777 == 0o700

    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path / "neuf"))
    Workspace("box").create("10.10.10.5")
    assert (tmp_path / "neuf").stat().st_mode & 0o777 == 0o700

    shared = tmp_path / "partage"                            # dossier choisi par l'utilisateur : ses droits restent
    shared.mkdir()
    shared.chmod(0o755)
    monkeypatch.setenv("CHOCOSCAN_HOME", str(shared))
    create_app("t")
    assert shared.stat().st_mode & 0o777 == 0o755


def test_une_fiche_complete_ou_ancienne_donne_les_memes_objets():
    """Les lignes complètes sont lues par un raccourci : même résultat qu'une ligne à laquelle il manque des champs."""
    st = State(name="box", target="10.10.10.5", findings=[Finding(source="ffuf", title="/admin", url="http://box/admin")],
               creds=[Cred(id="c1", user="bob", secret="x")])
    full = State.from_dict(st.to_dict())
    old = st.to_dict()
    old["findings"] = [{"source": "ffuf", "title": "/admin", "url": "http://box/admin", "champ_inconnu": 1}]
    assert full == st and State.from_dict(old).findings == st.findings
    full.findings[0].title = "changé"                  # deux lectures ne partagent rien
    assert State.from_dict(st.to_dict()).findings[0].title == "/admin"
