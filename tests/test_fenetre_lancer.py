"""La fenêtre Lancer : chaque champ a un nom lisible, et un champ indispensable resté vide bloque le lancement."""
import re

import pytest
from fastapi.testclient import TestClient
from ui_source import JS

from chocoscan.registry import load_registry
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

H = {"X-Token": "t"}


def test_chaque_champ_a_un_nom_lisible():
    # « pfx_file », « db_port »… : 22 champs s'affichaient avec leur nom interne
    noms = set(re.findall(r'(\w+): "', JS.split("const LABELS = {", 1)[1].split("};", 1)[0]))
    champs = {v for t in load_registry().tools.values() for v in t.to_dict()["variables"]}
    assert champs - noms == set()


@pytest.fixture
def lancer(monkeypatch):
    """Demande au serveur la commande d'un outil (ou son lancement) sur une box sans domaine."""
    monkeypatch.setattr("chocoscan.registry.Tool.installed", property(lambda self: False))   # rien ne part pour de vrai
    Workspace("box").create("10.10.10.3")
    with TestClient(create_app("t"), raise_server_exceptions=False) as c:
        def demande(tool, preview=True, **values):
            return c.post("/api/workspaces/box/jobs", headers=H, json={"tool": tool, "values": values, "preview": preview})
        yield demande


@pytest.mark.parametrize("tool, vides", [
    ("evil-winrm-hash", ["hash"]), ("hashcat", ["hash_mode", "hashfile"]), ("ssh-key", ["ssh_key"]),
    ("certipy-req", ["domain", "ca_name", "template"]), ("aircrack", ["capture"]), ("responder", ["net_iface"]),
    ("secretsdump-local", ["sam_file", "system_file"]),
    ("kerbrute-users", ["domain"]), ("ffuf-vhosts", ["domain"]), ("rsync-grab", ["module"]), ("upload-probe", ["form_url", "field"])])
def test_un_champ_indispensable_vide_est_signale(lancer, tool, vides):
    # « evil-winrm -H '' » se lançait, et l'outil répondait par une erreur en anglais
    champs = dict.fromkeys([*vides, "upload_dir", "fields"], "")
    assert lancer(tool, **champs).json()["empty"] == vides
    r = lancer(tool, preview=False, **champs)
    assert r.status_code == 400 and r.json()["detail"].startswith(("À remplir", "Indique le chemin du fichier"))


@pytest.mark.parametrize("tool, vides", [
    ("nxc-smb", ["user", "password"]), ("smb-grab", ["share", "user", "password"]), ("k8s-api", ["k8s_token"]),
    ("web-probe", ["page", "data"]), ("crack-file", ["kind"]), ("impacket-psexec", ["domain"])])
def test_les_champs_facultatifs_peuvent_rester_vides(lancer, tool, vides):
    # Session anonyme, tous les partages, compte local d'une machine hors domaine…
    assert set(lancer(tool, loot_file="/tmp/x.zip", **dict.fromkeys(vides, "")).json()["empty"]) == set()


def test_le_dossier_des_documents_est_rempli_sans_passer_par_l_onglet_osint(lancer):
    # Fenêtre ouverte par Ctrl+K : le champ est encore vide, la commande partait avec « --dir '' »
    assert "documents" in lancer("osint-meta", docs_dir="").json()["command"]


def test_un_outil_qui_lit_les_urls_attend_d_en_connaitre(lancer):
    # nuclei partait sur une liste vide et finissait par « 0 résultat » : rien n'avait été testé
    r = lancer("nuclei", preview=False)
    assert r.status_code == 400 and "Aucune URL" in r.json()["detail"]
    assert any("Aucune URL" in w for w in lancer("nuclei").json()["warnings"])       # la fenêtre montre la commande, et prévient
    Workspace("box").update(lambda st: st.urls.append("http://10.10.10.3"))
    assert lancer("nuclei").json()["warnings"] == []
