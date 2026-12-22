"""Bugs trouvés lors de la vérification générale."""

import subprocess

import pytest

from chocoscan import kerberos, loot, quests, smbtools
from chocoscan.parsers import ffuf
from chocoscan.workspace import Workspace


def _ws():
    ws = Workspace("verif")
    ws.create("10.10.10.3")
    return ws


def test_butin_liste_les_sous_dossiers():
    ws = _ws()
    deep = ws.dir / "loot" / "smb" / "Data"
    deep.mkdir(parents=True)
    (deep / "web.config").write_text("x")
    assert [f["name"] for f in loot.listing(ws)] == ["smb/Data/web.config"]
    assert loot.path_in_loot(ws, "smb/Data/web.config") is not None


def test_noms_invalides_sans_plantage():
    ws = _ws()
    (ws.dir / "loot").mkdir(exist_ok=True)
    (ws.dir / "kerberos").mkdir(exist_ok=True)
    for bad in ("a\x00b", "é" * 300):
        assert loot.path_in_loot(ws, bad) is None
        assert kerberos.ticket_path(ws, bad) is None


def test_smb_echec_ne_passe_pas_pour_un_ancien_fichier(tmp_path, monkeypatch):
    dest = tmp_path / "a.txt"
    dest.write_text("ancien")
    monkeypatch.setattr(smbtools, "_run", lambda argv: subprocess.CompletedProcess(argv, 1, "", "NT_STATUS"))
    assert smbtools.download("h", "s", [], [], "a.txt", dest) is False
    assert dest.read_text() == "ancien"


@pytest.mark.parametrize("command", [*quests.WIN_PRIV_CMD.values(), *quests.WIN_CHECK_CMD.values()])
def test_commandes_windows_valides_en_powershell(command):
    sent = command.split("  #")[0]          # ce que « ▶ Shell » envoie (voir app.js)
    assert " & " not in sent and "%USERNAME%" not in sent and "2>nul" not in sent
    assert not any(line.startswith(("sc ", "msfvenom")) for line in sent.splitlines())


def test_ffuf_resultats_inattendus():
    assert ffuf.parse_json({"results": None}).findings == []
    assert ffuf.parse_json({"results": [None]}).findings == []
