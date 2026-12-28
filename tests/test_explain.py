"""« Que fait cette commande ? » : chaque morceau des commandes du registre a son texte."""
from fastapi.testclient import TestClient

from chocoscan.explain import explain
from chocoscan.registry import load_registry
from chocoscan.server import create_app


def parts(tool_id, values=None, options=None, mode="ctf", **kw):
    reg = load_registry()
    tool = reg.tools[tool_id]
    vals = {v: f"V_{v}" for v in tool.variables} | {"out": "JOB", "out_dir": "DIR", "out_name": "JOB"} | (values or {})
    return {e["part"]: e["text"] for e in explain(tool, vals, options, mode, **kw)}


def test_nmap_morceau_par_morceau():
    got = parts("nmap-quick", {"target": "10.10.11.5"})
    assert got["-sV"] and got["-sC"]                                    # options cochées : leur libellé
    assert got["-oX JOB.xml"].startswith("écrit le résultat")
    assert got["-T4"].startswith("Mode CTF : rythme rapide")
    assert got["10.10.11.5"] == "la cible"


def test_drapeau_et_valeur_restent_ensemble():
    got = parts("ffuf-vhosts", {"url": "http://10.10.11.5", "domain": "box.htb", "wordlist_vhosts": "/w.txt"})
    assert "vhosts" in got["-H 'Host: FUZZ.box.htb'"]
    assert got["-w /w.txt"] == "la liste de mots essayés"


def test_aucun_morceau_sans_explication():
    reg = load_registry()
    muets = [(t.id, part) for t in reg.tools.values() for mode in ("ctf", "reel")
             for part, text in parts(t.id, mode=mode).items() if not text]
    assert muets == []


def test_le_debit_du_programme_est_explique_dans_tous_les_modes():
    """Fiche en bug bounty, outil lancé en mode CTF : la commande est ralentie quand même, l'explication le dit."""
    rapide = parts("ffuf-dirs", {"url": "http://x", "wordlist_dirs": "/w.txt"}, mode="ctf")
    lent = parts("ffuf-dirs", {"url": "http://x", "wordlist_dirs": "/w.txt"}, mode="ctf", rate=5)
    assert "-rate 5" not in rapide and "-rate 5" in lent


def test_l_apercu_renvoie_le_detail(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    with TestClient(create_app("t")) as c:
        h = {"X-Token": "t"}
        c.post("/api/workspaces", headers=h, json={"name": "box", "target": "10.10.11.5"})
        r = c.post("/api/workspaces/box/jobs", headers=h, json={"tool": "nmap-quick", "preview": True}).json()
        assert r["explain"][0]["part"] == "nmap" and r["explain"][0]["text"]
