"""« Rechercher » : les lectures réseau dans le shell, la carte, et les playbooks des onglets."""
from fastapi.testclient import TestClient

from chocoscan import pivot
from chocoscan.registry import load_registry
from chocoscan.server import create_app


def test_lectures_reseau_une_commande_par_ligne():
    for os_name in ("linux", "windows"):
        cmds = pivot.search_commands(os_name)
        assert cmds and all("\n" not in c for c in cmds)
    assert all(" & " not in c for c in pivot.search_commands("windows"))   # PowerShell les accepte


def test_un_hote_avec_docker_n_est_pas_un_conteneur():
    hote = "eth0 UP 10.10.11.5/24\ndocker0 DOWN 172.17.0.1/16\n"
    echo = "$ ls -la /.dockerenv 2>/dev/null; echo '[!] conteneur'; getent hosts host.docker.internal\n"
    assert pivot.parse_network(hote + echo)["container"] is False
    for vrai in ("[!] conteneur\n", "-rwxr-xr-x 1 root root 0 Jan  1 00:00 /.dockerenv\n", "12:pids:/docker/abc123\n"):
        assert pivot.parse_network(vrai)["container"] is True


def test_chaque_onglet_de_recherche_a_son_playbook():
    reg = load_registry()
    phases = {p.phase for p in reg.playbooks.values()}
    assert {"osint", "recon", "enum", "ad", "exploits", "access", "cloud"} <= phases


def test_recherche_de_pivot_sans_shell(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    with TestClient(create_app("t")) as c:
        h = {"X-Token": "t"}
        assert c.post("/api/workspaces", headers=h, json={"name": "box", "target": "10.10.11.5"}).status_code == 201
        r = c.post("/api/workspaces/box/pivot/search", headers=h)
        assert r.status_code == 409 and "shell" in r.json()["detail"]
