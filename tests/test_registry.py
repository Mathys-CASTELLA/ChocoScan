import os

import pytest

from chocoscan.registry import build_argv, load_registry


def test_registry_loads_and_is_consistent():
    reg = load_registry()
    assert len(reg.tools) >= 20
    for t in reg.tools.values():
        assert t.phase in reg.phases
        assert t.name and t.cmd and t.help, t.id


def test_values_never_split_into_extra_arguments():
    reg = load_registry()
    argv = build_argv(reg.get("searchsploit"), {"query": "apache 2.4; rm -rf /", "out": "/x"})
    assert argv == ["searchsploit", "-j", "apache 2.4; rm -rf /"]


def test_quoted_template_argument_is_kept_whole():
    reg = load_registry()
    argv = build_argv(reg.get("ffuf-vhosts"), {
        "url": "http://box.htb", "domain": "box.htb", "wordlist_vhosts": "/w.txt", "out": "/tmp/j"})
    assert "Host: FUZZ.box.htb" in argv
    assert argv[argv.index("-u") + 1] == "http://box.htb"


def test_missing_variable_is_reported():
    reg = load_registry()
    with pytest.raises(ValueError, match="target"):
        build_argv(reg.get("nmap-quick"), {"out": "/x"})


@pytest.mark.parametrize("tool, user, domain, attendu", [
    # Compte lu dans un fichier GPP (box Active) : le domaine est déjà dans la commande
    ("kerberoast", "active.htb\\SVC_TGS", "active.htb", "active.htb/SVC_TGS:pw"),
    ("kerberoast", "active.htb\\SVC_TGS", "", "active.htb/SVC_TGS:pw"),      # domaine de la fiche inconnu
    ("kerberoast", "SEQUEL\\sql_svc", "sequel.htb", "sequel.htb/sql_svc:pw"),   # Kerberos veut le nom DNS
    ("certipy-find", "jdoe@corp.local", "corp.local", "jdoe@corp.local"),
    ("bloodhound", "CORP\\jdoe", "corp.local", "jdoe"),
    # Connexion à une machine : le domaine du compte, qui peut être un compte local
    ("impacket-psexec", "BOX\\administrateur", "corp.local", "BOX/administrateur:pw@10.10.10.100"),
    ("secretsdump", "active.htb\\SVC_TGS", "active.htb", "active.htb/SVC_TGS:pw@10.10.10.100"),
    ("mssql-client", "ARCHETYPE\\sql_svc", "", "ARCHETYPE/sql_svc:pw@10.10.10.100"),
    ("mssql-client", "sa", "", "sa:pw@10.10.10.100"),
    # Ces outils lisent eux-mêmes « DOMAINE\compte »
    ("nxc-smb", "CORP\\jdoe", "corp.local", "CORP\\jdoe"),
    ("evil-winrm", "CORP\\jdoe", "corp.local", "CORP\\jdoe"),
])
def test_compte_ecrit_avec_son_domaine(tool, user, domain, attendu):
    argv = build_argv(load_registry().get(tool), {"user": user, "domain": domain, "password": "pw", "out": "/x",
                                                  "target": "10.10.10.100"})
    assert attendu in argv, argv


def test_enum4linux_la_cible_n_est_pas_prise_pour_la_taille_des_lots():
    """« enum4linux-ng -A -R 10.10.10.10 » : -R [BULK_SIZE] avalait la cible (aide de l'outil sur kali.org)."""
    argv = build_argv(load_registry().get("enum4linux"), {"target": "10.10.10.10", "out": "/x"}, ["all", "rid"])
    assert argv[argv.index("-R") + 1:argv.index("-R") + 2] == [] and "10.10.10.10" in argv


def test_pivot_phase_and_tools():
    reg = load_registry()
    assert reg.phases.get("pivot") == "Pivot"
    pivot = {t.id for t in reg.tools.values() if t.phase == "pivot"}
    assert {"chisel-server", "ligolo-proxy", "sshuttle", "ssh-socks"} <= pivot
    # Le proxy ligolo tourne côté attaquant et crée une interface TUN : root requis.
    assert reg.get("ligolo-proxy").root


def test_pivot_values_stay_single_arguments():
    reg = load_registry()
    # Un sous-réseau piégé reste un seul argument : pas de shell, pas d'injection.
    argv = build_argv(reg.get("sshuttle"),
                      {"user": "bob", "target": "10.10.10.5", "pivot_subnet": "172.16.0.0/24; id"})
    assert argv[:3] == ["sshuttle", "-r", "bob@10.10.10.5"]
    assert "172.16.0.0/24; id" in argv


def test_tilde_is_expanded(monkeypatch):
    monkeypatch.setenv("HOME", "/home/choco")
    monkeypatch.setenv("USERPROFILE", "C:\\Users\\choco")      # Windows lit USERPROFILE
    reg = load_registry()
    argv = build_argv(reg.get("serve-peas"), {"http_port": "8000", "peas_dir": "~/tools"})
    assert argv[-1] == ("C:\\Users\\choco\\tools" if os.name == "nt" else "/home/choco/tools")
