"""Ce que les vrais outils acceptent : chaque cas vient d'une commande du catalogue refusée par l'outil installé."""
import shlex

import pytest

from chocoscan.registry import build_argv, load_registry

NT, LM = "31d6cfe0d16ae931b73c59d7e0c089c0", "aad3b435b51404eeaad3b435b51404ee"


def commande(tool_id, options=None, **values):
    reg = load_registry()
    tool = reg.tools[tool_id]
    return build_argv(tool, {**{v: "x" for v in tool.variables}, **reg.defaults, "target": "10.10.10.10", "user": "bob",
                             "domain": "box.htb", **values}, options)


@pytest.mark.parametrize("tool_id", ["impacket-psexec-hash", "impacket-wmiexec-hash", "secretsdump-hash"])
def test_pass_the_hash_avec_impacket(tool_id):
    # ChocoScan range le NT seul : impacket coupe la valeur sur « : » et plantait (« not enough values to unpack »)
    def donne(valeur):
        argv = commande(tool_id, hash=valeur)
        return argv[argv.index("-hashes") + 1]
    assert donne(NT) == f":{NT}"
    assert donne(f" {NT}\n") == f":{NT}"                                       # collé avec un espace
    assert donne(f":{NT}") == f":{NT}" and donne(f"{LM}:{NT}") == f"{LM}:{NT}"


def test_pass_the_hash_avec_evil_winrm():
    # Lui veut le NT seul : « Invalid hash format » avec un LM:NT
    for valeur in (NT, f":{NT}", f"{LM}:{NT}"):
        argv = commande("evil-winrm-hash", hash=valeur)
        assert argv[argv.index("-H") + 1] == NT


def test_hydra_n_attend_pas_dix_secondes():
    # Un hydra arrêté laisse hydra.restore : le suivant prévient, puis attend 10 s avant de commencer
    hydra = [t for t in load_registry().tools.values() if t.needs == "hydra"]
    assert len(hydra) >= 8
    assert [t.id for t in hydra if "-I" not in shlex.split(t.cmd)] == []


def test_katana_lit_robots_et_sitemap():
    # « robotstxt,sitemapxml » : « invalid value for flag -kf », et le parcours ne commençait pas
    argv = commande("katana", ["known"])
    assert argv[argv.index("-kf") + 1] in ("all", "robotstxt", "sitemapxml")


def test_sans_tls_avec_les_deux_clients_mysql():
    # Le client de MySQL ne connaît plus --skip-ssl (celui de MariaDB, si) : « loose » le fait passer outre
    assert "--loose-skip-ssl" in commande("mysql-client", ["nossl"])
