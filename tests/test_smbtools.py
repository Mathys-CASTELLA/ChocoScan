"""Énumération SMB : outil « smb-grab » qui rapatrie les fichiers d'un partage dans loot/."""

import pytest

from chocoscan import smbtools
from chocoscan.registry import build_argv, load_registry


# ── Analyse de la sortie smbclient ────────────────────────────────────────────

def test_parse_shares_g_format():
    out = "Disk|Public|Docs internes\nDisk|Prive|\nIPC|IPC$|IPC Service\nPrinter|HP|\n"
    shares = smbtools.parse_shares(out)
    assert [s["name"] for s in shares] == ["Public", "Prive"]
    assert shares[0]["comment"] == "Docs internes"


def test_parse_shares_table_fallback():
    out = (
        "\n\tSharename       Type      Comment\n"
        "\t---------       ----      -------\n"
        "\tPublic          Disk      Docs\n"
        "\tIPC$            IPC       IPC Service\n"
        "\tData            Disk\n"
    )
    assert [s["name"] for s in smbtools.parse_shares(out)] == ["Public", "Data"]


def test_parse_ls_files_and_dirs():
    out = (
        "  .                                   D        0  Tue Dec 22 14:48:37 2026\n"
        "  ..                                  D        0  Tue Dec 22 14:48:37 2026\n"
        "  id_rsa                              N        2  Tue Dec 22 14:48:37 2026\n"
        "  Sous dossier                        D        0  Tue Dec 22 14:48:37 2026\n"
        "  web.config                          N       25  Tue Dec 22 14:48:37 2026\n"
        "  secret.txt                          H       10  Tue Dec 22 14:48:37 2026\n"
    )
    files, dirs = smbtools.parse_ls(out)
    assert dirs == ["Sous dossier"]                      # « . » et « .. » exclus
    assert {f["name"] for f in files} == {"id_rsa", "web.config", "secret.txt"}
    sizes = {f["name"]: f["size"] for f in files}
    assert sizes["web.config"] == 25
    assert next(f for f in files if f["name"] == "secret.txt")["attr"] == "H"


# ── Authentification (jamais de shell) ────────────────────────────────────────

def test_auth_args_null_guest_user():
    assert smbtools.auth_args("", "", False) == ["-N", "-U", "%"]
    assert smbtools.auth_args("", "", True) == ["-U", "guest%"]
    assert smbtools.auth_args("bob", "", False) == ["-U", "bob%"]
    assert smbtools.auth_args("bob", "pw", False) == ["-U", "bob%pw"]


# ── Garde-fous : injection dans le mini-langage smbclient -c, remontée de dossier ─

@pytest.mark.parametrize("name", ['x;!touch PWNED;.txt', 'a"b', "a;b", "!cmd", "a\nb"])
def test_unsafe_names_are_flagged(name):
    assert smbtools._UNSAFE_NAME.search(name)


@pytest.mark.parametrize("name", ["id_rsa", "web.config", "note (copie).txt", "été.kdbx"])
def test_normal_names_pass(name):
    assert not smbtools._UNSAFE_NAME.search(name)


def test_safe_segments_no_traversal():
    segs = smbtools._safe_segments("IT\\..\\..\\etc\\shadow")
    assert ".." not in segs and segs[-1] == "shadow"


def test_share_regex():
    assert smbtools.SHARE_RE.match("Public$")
    assert smbtools.SHARE_RE.match("C$")
    assert not smbtools.SHARE_RE.match("../etc")
    assert not smbtools.SHARE_RE.match("-x")
    assert not smbtools.SHARE_RE.match("a/b")


# ── Intégration dans le registre, le playbook et la construction de commande ──

def test_tool_registered_in_enum_phase():
    reg = load_registry()
    t = reg.get("smb-grab")
    assert t.phase == "enum" and t.needs == "smbclient"
    assert set(t.variables) >= {"target", "ws_dir", "share", "user", "password"}
    # L'accès invité existe maintenant sur le listing des partages
    assert "guest" in {o["id"] for o in reg.get("smb-null").options}


def test_tool_in_smb_ad_playbook():
    reg = load_registry()
    steps = [s.tool for s in reg.playbooks["enum-smb-ad"].steps]
    assert "smb-grab" in steps
    step = next(s for s in reg.playbooks["enum-smb-ad"].steps if s.tool == "smb-grab")
    assert step.when_port == [139, 445]


def test_build_argv_is_shell_safe():
    """Un partage ou un mot de passe piégé reste UN seul argument, jamais une commande."""
    reg = load_registry()
    values = {"target": "10.10.11.5", "ws_dir": "/ws", "share": "Data$;id",
              "user": "svc", "password": "p@ss w0rd;rm -rf", "out": "<job>",
              "out_dir": "<d>", "out_name": "<n>"}
    argv = build_argv(reg.get("smb-grab"), values, options=["guest", "nt1"])
    assert argv[:3] == [__import__("sys").executable, "-m", "chocoscan"]
    assert "smb-grab" in argv
    # Les valeurs piégées restent telles quelles, dans un seul token chacune
    assert "Data$;id" in argv and "p@ss w0rd;rm -rf" in argv
    assert "--guest" in argv and "--nt1" in argv
    # Aucun token n'a été scindé sur « ; » ou un espace
    assert not any(";" in a and a != "Data$;id" and a != "p@ss w0rd;rm -rf" for a in argv)
