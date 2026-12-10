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


def test_tilde_is_expanded(monkeypatch):
    monkeypatch.setenv("HOME", "/home/choco")
    reg = load_registry()
    argv = build_argv(reg.get("serve-peas"), {"http_port": "8000", "peas_dir": "~/tools"})
    assert argv[-1] == "/home/choco/tools"
