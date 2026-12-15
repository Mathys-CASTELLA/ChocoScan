import pytest

from chocoscan.workspace import (Finding, Service, Workspace, check_scope,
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
