"""Bouton « Installer » des outils absents."""
import json
import sys
import time

import pytest
import yaml
from fastapi.testclient import TestClient

from chocoscan import toolinstall
from chocoscan.registry import load_registry, validate_tool
from chocoscan.server import create_app

H = {"X-Token": "t"}


def test_every_builtin_tool_has_an_install_method():
    reg, specs = load_registry(), toolinstall.load_specs()
    without = {t.needs for t in reg.tools.values() if t.needs and not toolinstall.spec_for(t, specs)}
    assert without == {"chocoprivesc"}                     # outil perso de l'auteur, pas de paquet


def test_methods_order_and_sudo(linux_mode):
    reg = load_registry()
    ms = toolinstall.methods_for(reg.get("kerbrute-users"))
    assert [m["kind"] for m in ms] == ["github", "apt"]           # sans sudo d'abord
    assert ms[0]["argv"][1:] == ["-m", "chocoscan.installer", "latest", "https://github.com/ropnop/kerbrute", "kerbrute"]
    assert ms[1]["command"] == "sudo apt install -y kerbrute" and ms[1]["sudo"]
    nxc = toolinstall.methods_for(reg.get("nxc-smb"))
    assert nxc[0]["command"] == "pipx install git+https://github.com/Pennyw0rth/NetExec"
    assert toolinstall.methods_for(reg.get("asrep-roast"))[-1]["package"] == "impacket-scripts"


@pytest.mark.parametrize("spec", [
    {"apt": "nmap; rm -rf /"}, {"apt": "-o APT::x"}, {"pipx": "--index-url=http://evil"},
    {"go": "github.com/x/y"}, {"github": "https://evil.com/a/b"}, {"brew": "nmap"}, {"apt": ["nmap"]},
])
def test_invalid_specs_are_refused(spec):
    with pytest.raises(ValueError):
        toolinstall.validate_spec(spec)


def test_custom_tool_install_field():
    t = validate_tool({"id": "nuclei", "name": "Nuclei", "phase": "recon", "cmd": "nuclei -u {url}", "needs": "nuclei",
                       "install": {"go": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"}},
                      load_registry().phases, custom=True)
    assert t.definition()["install"]["go"].endswith("@latest")
    assert toolinstall.methods_for(t)[0]["command"] == "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    with pytest.raises(ValueError):
        validate_tool({"id": "x", "name": "x", "phase": "recon", "cmd": "x", "install": {"apt": "a b"}}, load_registry().phases)


def test_install_endpoint(isolated_home, monkeypatch):
    d = isolated_home / "tools.d"
    d.mkdir(parents=True)
    (d / "fake.yaml").write_text(yaml.safe_dump({
        "id": "fake-tool", "name": "Faux outil", "phase": "recon", "cmd": "fakebin-chocoscan -h",
        "needs": "fakebin-chocoscan", "install": {"pipx": "fakebin-chocoscan", "apt": "fakebin-chocoscan"}}))
    with TestClient(create_app("t")) as c:
        tools = {t["id"]: t for t in c.get("/api/tools", headers=H).json()["tools"]}
        fake = tools["fake-tool"]
        assert not fake["installed"] and [m["kind"] for m in fake["install_methods"]] == ["pipx", "apt"]
        r = c.post("/api/tools/fake-tool/install", headers=H, json={"kind": "apt"})
        assert r.status_code == 400 and "sudo" in r.text                 # jamais sudo depuis l'interface
        assert c.post("/api/tools/fake-tool/install", headers=H, json={"kind": "go"}).status_code == 400
        assert c.post("/api/tools/nope/install", headers=H, json={"kind": "pipx"}).status_code == 404
        # La commande est recalculée côté serveur : on simule une méthode sans sudo qui réussit
        monkeypatch.setattr(toolinstall, "methods_for", lambda tool, specs=None: [
            {"kind": "pipx", "argv": [sys.executable, "-c", "print('installé')"], "command": "pipx install x",
             "sudo": False, "available": True, "missing": ""}])
        r = c.post("/api/tools/fake-tool/install", headers=H, json={"kind": "pipx"})
        assert r.status_code == 200, r.text
        job = r.json()
        meta = isolated_home / "workspaces" / "_install" / "jobs" / f"{job['id']}.job.json"
        for _ in range(50):
            status = json.loads(meta.read_text())["status"]
            if status != "running":
                break
            time.sleep(0.1)
        assert job["tool"] == "install-fake-tool" and status == "done"
