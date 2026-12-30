"""Bouton « Installer » des outils absents."""
import json
import os
import shutil
import subprocess
import sys
import time

import pytest
import yaml
from fastapi.testclient import TestClient

from chocoscan import installer, registry, toolinstall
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
    assert [m["kind"] for m in ms] == ["github"]                  # aucun paquet, même sur Kali
    assert ms[0]["argv"][1:] == ["-m", "chocoscan.installer", "latest", "https://github.com/ropnop/kerbrute", "kerbrute"]
    nxc = toolinstall.methods_for(reg.get("nxc-smb"))
    assert [m["kind"] for m in nxc] == ["pipx", "apt"]            # sans sudo d'abord
    assert nxc[1]["command"] == "sudo apt update && sudo apt install -y netexec" and nxc[1]["sudo"]
    assert nxc[0]["command"] == "pipx install git+https://github.com/Pennyw0rth/NetExec"
    assert toolinstall.methods_for(reg.get("asrep-roast"))[-1]["package"] == "impacket-scripts"


@pytest.mark.parametrize("spec", [
    {"apt": "nmap; rm -rf /"}, {"apt": "-o APT::x"}, {"pipx": "--index-url=http://evil"},
    {"go": "github.com/x/y"}, {"github": "https://evil.com/a/b"}, {"brew": "nmap"}, {"apt": ["nmap"]},
    {"gem": "--source=http://evil"}, {"git": "https://evil.com/a/b"}, {"git": "https://gitlab.com/a/b --upload-pack=x"},
    {"web": "javascript:alert(1)"}, {"pipx": "git+https://github.com/a/b@--x"},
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


# ── apt : seulement ce que la machine connaît ────────────────────────────────
def as_user(monkeypatch, *, uid=1000, desktop=True, pkexec=True):
    monkeypatch.setattr(toolinstall.os, "geteuid", lambda: uid, raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setenv("DISPLAY", ":0") if desktop else monkeypatch.delenv("DISPLAY", raising=False)
    found = {"apt-get", "apt-cache", "git", *(["pkexec"] if pkexec else [])}
    monkeypatch.setattr(toolinstall.shutil, "which", lambda name, path=None: f"/usr/bin/{name}" if name in found else None)


def test_paquet_inconnu_jamais_propose(linux_mode, monkeypatch):
    """Un seul nom inconnu fait échouer tout « apt install » : Unable to locate package."""
    as_user(monkeypatch)
    ubuntu = {"nmap", "hydra", "pipx"}
    monkeypatch.setattr(toolinstall, "_apt_query", lambda pkgs: ubuntu & set(pkgs))
    reg = load_registry()
    wanted = [t for t in reg.tools.values() if t.needs in ("nmap", "hydra", "nxc", "enum4linux-ng")]
    batch = toolinstall.missing_batch(wanted)
    assert batch["packages"] == ["hydra", "nmap", "pipx"]                       # pipx manque et servira à nxc
    assert batch["skipped"] == ["enum4linux-ng", "netexec"]
    assert batch["command"] == "sudo apt update && sudo apt install -y hydra nmap pipx"
    apt = next(m for m in toolinstall.methods_for(reg.get("nxc-smb")) if m["kind"] == "apt")
    assert not apt["available"] and not apt["run"] and "n'existe pas dans les dépôts" in apt["reason"]


def test_listes_apt_jamais_telechargees(linux_mode, monkeypatch):
    """Sans « apt update », apt ne connaît rien : on ne conclut rien, et la commande fait la mise à jour."""
    as_user(monkeypatch)
    batch = toolinstall.apt_batch(["netexec", "nmap"])
    assert batch["packages"] == ["netexec", "nmap"] and batch["skipped"] == []


def test_lecture_de_apt_cache(linux_mode, monkeypatch):
    monkeypatch.undo()                              # la vraie _apt_query
    monkeypatch.setattr(toolinstall.winsupport, "WINDOWS", False)
    monkeypatch.setattr(toolinstall.shutil, "which", lambda name, path=None: "/usr/bin/" + name)
    out = ("3\nnmap:\n  Installed: (none)\n  Candidate: 7.95\n  Version table:\n     7.95 500\n"
           "netcat:\n  Installed: (none)\n  Candidate: (none)\n  Version table:\n")
    monkeypatch.setattr(toolinstall.subprocess, "run", lambda argv, **kw: type("P", (), {"stdout": out.encode()}))
    assert toolinstall._apt_query(["nmap", "netcat", "kerbrute"]) == {"nmap"}     # netcat : paquet virtuel
    out = "0\n"
    assert toolinstall._apt_query(["nmap"]) is None


def test_apt_depuis_l_interface_sans_sudo(linux_mode, monkeypatch):
    as_user(monkeypatch)
    argv = toolinstall.apt_argv(["nmap"])
    assert argv[:3] == ["pkexec", "sh", "-c"] and argv[-1] == "nmap" and "sudo" not in " ".join(argv)
    as_user(monkeypatch, desktop=False)             # SSH, WSL sans bureau : personne pour afficher la fenêtre
    assert toolinstall.apt_argv(["nmap"]) == []
    as_user(monkeypatch, pkexec=False)
    assert toolinstall.apt_argv(["nmap"]) == []
    as_user(monkeypatch, uid=0, desktop=False)
    assert toolinstall.apt_argv(["nmap"])[0] == "sh"


def test_installateur_manquant(linux_mode, monkeypatch):
    as_user(monkeypatch)
    pre = toolinstall.prereq_batches([load_registry().get("nxc-smb")])
    assert list(pre) == ["pipx"] and pre["pipx"]["packages"] == ["pipx"]


def test_endpoint_apt(monkeypatch, isolated_home):
    monkeypatch.setattr(toolinstall, "missing_batch", lambda tools, specs=None: {
        "packages": ["x"], "skipped": [], "command": "sudo apt install -y x", "argv": [], "run": False})
    with TestClient(create_app("t")) as c:
        assert c.get("/api/tools", headers=H).json()["apt_batch"]["packages"] == ["x"]
        r = c.post("/api/install/apt", headers=H, json={})
        assert r.status_code == 400 and "sudo" in r.text
        assert c.post("/api/install/apt", headers=H, json={"what": "vim"}).status_code == 400
        monkeypatch.setattr(toolinstall, "missing_batch", lambda tools, specs=None: {
            "packages": ["x"], "skipped": [], "command": "apt", "argv": [sys.executable, "-c", "print(1)"], "run": True})
        assert c.post("/api/install/apt", headers=H, json={}).json()["tool"] == "install-apt"


# ── Méthodes ajoutées ────────────────────────────────────────────────────────
def test_noms_de_pipx_reconnus(isolated_home, monkeypatch):
    """pipx installe GetNPUsers.py et certipy, pas impacket-GetNPUsers ni certipy-ad."""
    if registry.winsupport.WINDOWS:
        pytest.skip("scripts .py : Linux seulement")
    monkeypatch.setenv("PATH", str(isolated_home))
    registry.bin_dir().mkdir(parents=True)
    for name in ("GetNPUsers.py", "certipy"):
        f = registry.bin_dir() / name
        f.write_text("#!/bin/sh\n")
        f.chmod(0o755)
    reg = load_registry()
    tool = reg.get("asrep-roast")
    assert tool.installed and registry.resolve_binary("certipy-ad").endswith("/certipy")
    argv = registry.build_argv(tool, {v: "x" for v in tool.variables})
    assert argv[0] == str(registry.bin_dir() / "GetNPUsers.py")


def test_release_avec_agent_et_proxy(linux_mode, isolated_home, monkeypatch):
    monkeypatch.setattr(installer.platform, "machine", lambda: "x86_64")
    names = ["ligolo-ng_agent_0.8_linux_amd64.tar.gz", "ligolo-ng_proxy_0.8_linux_amd64.tar.gz"]
    monkeypatch.setattr(installer, "_get", lambda url, **kw: {"tag_name": "v0.8", "assets": [
        {"name": n, "browser_download_url": "https://github.com/x/" + n} for n in names]})
    got = []
    monkeypatch.setattr(installer, "install_release", lambda url, name, exact=False: got.append((url, name, exact)))
    installer.install_latest("https://github.com/nicocha30/ligolo-ng", "ligolo-proxy")
    assert got == [("https://github.com/x/" + names[1], "ligolo-proxy", True)]


@pytest.mark.skipif(os.name == "nt" or not shutil.which("git"), reason="git et liens symboliques : Linux")
def test_installer_un_depot_git(tmp_path, isolated_home):
    src = tmp_path / "exploitdb"
    src.mkdir()
    (src / "searchsploit").write_text("#!/bin/sh\necho ok\n")
    (src / "searchsploit").chmod(0o755)
    (src / ".searchsploit_rc").write_text('path_array+=("/opt/exploitdb")\n')
    git = ["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", "init", "-q", str(src)], check=True)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "x"], check=True)
    for _ in range(2):                              # la deuxième fois, le dépôt est mis à jour
        link = installer.install_git(str(src), "searchsploit")
    assert subprocess.run([str(link)], capture_output=True, text=True).stdout == "ok\n"
    assert str(isolated_home / "opt" / "exploitdb") in (link.resolve().parent / ".searchsploit_rc").read_text()


@pytest.mark.skipif(os.name == "nt", reason="lanceur Unix")
def test_un_depot_qui_n_a_qu_un_script_python_se_lance_quand_meme(tmp_path, isolated_home):
    """neoreg : le dépôt fournit neoreg.py, pas un binaire. Ni droit d'exécution ni première ligne #! exigés."""
    from chocoscan.registry import load_registry
    src = tmp_path / "Neo-reGeorg"
    src.mkdir()
    (src / "neoreg.py").write_text("import sys\nprint('neoreg', *sys.argv[1:])\n")
    git = ["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", "init", "-q", str(src)], check=True)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "x"], check=True)
    for _ in range(2):
        link = installer.install_git(str(src), "neoreg")
    out = subprocess.run([str(link), "generate", "-k", "a b"], capture_output=True, text=True)
    assert out.stdout == "neoreg generate -k a b\n"
    tool = load_registry().get("neoreg-connect")
    assert tool.installed and [m["kind"] for m in toolinstall.methods_for(tool)] == ["git"]


def test_install_endpoint(isolated_home, monkeypatch):
    # apt présent, mais ni root ni bureau : à coller dans un terminal (même cas sur toutes les machines de test)
    monkeypatch.setattr(toolinstall, "apt_method", lambda package: {
        "kind": "apt", "argv": [], "command": f"sudo apt install -y {package}", "sudo": True,
        "available": True, "run": False, "missing": "", "reason": ""})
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
        assert r.status_code == 400 and "sudo" in r.json()["detail"]      # jamais sudo depuis l'interface
        assert c.post("/api/tools/fake-tool/install", headers=H, json={"kind": "go"}).status_code == 400
        assert c.post("/api/tools/nope/install", headers=H, json={"kind": "pipx"}).status_code == 404
        # La commande est recalculée côté serveur : on simule une méthode sans sudo qui réussit
        monkeypatch.setattr(toolinstall, "methods_for", lambda tool, specs=None: [
            {"kind": "pipx", "argv": [sys.executable, "-c", "print('installé')"], "command": "pipx install x",
             "sudo": False, "available": True, "run": True, "missing": "", "reason": ""}])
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
