"""Windows : outils natifs, outils lancés dans Kali (WSL2), installation. Testé aussi sous Linux."""

import asyncio
import os
import subprocess
from types import SimpleNamespace

import pytest

from chocoscan import installer, jobs, registry, toolinstall, winsupport
from chocoscan.registry import build_argv, load_registry


@pytest.fixture
def windows(monkeypatch):
    """Simule Windows avec Kali installée dans WSL2, où « smbclient » et « searchsploit » existent."""
    monkeypatch.setattr(winsupport, "WINDOWS", True)
    monkeypatch.setattr(winsupport, "distro_installed", lambda: True)
    kali = {"smbclient", "searchsploit", "hashcat"}
    monkeypatch.setattr(winsupport, "has", lambda b: b in kali)
    native = {"nmap": r"C:\Program Files (x86)\Nmap\nmap.exe"}
    monkeypatch.setattr(registry, "resolve_binary", lambda name: native.get(name))
    winsupport.forget()
    return kali


def test_paths_between_windows_and_kali():
    assert winsupport.to_wsl(r"C:\Users\Jean Dupont\jobs\x.txt") == "/mnt/c/Users/Jean Dupont/jobs/x.txt"
    assert winsupport.to_wsl(r"--output=D:\a\b") == "--output=/mnt/d/a/b"
    for same in ("http://10.10.11.5:80/a", "10.10.11.5", "-p-", "FUZZ", "a:b"):
        assert winsupport.to_wsl(same) == same
    assert winsupport.from_wsl("/mnt/c/Users/moi/x") == r"C:\Users\moi\x"
    assert winsupport.from_wsl("/usr/share/exploitdb/exploits/1.py") == r"\\wsl.localhost\kali-linux\usr\share\exploitdb\exploits\1.py"
    # --exec : pas de shell Linux, chaque valeur reste un argument
    assert winsupport.wrap(["smbclient", "-L", "//10.0.0.1", "-N"]) == [
        "wsl.exe", "-d", "kali-linux", "--exec", "smbclient", "-L", "//10.0.0.1", "-N"]


def test_linux_never_uses_wsl(monkeypatch):
    monkeypatch.setattr(winsupport, "WINDOWS", False)
    assert not winsupport.has("smbclient") and not winsupport.distro_installed()
    assert winsupport.info()["os"] != "windows"


def test_tool_without_windows_version_runs_in_kali(windows):
    reg = load_registry()
    smb = next(t for t in reg.tools.values() if t.needs == "smbclient")
    assert smb.installed and smb.via_wsl and smb.to_dict()["via_wsl"]
    values = {v: "10.10.11.5" for v in smb.variables}
    argv = build_argv(smb, values)
    assert argv[:5] == ["wsl.exe", "-d", "kali-linux", "--exec", "smbclient"]


def test_native_windows_tool_and_wordlists(windows):
    reg = load_registry()
    nmap = next(t for t in reg.tools.values() if t.needs == "nmap")
    assert nmap.installed and not nmap.via_wsl
    argv = build_argv(nmap, {v: "10.10.11.5" for v in nmap.variables})
    assert argv[0].endswith("nmap.exe")
    assert registry.windows_path("/usr/share/seclists/Discovery/x.txt") == os.path.normpath(
        os.path.expanduser("~/tools/SecLists/Discovery/x.txt"))
    assert registry.windows_path("/etc/passwd") == "/etc/passwd"
    absent = next(t for t in reg.tools.values() if t.needs == "kerbrute")
    assert not absent.installed and not absent.via_wsl


def test_install_methods_on_windows(windows, monkeypatch):
    specs = toolinstall.load_specs()
    tool = lambda needs: SimpleNamespace(needs=needs, install=None)  # noqa: E731
    nmap = toolinstall.methods_for(tool("nmap"), specs)
    assert [m["kind"] for m in nmap] == ["winget", "apt"]
    assert nmap[0]["argv"][:5] == ["winget", "install", "-e", "--id", "Insecure.Nmap"]
    kali = nmap[1]
    assert kali["sudo"] and kali["available"] and kali["run"]
    assert kali["argv"][:6] == ["wsl.exe", "-d", "kali-linux", "-u", "root", "--exec"]      # root de Kali : sans mot de passe
    assert kali["command"] == 'wsl -d kali-linux -u root -- sh -c "apt update && apt install -y nmap"'
    assert "pipx" not in [m["kind"] for m in toolinstall.methods_for(tool("sshuttle"), specs)]
    monkeypatch.setattr(winsupport, "distro_installed", lambda: False)
    smb = toolinstall.methods_for(tool("smbclient"), specs)[0]
    assert not smb["available"] and "wsl --install -d kali-linux" in smb["missing"]
    assert smb["reason"] == "Kali n'est pas installé dans WSL2 (dans PowerShell : wsl --install -d kali-linux)"


def test_winget_ignored_on_linux(monkeypatch):
    monkeypatch.setattr(winsupport, "WINDOWS", False)
    kinds = [m["kind"] for m in toolinstall.methods_for(SimpleNamespace(needs="nmap", install=None))]
    assert kinds == ["apt"]


def test_windows_release_asset(monkeypatch):
    assets = [{"name": n} for n in ("ffuf_2.1.0_linux_amd64.tar.gz", "ffuf_2.1.0_darwin_amd64.tar.gz",
                                     "ffuf_2.1.0_windows_amd64.zip", "ffuf_2.1.0_checksums.txt")]
    assert installer.pick_asset(assets)["name"] == "ffuf_2.1.0_linux_amd64.tar.gz" or os.name == "nt"
    monkeypatch.setattr(installer, "OS_WORDS", ("windows", "win64", "win32", "_win_", "-win-"))
    monkeypatch.setattr(installer.winsupport, "WINDOWS", True)
    assert installer.pick_asset(assets)["name"] == "ffuf_2.1.0_windows_amd64.zip"
    exe = [{"name": "kerbrute_linux_amd64"}, {"name": "kerbrute_windows_amd64.exe"}]
    assert installer.pick_asset(exe)["name"] == "kerbrute_windows_amd64.exe"
    assert installer._is_executable_candidate("ffuf.exe", b"MZ\x90\x00")
    assert not installer._is_executable_candidate("README.md", b"# ff")


def test_kali_detection_reads_utf16(monkeypatch):
    monkeypatch.setattr(winsupport, "WINDOWS", True)
    winsupport.forget()
    calls = []

    def run(argv, timeout=20):
        calls.append(argv)
        if argv[:2] == ["wsl.exe", "--list"]:
            return SimpleNamespace(stdout="Ubuntu\r\nkali-linux\r\n".encode("utf-16-le"))
        return SimpleNamespace(stdout=b"smbclient\n")
    monkeypatch.setattr(winsupport, "_run", run)
    assert winsupport.distro_installed()
    winsupport.prefetch(["smbclient", "hashcat", "../../x", ""])
    assert winsupport.has("smbclient") and not winsupport.has("hashcat")
    check = calls[-1]
    assert check[:5] == ["wsl.exe", "-d", "kali-linux", "--exec", "sh"] and "../../x" not in check
    assert len(calls) == 2                                   # une seule vérification pour tous les binaires
    winsupport.forget()


def test_stop_job_on_windows_uses_taskkill(monkeypatch):
    seen = []

    async def fake_exec(*argv, **kw):
        seen.append(argv)

        async def wait():
            return 0
        return SimpleNamespace(wait=wait)
    monkeypatch.setattr(jobs, "WINDOWS", True)
    monkeypatch.setattr(jobs.asyncio, "create_subprocess_exec", fake_exec)
    asyncio.run(jobs.kill_tree(1234, force=False))
    asyncio.run(jobs.kill_tree(1234, force=True))
    assert seen == [("taskkill", "/PID", "1234", "/T"), ("taskkill", "/PID", "1234", "/T", "/F")]


@pytest.mark.skipif(os.name != "nt", reason="vrai Windows seulement")
def test_real_windows_job_can_be_stopped():
    p = subprocess.Popen(["ping", "-n", "30", "127.0.0.1"], stdout=subprocess.DEVNULL, **jobs.GROUP)
    asyncio.run(jobs.kill_tree(p.pid, force=True))
    assert p.wait(timeout=10) is not None
