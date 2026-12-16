"""Wordlists : où elles sont, téléchargement des listes connues, choix dans les outils."""
import gzip
import io
import tarfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from chocoscan import cli, wordlists
from chocoscan.registry import load_registry
from chocoscan.server import create_app

H = {"X-Token": "t"}


@pytest.fixture
def fake_system(tmp_path, monkeypatch):
    """/usr/share/… pointe vers un dossier de test : ne dépend pas des listes de la machine."""
    root = tmp_path / "sys"

    def host(p: str) -> Path:
        return root / p.lstrip("/") if p.startswith("/usr/share/") else Path(p)
    monkeypatch.setattr(wordlists, "_host_path", host)
    return root


def put(path: Path, text: str = "admin\nlogin\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_catalog_is_consistent():
    reg = load_registry()
    ids = [w["id"] for w in wordlists.CATALOG]
    assert len(ids) == len(set(ids))
    for w in wordlists.CATALOG:
        assert w["kind"] in wordlists.KINDS and w["url"].startswith(wordlists.SOURCES)
        assert "/" not in w["file"] and w["file"].endswith(".txt")
    # chaque liste par défaut de tools.yaml est connue, donc téléchargeable
    for var in wordlists.VARIABLES:
        assert wordlists.entry_for_path(reg.defaults[var]), var
    # chaque variable wordlist_* d'un outil est gérée
    used = {v for t in reg.tools.values() for v in t.variables if v.startswith("wordlist_")}
    assert used <= set(wordlists.VARIABLES)


def test_resolve_prefers_existing_then_downloaded_copy(fake_system, isolated_home):
    default = "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"
    assert wordlists.resolve(default) == default                       # absente partout : inchangée
    own = put(isolated_home / "wordlists" / "raft-medium-directories.txt")
    assert wordlists.resolve(default) == str(own)                      # copie téléchargée
    put(fake_system / default.lstrip("/"))
    assert wordlists.resolve(default) == default                       # celle du système d'abord
    assert wordlists.resolve("/opt/perso/liste.txt") == "/opt/perso/liste.txt"   # inconnue : on n'y touche pas


def test_status_and_warnings(fake_system, isolated_home):
    put(isolated_home / "wordlists" / "jsmith.txt")
    st = wordlists.status(load_registry().defaults)
    by = {i["id"]: i for i in st["items"]}
    assert by["jsmith"]["present"] and not by["rockyou"]["present"]
    assert st["variables"]["wordlist_passwords"] == {"kind": "passwords", "value": "/usr/share/wordlists/rockyou.txt",
                                                     "present": False, "id": "rockyou"}
    w = wordlists.check_values({"wordlist_passwords": "/usr/share/wordlists/rockyou.txt", "url": "http://x"})
    assert len(w) == 1 and "rockyou.txt" in w[0] and "⬇" in w[0]
    assert wordlists.check_values({"wordlist_users": str(isolated_home / "wordlists" / "jsmith.txt")}) == []


class FakeResp(io.BytesIO):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.headers = {"Content-Length": str(len(data))}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_download_plain_and_tar_gz(fake_system, isolated_home, monkeypatch, capsys):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = b"123456\npassword\n"
        info = tarfile.TarInfo("rockyou.txt"); info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
        evil = tarfile.TarInfo("../../evil.txt"); evil.size = 1
        tar.addfile(evil, io.BytesIO(b"x"))
    payloads = {wordlists.BY_ID["common"]["url"]: b"admin\n.git\n", wordlists.BY_ID["rockyou"]["url"]: buf.getvalue()}
    seen = []

    def fake_urlopen(req, timeout=0):
        seen.append(req.full_url)
        return FakeResp(payloads[req.full_url])
    monkeypatch.setattr(wordlists.urllib.request, "urlopen", fake_urlopen)

    wordlists._main(["download", "common", "rockyou"])
    d = isolated_home / "wordlists"
    assert (d / "common.txt").read_bytes() == b"admin\n.git\n"
    assert (d / "rockyou.txt").read_bytes() == b"123456\npassword\n"
    assert sorted(p.name for p in d.iterdir()) == ["common.txt", "rockyou.txt"]     # ni .part ni evil.txt
    assert not (isolated_home.parent / "evil.txt").exists()
    assert "✓" in capsys.readouterr().out
    wordlists._main(["download", "common"])                       # déjà là : pas de 2e téléchargement
    assert len(seen) == 2


def test_download_refuses_unknown_and_truncated(fake_system, isolated_home, monkeypatch):
    with pytest.raises(SystemExit):
        wordlists._main(["download", "../../etc/passwd"])
    with pytest.raises(SystemExit):
        wordlists._fetch("https://evil.example/list.txt", isolated_home / "x")

    class Short(FakeResp):
        def __init__(self):
            super().__init__(b"abc")
            self.headers = {"Content-Length": "10"}
    monkeypatch.setattr(wordlists.urllib.request, "urlopen", lambda req, timeout=0: Short())
    with pytest.raises(SystemExit):
        wordlists._main(["download", "common"])
    assert not (isolated_home / "wordlists" / "common.txt").exists()


def test_kali_rockyou_gz_is_decompressed_not_downloaded(fake_system, isolated_home, monkeypatch):
    gz = fake_system / "usr/share/wordlists/rockyou.txt.gz"
    gz.parent.mkdir(parents=True)
    gz.write_bytes(gzip.compress(b"iloveyou\n"))
    monkeypatch.setattr(wordlists, "gz_source", lambda e: str(gz) if e["id"] == "rockyou" else None)
    monkeypatch.setattr(wordlists.urllib.request, "urlopen", lambda *a, **k: pytest.fail("pas de réseau"))
    assert wordlists.status()["items"][[w["id"] for w in wordlists.CATALOG].index("rockyou")]["gz"] == str(gz)
    wordlists.download("rockyou")
    assert (isolated_home / "wordlists" / "rockyou.txt").read_bytes() == b"iloveyou\n"


def test_api_and_tools_use_downloaded_list(fake_system, isolated_home, linux_mode):
    own = put(isolated_home / "wordlists" / "raft-medium-directories.txt")
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
        st = c.get("/api/wordlists", headers=H).json()
        assert st["variables"]["wordlist_dirs"]["present"] and st["variables"]["wordlist_dirs"]["value"] == str(own)
        assert c.get("/api/tools", headers=H).json()["defaults"]["wordlist_dirs"] == str(own)
        r = c.post("/api/workspaces/box/jobs", headers=H, json={"tool": "ffuf-dirs", "preview": True}).json()
        assert str(own) in r["command"] and r["warnings"] == []
        r = c.post("/api/workspaces/box/jobs", headers=H, json={"tool": "hydra-ssh", "preview": True,
                                                                 "values": {"user": "root"}}).json()
        assert any("rockyou" in w for w in r["warnings"])         # absente : averti, pas bloqué
        assert c.post("/api/wordlists/download", headers=H, json={"ids": ["nope"]}).status_code == 400
        assert c.post("/api/wordlists/download", headers=H, json={"ids": []}).status_code == 400
        # spraying avec une liste générique (même téléchargée) : refusé
        put(isolated_home / "wordlists" / "jsmith.txt")
        r = c.post("/api/workspaces/box/jobs", headers=H, json={
            "tool": "nxc-spray", "preview": True,
            "values": {"wordlist_users": str(isolated_home / "wordlists" / "jsmith.txt"), "password": "Hiver2024!"}})
        assert r.status_code == 400 and "Spraying" in r.json()["detail"]


def test_cli_lists_and_downloads_defaults(fake_system, isolated_home, monkeypatch, capsys):
    got = []
    monkeypatch.setattr(wordlists, "_main", lambda argv: got.append(argv))
    monkeypatch.setattr(cli.console, "width", 200)
    cli.main(["wordlists"])
    out = capsys.readouterr().out
    assert "raft-medium-directories" in out and "--download defaut" in out
    cli.main(["wordlists", "--download", "defaut"])
    assert got == [["download", "raft-medium-directories", "subdomains-5000", "xato-usernames", "rockyou"]]
