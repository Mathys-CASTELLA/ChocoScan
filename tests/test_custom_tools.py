import io
import tarfile

import pytest
import yaml
from fastapi.testclient import TestClient

from chocoscan import installer
from chocoscan.registry import load_registry, parse_definitions, validate_tool
from chocoscan.server import create_app

H = {"X-Token": "t"}
NUCLEI = {"id": "nuclei-perso", "name": "Nuclei", "phase": "recon", "needs": "nuclei",
          "cmd": "nuclei -u {url} -severity {severity}", "help": "Templates"}


@pytest.fixture
def client():
    with TestClient(create_app("t")) as c:
        yield c


# ── Registre ──────────────────────────────────────────────────────────────────

def test_user_tool_loaded_from_tools_d(isolated_home):
    d = isolated_home / "tools.d"
    d.mkdir(parents=True)
    (d / "nuclei-perso.yaml").write_text(yaml.safe_dump(NUCLEI))
    (d / "broken.yaml").write_text("id: [oops")
    reg = load_registry()
    t = reg.get("nuclei-perso")
    assert t.custom and t.variables == ["url", "severity"]
    assert "nmap-quick" in reg.tools          # les outils fournis sont toujours là


@pytest.mark.parametrize("patch,msg", [
    ({"id": "Bad Id"}, "id invalide"),
    ({"phase": "pwn"}, "Phase inconnue"),
    ({"needs": "../../bin/sh"}, "simple nom"),
    ({"cmd": "{target} -x"}, "nom d'un programme"),
    ({"cmd": "echo 'unterminated"}, "Commande invalide"),
    ({"evil": 1}, "Champs inconnus"),
    ({"parser": "magic"}, "Parseur inconnu"),
])
def test_validation_errors(patch, msg):
    with pytest.raises(ValueError, match=msg):
        validate_tool({**NUCLEI, **patch}, load_registry().phases)


def test_parse_definitions_formats():
    assert len(parse_definitions(yaml.safe_dump(NUCLEI))) == 1
    assert len(parse_definitions(yaml.safe_dump([NUCLEI, NUCLEI]))) == 2
    assert len(parse_definitions(yaml.safe_dump({"tools": [NUCLEI]}))) == 1
    with pytest.raises(ValueError):
        parse_definitions("")


# ── API ───────────────────────────────────────────────────────────────────────

def test_add_edit_delete_tool(client, isolated_home):
    r = client.post("/api/tools", headers=H, json=NUCLEI)
    assert r.status_code == 201 and r.json()["custom"]
    assert (isolated_home / "tools.d" / "nuclei-perso.yaml").exists()
    # Modification = même id
    r = client.post("/api/tools", headers=H, json={**NUCLEI, "name": "Nuclei v3"})
    assert r.status_code == 201
    names = {t["id"]: t["name"] for t in client.get("/api/tools", headers=H).json()["tools"]}
    assert names["nuclei-perso"] == "Nuclei v3"
    assert client.delete("/api/tools/nuclei-perso", headers=H).status_code == 200
    assert client.delete("/api/tools/nmap-quick", headers=H).status_code == 404   # outil fourni


def test_cannot_shadow_builtin_from_ui(client):
    r = client.post("/api/tools", headers=H, json={**NUCLEI, "id": "nmap-quick"})
    assert r.status_code == 409


def test_import_text_and_rejects_bad_urls(client):
    r = client.post("/api/tools/import", headers=H, json={"text": yaml.safe_dump({"tools": [NUCLEI]})})
    assert r.status_code == 201 and r.json()[0]["id"] == "nuclei-perso"
    r = client.post("/api/tools/import", headers=H, json={"url": "https://evil.example/x.yaml"})
    assert r.status_code == 400


def test_custom_tool_runs_with_new_variable(client):
    client.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
    client.post("/api/tools", headers=H, json=NUCLEI)
    r = client.post("/api/workspaces/box/jobs", headers=H, json={
        "tool": "nuclei-perso", "preview": True, "values": {"severity": "high", "url": "http://10.10.11.5"}})
    assert r.json()["command"] == "nuclei -u http://10.10.11.5 -severity high"


def test_install_run_refuses_unknown_method(client, monkeypatch):
    monkeypatch.setattr(installer, "plan", lambda url: {"repo": "a/b", "url": url, "methods": []})
    r = client.post("/api/install/run", headers=H, json={"url": "https://github.com/a/b", "kind": "release"})
    assert r.status_code == 400


# ── Installeur ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("url,ok", [
    ("https://github.com/projectdiscovery/nuclei", True),
    ("https://github.com/ffuf/ffuf.git", True),
    ("http://github.com/a/b", False),
    ("https://github.com.evil.io/a/b", False),
    ("https://gitlab.com/a/b", False),
    ("https://github.com/a/b; rm -rf ~", False),
])
def test_parse_repo(url, ok):
    if ok:
        installer.parse_repo(url)
    else:
        with pytest.raises(ValueError):
            installer.parse_repo(url)


def test_pick_asset(monkeypatch, linux_mode):
    monkeypatch.setattr(installer.platform, "machine", lambda: "x86_64")
    assets = [{"name": n} for n in (
        "ffuf_2.1.0_checksums.txt", "ffuf_2.1.0_linux_arm64.tar.gz", "ffuf_2.1.0_windows_amd64.zip",
        "ffuf_2.1.0_linux_amd64.deb", "ffuf_2.1.0_linux_amd64.tar.gz", "ffuf_2.1.0_macOS_amd64.tar.gz")]
    assert installer.pick_asset(assets)["name"] == "ffuf_2.1.0_linux_amd64.tar.gz"
    assert installer.pick_asset([{"name": "tool.exe"}]) is None


def test_plan_offers_release_go_and_clone(monkeypatch, linux_mode):
    def fake_get(url, raw=False, limit=0):
        if url.endswith("/repos/acme/scanr"):
            return {"html_url": "https://github.com/acme/scanr", "default_branch": "main",
                    "description": "d", "stargazers_count": 5}
        if url.endswith("/contents/"):
            return [{"name": "go.mod"}, {"name": "cmd"}, {"name": "chocoscan.yaml"}]
        if url.endswith("/contents/cmd"):
            return [{"name": "scanr", "type": "dir"}]
        if url.endswith("/releases/latest"):
            return {"tag_name": "v1", "assets": [{"name": "scanr_linux_amd64.tar.gz",
                    "browser_download_url": "https://github.com/acme/scanr/releases/download/v1/x.tar.gz"}]}
        if url.endswith("go.mod"):
            return b"module github.com/acme/scanr\n\ngo 1.22\n"
        if url.endswith("chocoscan.yaml"):
            return yaml.safe_dump(NUCLEI).encode()
        raise AssertionError(url)
    monkeypatch.setattr(installer, "_get", fake_get)
    monkeypatch.setattr(installer.platform, "machine", lambda: "x86_64")
    p = installer.plan("https://github.com/acme/scanr")
    kinds = [m["kind"] for m in p["methods"]]
    assert kinds == ["release", "go", "clone"]
    go = p["methods"][1]
    assert go["argv"] == ["go", "install", "github.com/acme/scanr/cmd/scanr@latest"]
    assert "nuclei" in p["definition"]


def test_install_release_extracts_only_executables(monkeypatch, isolated_home, linux_mode):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in (("scanr_1.2.0_linux_amd64/scanr", b"\x7fELF fake"),
                           ("scanr_1.2.0_linux_amd64/README.md", b"# doc"),
                           ("../../evil", b"#!/bin/sh\necho pwned")):
            info = tarfile.TarInfo(name); info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    payload = buf.getvalue()

    class Resp(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): pass
    monkeypatch.setattr(installer.urllib.request, "urlopen", lambda req, timeout=0: Resp(payload))
    written = installer.install_release("https://github.com/acme/scanr/releases/download/v1/s.tar.gz", "scanr")
    names = sorted(p.name for p in written)
    assert names == ["evil", "scanr"]                       # README ignoré
    assert all(p.parent == isolated_home / "bin" for p in written)  # pas de traversée de chemin
    assert not (isolated_home.parent / "evil").exists()
    with pytest.raises(SystemExit):
        installer.install_release("https://evil.example/x.tar.gz", "x")


def test_highlight_validation_and_roundtrip(client):
    reg = load_registry()
    assert reg.get("nmap-quick").highlight                     # motifs fournis
    t = validate_tool({**NUCLEI, "highlight": r"\[(critical|high)\]"}, reg.phases)
    assert t.highlight == [r"\[(critical|high)\]"]
    with pytest.raises(ValueError, match="Regex highlight invalide"):
        validate_tool({**NUCLEI, "highlight": ["(unclosed"]}, reg.phases)
    r = client.post("/api/tools", headers=H, json={**NUCLEI, "highlight": ["\\[high\\]"]})
    assert r.json()["highlight"] == ["\\[high\\]"]
