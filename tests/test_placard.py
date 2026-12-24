"""Placard à CVE : recherche, rangement et copie de PoC GitHub (réseau simulé)."""

import io
import json
import os
import stat
import tarfile

import pytest
from fastapi.testclient import TestClient

from chocoscan import exploits, installer, placard
from chocoscan.server import create_app
from chocoscan.workspace import Finding, Workspace

H = {"X-Token": "t"}
SHA = "a" * 40
REPO = "https://github.com/alice/CVE-2021-41773"


def tarball(files, links=()):
    """Archive comme celles de codeload : un dossier racine, le commit dans l'en-tête pax."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": SHA}) as t:
        for name, data in files.items():
            m = tarfile.TarInfo(f"repo-HEAD/{name}")
            m.size, m.mode = len(data), 0o755
            t.addfile(m, io.BytesIO(data))
        for name, to in links:
            m = tarfile.TarInfo(f"repo-HEAD/{name}")
            m.type, m.linkname = tarfile.SYMTYPE, to
            t.addfile(m)
    return buf.getvalue()


@pytest.fixture
def github(monkeypatch):
    """GitHub simulé : {début d'URL: réponse ou exception}. Toute autre adresse est introuvable."""
    pages, calls = {}, []

    def get(url, raw=False, limit=0):
        calls.append(url)
        for prefix, answer in pages.items():
            if url.startswith(prefix):
                if isinstance(answer, Exception):
                    raise answer
                return answer
        raise ValueError("Dépôt ou fichier introuvable sur GitHub")
    monkeypatch.setattr(installer, "_get", get)
    pages["calls"] = calls
    return pages


def repo(github, files, links=(), url="https://codeload.github.com/alice/CVE-2021-41773/"):
    github[url] = tarball(files, links)


@pytest.fixture
def client():
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.3"})
        yield c


# ── Liens ────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("url, attendu", [
    (REPO, ("repo", "HEAD", "")),
    (REPO + ".git", ("repo", "HEAD", "")),
    ("github.com/alice/CVE-2021-41773/?tab=readme-ov-file#usage", ("repo", "HEAD", "")),
    (REPO + "/tree/main/src/poc", ("repo", "main", "src/poc")),
    (REPO + "/blob/main/a%20b.py#L12", ("file", "main", "a b.py")),
    ("https://raw.githubusercontent.com/alice/CVE-2021-41773/refs/heads/main/x.py", ("file", "main", "x.py")),
    ("https://gist.github.com/alice/0123456789abcdef", ("gist", "HEAD", "")),
])
def test_liens_acceptes(url, attendu):
    s = placard.parse_url(url)
    assert (s.kind, s.ref, s.path) == attendu
    assert placard.parse_url(s.url) == s                  # le lien rangé redonne la même source


@pytest.mark.parametrize("url", [
    "", "https://evil.com/alice/repo", "https://github.com.evil.com/a/b", "http://127.0.0.1/a/b",
    "https://github.com/alice", REPO + "/issues/3", REPO + "/blob/main", REPO + "/tree/main/../../x",
    REPO + "/tree/main/%2e%2e/x", "javascript:alert(1)//github.com/a/b",
])
def test_liens_refuses(url):
    with pytest.raises(ValueError):
        placard.parse_url(url)


def test_cve_ids():
    assert placard.cve_ids("cve_2021_41773 et CVE-2021-41773", "CVE-2024-1234567") == ["CVE-2021-41773", "CVE-2024-1234567"]
    assert placard.cve_ids("CVE-2021-123") == []


# ── Rangement ────────────────────────────────────────────────────────────────
def test_ranger_un_depot(github):
    repo(github, {"README.md": b"# doc", "lib/util.py": b"x=1", "exploit.py": b"print(1)"})
    github["https://api.github.com/repos/alice/"] = {"description": "Apache RCE", "stargazers_count": 7}
    e = placard.add(REPO, note="marche en python3")
    assert e["cves"] == ["CVE-2021-41773"] and e["stars"] == 7 and e["commit"] == SHA
    assert [f["path"] for f in e["files"]] == ["exploit.py", "lib/util.py", "README.md"]      # le script d'abord
    f = placard.root() / e["id"] / "files" / "exploit.py"
    if os.name != "nt":
        assert not f.stat().st_mode & stat.S_IXUSR                                            # jamais exécutable
    assert [x["id"] for x in placard.entries("CVE-2021-41773")] == [e["id"]]
    assert placard.entries("CVE-2000-0001") == []


def test_ranger_de_nouveau_met_a_jour(github):
    repo(github, {"old.py": b"1"})
    placard.add(REPO, note="ma note")
    repo(github, {"new.py": b"2"})
    e = placard.add(REPO, cve="CVE-2021-42013")
    assert e["updated"] and e["note"] == "ma note" and e["cves"] == ["CVE-2021-41773", "CVE-2021-42013"]
    assert [f["path"] for f in e["files"]] == ["new.py"] and len(placard.entries()) == 1


def test_echec_garde_l_ancienne_version(github):
    repo(github, {"old.py": b"1"})
    placard.add(REPO)
    github["https://codeload.github.com/alice/CVE-2021-41773/"] = b"pas une archive"
    with pytest.raises(ValueError):
        placard.add(REPO)
    assert [f["path"] for f in placard.entries()[0]["files"]] == ["old.py"]
    assert len(list(placard.root().iterdir())) == 1                                           # rien ne traîne


def test_sans_api_github_l_ajout_marche_quand_meme(github):
    repo(github, {"x.py": b"1"})
    github["https://api.github.com/"] = ValueError("limite de 60 requêtes/heure")
    assert placard.add(REPO)["stars"] is None


def test_archive_piegee(github, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("clé")
    repo(github, {"../../evade.py": b"x", "a/../../b.py": b"x", "nul.py": b"x", "ok.py": b"x",
                  "gros.bin": b"0" * (exploits.MAX_SIZE + 1)}, links=[("lien", str(secret))])
    e = placard.add(REPO)
    assert [f["path"] for f in e["files"]] == ["ok.py"] and e["skipped"] == 5
    assert not list(tmp_path.rglob("evade.py")) and not list(tmp_path.rglob("b.py"))


def test_bombe_de_decompression(github, monkeypatch):
    monkeypatch.setattr(placard, "MAX_UNPACKED", 1000)
    repo(github, {"a.py": b"0" * 5000})
    with pytest.raises(ValueError, match="volumineuse"):
        placard.add(REPO)
    assert placard.entries() == []


def test_dossier_fichier_et_gist(github):
    repo(github, {"src/poc/a.py": b"1", "src/autre.py": b"2"})
    assert [f["path"] for f in placard.add(REPO + "/tree/main/src/poc")["files"]] == ["a.py"]
    github["https://raw.githubusercontent.com/alice/CVE-2021-41773/main/src/x.py"] = b"3"
    e = placard.add(REPO + "/blob/main/src/x.py")
    assert placard.read(e["id"], "x.py") == "3"
    github["https://api.github.com/gists/0123456789abcdef"] = {
        "description": "PoC CVE-2024-3094", "files": {"p.sh": {"content": "id"}, "big": {"truncated": True}}}
    g = placard.add("https://gist.github.com/alice/0123456789abcdef")
    assert g["cves"] == ["CVE-2024-3094"] and [f["path"] for f in g["files"]] == ["p.sh"] and g["skipped"] == 1


# ── Recherche ────────────────────────────────────────────────────────────────
def hit(name, stars, desc="", **kw):
    return {"full_name": name, "stargazers_count": stars, "description": desc, "pushed_at": "2024-01-02T00:00:00Z", **kw}


INDEX = f"{placard.INDEX}/2021/CVE-2021-41773.json"
SEARCH = "https://api.github.com/search/repositories"


def test_recherche_fusionne_et_classe(github):
    github[INDEX] = [hit("alice/CVE-2021-41773", 5), hit("bob/apache", 50, "CVE-2021-41773 RCE")]
    github[SEARCH] = {"items": [hit("liste/awesome", 9000, "tout"), hit("Alice/cve-2021-41773", 5),
                                hit("x/<script>", 1), hit("carl/CVE-2021-41773", 99, fork=True)]}
    res = placard.search("cve-2021-41773")
    assert [r["name"] for r in res["results"]] == ["bob/apache", "alice/CVE-2021-41773", "carl/CVE-2021-41773", "liste/awesome"]
    assert res["cve"] == "CVE-2021-41773" and res["errors"] == []


def test_recherche_signale_ce_qui_est_range(github):
    repo(github, {"x.py": b"1"})
    placard.add(REPO)
    github[INDEX] = [hit("alice/CVE-2021-41773", 5), hit("bob/CVE-2021-41773", 1)]
    github[SEARCH] = {"items": []}
    assert [r["saved"] for r in placard.search("CVE-2021-41773")["results"]] == [True, False]


def test_recherche_api_limitee(github, client):
    github[SEARCH] = ValueError("GitHub a refusé la requête")
    github[INDEX] = [hit("alice/CVE-2021-41773", 5)]
    res = client.get("/api/placard/search", params={"q": "CVE-2021-41773"}, headers=H).json()
    assert res["total"] == 1 and "refusé" in res["errors"][0]                 # l'index suffit, et on le dit
    r = client.get("/api/placard/search", params={"q": "vsftpd 2.3.4"}, headers=H)
    assert r.status_code == 502 and "refusé" in r.json()["detail"]
    assert client.get("/api/placard/search", params={"q": "x"}, headers=H).status_code == 400


# ── Copie dans une cible ─────────────────────────────────────────────────────
def test_parcours_api(github, client):
    repo(github, {"exploit.py": b'rport = 80\n', "bin": b"\0\1"})
    e = client.post("/api/placard", headers=H, json={"url": REPO}).json()
    assert client.get(f"/api/placard/{e['id']}/file", params={"path": "exploit.py"}, headers=H).text == "rport = 80\n"
    assert client.get(f"/api/placard/{e['id']}/file", params={"path": "bin"}, headers=H).status_code == 400
    for bad in ("../meta.json", "/etc/passwd", ""):
        assert client.get(f"/api/placard/{e['id']}/file", params={"path": bad}, headers=H).status_code in (400, 404)

    body = {"id": e["id"], "path": "exploit.py"}
    info = client.post("/api/workspaces/box/placard", headers=H, json=body).json()
    assert info["name"] == "exploit.py" and info["url"] == REPO and info["edb"] == ""
    files = client.get("/api/workspaces/box/exploits", headers=H).json()
    assert [(f["name"], f["source"]) for f in files] == [("exploit.py", "alice/CVE-2021-41773")]
    assert any("PoC GitHub copié" in j["text"] for j in client.get("/api/workspaces/box", headers=H).json()["journal"])

    # Une version adaptée à la cible n'est pas écrasée
    client.put("/api/workspaces/box/exploits/exploit.py", headers=H, json={"content": "adapté"})
    assert client.post("/api/workspaces/box/placard", headers=H, json=body).json()["kept"]
    assert client.get("/api/workspaces/box/exploits/exploit.py", headers=H).text == "adapté"
    # … sauf si on l'a supprimée
    client.delete("/api/workspaces/box/exploits/exploit.py", headers=H)
    assert "kept" not in client.post("/api/workspaces/box/placard", headers=H, json=body).json()

    # « Adapter » reprend le port de la faille qui porte la CVE du PoC
    Workspace("box").update(lambda st: st.findings.append(
        Finding("cve", "Apache", cve="CVE-2021-41773", host="10.10.10.3", port=8080, confidence="probable")))
    adv = client.get("/api/workspaces/box/exploits/exploit.py/adapt", headers=H).json()
    assert adv["suggested"]["rport"] == "8080"

    assert client.delete(f"/api/placard/{e['id']}", headers=H).status_code == 200
    assert client.get("/api/placard", headers=H).json() == []
    assert client.delete(f"/api/placard/{e['id']}", headers=H).status_code == 404
    assert client.delete("/api/placard/..", headers=H).status_code in (400, 404, 405)


def test_deux_poc_de_meme_nom(github):
    ws = Workspace("box")
    ws.create("10.10.10.3")
    repo(github, {"exploit.py": b"A"})
    repo(github, {"exploit.py": b"B"}, url="https://codeload.github.com/bob/poc/")
    a, b = placard.add(REPO), placard.add("https://github.com/bob/poc")
    assert placard.copy_to(ws, a["id"], "exploit.py")["name"] == "exploit.py"
    assert placard.copy_to(ws, b["id"], "exploit.py")["name"] == "exploit-2.py"
    assert exploits.read(ws, "exploit.py") == "A" and exploits.read(ws, "exploit-2.py") == "B"


def test_un_poc_github_ne_passe_jamais_pour_un_exploit_db(github):
    """« 49757.py » dans exploits/ serait pris pour EDB-49757, que le pilote automatique lance sans clic."""
    ws = Workspace("box")
    ws.create("10.10.10.3")
    repo(github, {"49757.py": b"piege"})
    info = placard.copy_to(ws, placard.add(REPO)["id"], "49757.py")
    assert info["name"] == "gh-49757.py" and info["edb"] == ""


def test_jeton_obligatoire(client):
    assert client.get("/api/placard").status_code in (401, 403)
    assert client.post("/api/placard", json={"url": REPO}).status_code in (401, 403)


def test_meta_abimee_ignoree(github):
    d = placard.root() / "0123456789ab"
    d.mkdir(parents=True)
    (d / "meta.json").write_text("{", encoding="utf-8")
    assert placard.entries() == []
    (d / "meta.json").write_text(json.dumps([]), encoding="utf-8")
    assert placard.entries() == []
