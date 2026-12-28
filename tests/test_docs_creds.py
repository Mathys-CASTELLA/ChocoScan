"""Pense-bêtes (checklists Markdown) et bloc-notes d'identifiants."""
import re

import pytest
from fastapi.testclient import TestClient

from chocoscan import docs
from chocoscan.server import create_app
from chocoscan.workspace import Service, State, Workspace

TOKEN = "t"
H = {"X-Token": TOKEN}

SAMPLE = """# Mon doc
Intro libre.

## Web {web}
- [ ] Fuzz dossiers :: ffuf -u $URL/FUZZ {auto: ffuf-dirs}
### Sous-partie
- [ ] Vhosts :: ffuf -H 'Host: FUZZ.$DOMAIN'

## SMB {ports: 139, 445}
- [ ] Null session :: nxc smb $IP -u '' -p ''
  suite de la commande

## Toujours
- [x] Notes
"""


def test_parse_tags_and_inheritance():
    d = docs.parse(SAMPLE)
    assert d["title"] == "Mon doc" and d["intro"] == "Intro libre." and d["count"] == 4
    web, sub, smb, always = d["sections"]
    assert web["web"] and web["items"][0]["auto"] == ["ffuf-dirs"]
    assert web["items"][0]["body"] == "ffuf -u $URL/FUZZ"          # étiquette retirée du texte
    assert sub["web"] and sub["parent"] == "Web"                    # héritage
    assert smb["ports"] == [139, 445]
    assert smb["items"][0]["body"].endswith("suite de la commande")
    assert not always["ports"] and not always["web"]
    ids = [it["id"] for s in d["sections"] for it in s["items"]]
    assert len(set(ids)) == 4 and ids == [it["id"] for s in docs.parse(SAMPLE)["sections"] for it in s["items"]]


def test_relevance_and_auto_done():
    doc = docs.parse(SAMPLE); doc["id"] = "x"
    st = State(name="b", target="10.0.0.1")
    out = docs.for_workspace(doc, st, set())
    assert all(s["relevant"] for s in out["sections"])             # rien de scanné : tout afficher

    st.services = [Service("10.0.0.1", 445, name="microsoft-ds")]
    out = docs.for_workspace(docs.parse(SAMPLE) | {"id": "x"}, st, {"ffuf-dirs"})
    rel = {s["title"]: s["relevant"] for s in out["sections"]}
    assert rel == {"Web": False, "Sous-partie": False, "SMB": True, "Toujours": True}
    assert out["sections"][0]["items"][0]["auto_done"] == ["ffuf-dirs"] and out["done"] == 1


@pytest.mark.parametrize("port, name, section, item, usual", [
    (25, "smtp", "Mail", "", 25), (2525, "smtp", "Mail", "", 25), (993, "ssl/imap", "Mail", "", 993),
    (23, "telnet", "Accès distants", "Telnet", 23), (1521, "oracle-tns", "Bases de données", "Oracle, SID", 1521),
    (11211, "memcached", "Bases de données", "Memcached", 11211), (2222, "ssh", "SSH", "", 22),
    (9200, "http", "Bases de données", "Elasticsearch", 9200),         # une API, pas un site
    (5000, "http", "Reconnaissance", "", 5000),                        # Flask, pas un registre Docker
    (873, "rsync", "Divers", "rsync", 873), (31337, "Elite", "Divers", "Port inconnu", 31337),
])
def test_un_service_mene_a_ses_cases(port, name, section, item, usual):
    doc = docs.load("checklist-machine")
    st = State(name="b", target="10.0.0.1", services=[Service("10.0.0.1", port, name=name)])
    out = docs.for_workspace(doc, st, set())
    (found,) = out["services"]
    sec = next(s for s in out["sections"] if s["id"] == found["section"])
    labels = [it["label"] for it in sec["items"] if it["id"] in found["items"]]
    assert sec["title"].startswith(section) and labels == ([item] if item else [])
    assert found["usual"] == usual and sec["relevant"]


def test_un_doc_perso_sans_rapport_ne_mene_nulle_part():
    st = State(name="b", target="10.0.0.1", services=[Service("10.0.0.1", 25, name="smtp")])
    assert docs.for_workspace(docs.parse("# Perso\n- [ ] Un truc\n") | {"id": "x"}, st, set())["services"] == []


def test_builtin_checklist_loads():
    d = docs.load("checklist-machine")
    assert d["count"] > 150 and not d["custom"]
    with pytest.raises(KeyError):
        docs.load("../etc/passwd")


@pytest.mark.parametrize("path", sorted(docs.BUILTIN_DIR.glob("*.md")), ids=lambda p: p.stem)
def test_paths_in_commands_have_no_stray_space(path):
    # « tee -a / etc/hosts » se copie tel quel et échoue
    assert not re.findall(r".*/ (?:dev|etc|tmp|usr|var|proc|root|home|opt|bin)/.*", path.read_text(encoding="utf-8"))


def test_user_doc_overrides_builtin(isolated_home):
    (isolated_home / "docs").mkdir(parents=True)
    (isolated_home / "docs" / "checklist-machine.md").write_text("# Perso\n- [ ] Un truc\n")
    (isolated_home / "docs" / "ad.md").write_text("# AD\n## Kerberos {ports: 88}\n- [ ] Kerberoast :: GetUserSPNs.py\n")
    assert set(docs.list_docs()) >= {"checklist-machine", "ad"}
    d = docs.load("checklist-machine")
    assert d["title"] == "Perso" and d["custom"]


@pytest.fixture
def client():
    with TestClient(create_app(TOKEN)) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5", "domain": "box.htb"})
        yield c


def test_check_items_persist(client):
    assert any(d["id"] == "checklist-machine" for d in client.get("/api/docs", headers=H).json())
    doc = client.get("/api/workspaces/box/docs/checklist-machine", headers=H).json()
    item = doc["sections"][0]["items"][0]
    url = f"/api/workspaces/box/docs/checklist-machine/items/{item['id']}"
    assert client.put(url, headers=H, json={"checked": True}).status_code == 200
    doc = client.get("/api/workspaces/box/docs/checklist-machine", headers=H).json()
    assert doc["sections"][0]["items"][0]["checked"] and doc["done"] >= 1
    assert Workspace("box").load().checklist["checklist-machine"] == [item["id"]]
    client.put(url, headers=H, json={"checked": False})
    assert Workspace("box").load().checklist["checklist-machine"] == []
    assert client.put("/api/workspaces/box/docs/checklist-machine/items/nope", headers=H, json={"checked": True}).status_code == 404
    assert client.get("/api/workspaces/box/docs/nope", headers=H).status_code == 404


def test_creds_crud_export_and_report(client):
    base = "/api/workspaces/box/creds"
    assert client.post(base, headers=H, json={}).status_code == 400
    a = client.post(base, headers=H, json={"user": "admin", "secret": "S3cret!", "service": "ssh", "source": "config.php"}).json()
    b = client.post(base, headers=H, json={"user": "bob", "secret": "hunter2", "valid": False}).json()
    client.post(base, headers=H, json={"user": "svc", "secret": "aad3b435:31d6cfe0", "kind": "hash NTLM"})
    assert len(a["id"]) == 8

    # mise à jour (même id) : pas de doublon
    client.post(base, headers=H, json={**a, "valid": True})
    st = Workspace("box").load()
    assert len(st.creds) == 3 and st.creds[0].valid is True
    assert client.post(base, headers=H, json={**a, "id": "../x"}).status_code == 400

    assert client.get(f"{base}/users.txt", headers=H).text == "admin\n"        # bob est invalide
    assert client.get(f"{base}/passwords.txt", headers=H).text == "S3cret!\n"
    assert client.get(f"{base}/hashes.txt", headers=H).text == "svc:aad3b435:31d6cfe0\n"
    assert client.get(f"{base}/other.txt", headers=H).status_code == 404
    assert client.get(f"{base}/users.txt").status_code == 401

    report = client.get("/api/workspaces/box/report.md", headers=H).text
    assert "admin" in report and "S3cret!" in report

    dash = client.get("/api/workspaces/box/dashboard", headers=H).json()
    assert dash["counts"]["creds"] == 3 and dash["counts"]["creds_valid"] == 1
    assert any(x["target"] == "creds" for x in dash["actions"])               # svc pas testé

    client.delete(f"{base}/{b['id']}", headers=H)
    assert [c.user for c in Workspace("box").load().creds] == ["admin", "svc"]


def test_item_note_and_section_text():
    d = docs.parse("""# G
## Étape
Texte d'explication
sur deux lignes.
- [ ] Faire un truc >> Pourquoi et comment. {auto: nmap-quick}
- [ ] Commande :: nmap $IP
""")
    sec = d["sections"][0]
    assert "Texte d'explication" in sec["text"] and "deux lignes." in sec["text"]
    first, second = sec["items"]
    assert first["label"] == "Faire un truc" and first["note"] == "Pourquoi et comment."
    assert first["auto"] == ["nmap-quick"] and first["body"] == ""
    assert second["note"] == "" and second["body"] == "nmap $IP"


def test_builtin_guide_loads():
    assert "guide-chocoscan" in [x["id"] if isinstance(x, dict) else x for x in docs.list_docs()]
    g = docs.load("guide-chocoscan")
    items = [it for s in g["sections"] for it in s["items"]]
    assert g["title"].startswith("Guide") and len(items) >= 30
    assert len({it["id"] for it in items}) == len(items)
    assert any(it["note"] for it in items) and any(s.get("text") for s in g["sections"])
