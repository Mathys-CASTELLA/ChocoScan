"""Ce qui rend ChocoScan léger : YAML relu seulement s'il change, fichiers du navigateur revalidés."""

import os
import time

from fastapi.testclient import TestClient

from chocoscan import filecache, registry
from chocoscan.server import create_app
from chocoscan.workspace import host_in_scope

TOOL = "id: perso\nname: {name}\nphase: recon\ncmd: echo {{target}}\n"


def write_tool(udir, name, age):
    """Outil perso daté de `age` secondes dans le passé (un fichier tout frais n'est pas mis en cache)."""
    path = udir / "perso.yaml"
    path.write_text(TOOL.format(name=name), encoding="utf-8")
    past = time.time() - age
    os.utime(path, (past, past))
    return path


def count_reads(monkeypatch):
    reads = []
    real = registry._read_registry
    monkeypatch.setattr(registry, "_read_registry", lambda *a: reads.append(1) or real(*a))
    return reads


def test_registry_is_read_once_until_a_file_changes(tmp_path, monkeypatch):
    builtin = tmp_path / "tools.yaml"
    builtin.write_bytes(registry.TOOLS_FILE.read_bytes())
    os.utime(builtin, (1, 1))                       # vieux fichier, comme après une installation
    udir = tmp_path / "tools.d"
    udir.mkdir()
    reads = count_reads(monkeypatch)

    def load():
        return registry.load_registry(builtin, udir)
    assert "perso" not in load().tools and "perso" not in load().tools
    assert len(reads) == 1
    path = write_tool(udir, "Un", 100)              # ajouté
    assert load().get("perso").name == "Un"
    write_tool(udir, "Deux", 50)                    # modifié
    assert load().get("perso").name == "Deux" and load().get("perso").name == "Deux"
    assert len(reads) == 3
    path.unlink()                                   # retiré
    assert "perso" not in load().tools


def test_just_written_file_is_never_served_from_cache(tmp_path):
    f = tmp_path / "x.yaml"
    for text in ("a: 1", "a: 2", "a: 3"):           # même taille, écrits dans le même instant
        f.write_text(text)
        assert filecache.cached("x", [f], lambda: filecache.parse_yaml(f.read_text())) == {"a": int(text[-1])}


def test_changing_a_loaded_registry_does_not_touch_the_next_one():
    reg = registry.load_registry()
    reg.tools.clear()
    reg.defaults["lport"] = "1"
    again = registry.load_registry()
    assert "nmap-quick" in again.tools and again.defaults["lport"] != "1"


def test_scope_still_matches_names_ips_and_networks():
    scope = ["10.10.10.0/24", "corp.htb"]
    for _ in range(2):                              # calculé, puis repris du cache
        assert host_in_scope("10.10.10.7", scope) and host_in_scope("dc01.CORP.htb", scope)
        assert not host_in_scope("10.10.11.7", scope) and not host_in_scope("evilcorp.htb", scope)
        assert not host_in_scope("10.10.10.7", scope, ["10.10.10.7"])


def test_browser_revalidates_static_files_after_an_update():
    with TestClient(create_app("t")) as c:
        assert c.get("/").headers["cache-control"] == "no-cache"
        r = c.get("/static/js/base.js")
        assert r.status_code == 200 and r.headers["cache-control"] == "no-cache"
        again = c.get("/static/js/base.js", headers={"If-None-Match": r.headers["etag"]})
        assert again.status_code == 304 and not again.content
