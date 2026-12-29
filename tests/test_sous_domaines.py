"""Sous-domaines : noms composés (dev-portal), très grande liste, et la quête qui les propose l'un après l'autre."""
import re
import time

import pytest
from fastapi.testclient import TestClient

from chocoscan import quests, wordlists
from chocoscan.jobs import Job, JobManager
from chocoscan.registry import load_registry
from chocoscan.server import create_app
from chocoscan.workspace import HostName, State, Workspace

H = {"X-Token": "t"}


@pytest.fixture(autouse=True)
def no_system_lists(tmp_path, monkeypatch):
    """Une machine sans SecLists."""
    monkeypatch.setattr(wordlists, "_host_path",
                        lambda p: tmp_path / p.lstrip("/") if p.startswith("/usr/share/") else wordlists.Path(p))


# ── Les listes ────────────────────────────────────────────────────────────────

def test_noms_composes_toujours_presents_sans_reseau(monkeypatch):
    monkeypatch.setattr(wordlists.urllib.request, "urlopen", lambda *a, **k: pytest.fail("pas de réseau"))
    entry = wordlists.BY_ID["noms-composes"]
    path = wordlists.Path(wordlists.locate(entry))
    names = path.read_text(encoding="utf-8").split("\n")[:-1]
    assert {"dev-portal", "portal-dev", "api-staging", "test-admin"} <= set(names)
    assert len(names) == len(set(names)) and 2_000 < len(names) < 10_000
    assert all(re.fullmatch(r"[a-z0-9]+-[a-z0-9]+", n) for n in names)
    assert not any(n.split("-")[0] == n.split("-")[1] for n in names)
    assert path.stat().st_size == entry["size"]
    assert next(i for i in wordlists.status()["items"] if i["id"] == "noms-composes")["present"]


def test_noms_composes_refaits_apres_une_mise_a_jour():
    entry = wordlists.BY_ID["noms-composes"]
    path = wordlists.Path(wordlists.locate(entry))
    path.write_text("vieux-nom\n", encoding="utf-8")
    assert "dev-portal" in wordlists.Path(wordlists.locate(entry)).read_text(encoding="utf-8")


def test_noms_composes_dossier_non_inscriptible(monkeypatch):
    def refuse(*a, **k):
        raise PermissionError("lecture seule")
    monkeypatch.setattr(wordlists.Path, "write_bytes", refuse)
    assert wordlists.locate(wordlists.BY_ID["noms-composes"]) is None


def test_tres_grande_liste_dans_le_catalogue():
    entry = wordlists.BY_ID["n0kovo"]
    assert entry["kind"] == "vhosts" and entry["size"] < wordlists.MAX_DOWNLOAD
    assert wordlists.entry_for_path("/usr/share/seclists/Discovery/DNS/n0kovo_subdomains.txt") is entry


# ── La quête : une liste après l'autre ────────────────────────────────────────

def vhost_quest(st, tried=frozenset()):
    return next((q for q in quests.build(st, vhosts_tried=tried)["quests"] if q["id"].startswith("enum:vhosts:")), None)


def site(**kw):
    return State(name="b", target="10.10.11.5", domain="box.htb", urls=["http://box.htb"], **kw)


def test_quete_dans_le_haut_du_panier():
    q = vhost_quest(site())
    assert q["id"] == "enum:vhosts:box.htb" and q["severity"] == "medium"
    assert q["tool"] == "ffuf-vhosts" and q["values"] == {}


def test_quete_passe_aux_noms_composes_puis_a_la_tres_grande_liste():
    default = wordlists.Path(load_registry().defaults["wordlist_vhosts"]).name
    second = vhost_quest(site(), {default})
    assert second["severity"] == "medium" and second["values"]["wordlist_vhosts"].endswith("noms-composes.txt")
    last = vhost_quest(site(), {default, "noms-composes.txt"})
    assert last["severity"] == "low" and last["values"]["wordlist_vhosts"].endswith("n0kovo_subdomains.txt")
    assert len({"enum:vhosts:box.htb", second["id"], last["id"]}) == 3       # chacune se coche à part
    assert vhost_quest(site(), {default, "noms-composes.txt", "n0kovo_subdomains.txt"}) is None


def test_une_autre_liste_ne_fait_pas_avancer_la_quete():
    assert vhost_quest(site(), {"perso.txt"})["values"] == {}


def test_plus_de_quete_quand_un_vhost_est_trouve():
    assert vhost_quest(site(hostnames=[HostName("dev.box.htb", "10.10.11.5", "vhost (ffuf)")])) is None


def test_listes_deja_essayees():
    def job(tool, status, *argv):
        return {"tool": tool, "status": status, "argv": ["ffuf", *argv]}
    assert quests.vhost_lists([
        job("ffuf-vhosts", "done", "-u", "http://b", "-w", "/usr/share/seclists/Discovery/DNS/a.txt", "-ac"),
        job("ffuf-vhosts", "stopped", "-w", "/x/arretee.txt"),
        job("ffuf-dirs", "done", "-w", "/x/repertoires.txt"),
        job("ffuf-vhosts", "done", "-w"),
    ]) == {"a.txt"}


# ── Du serveur au playbook ────────────────────────────────────────────────────

def test_la_route_des_quetes_lit_les_jobs(monkeypatch):
    default = load_registry().defaults["wordlist_vhosts"]
    monkeypatch.setattr(JobManager, "list_jobs", lambda self, ws: [
        {"id": "x", "tool": "ffuf-vhosts", "status": "done", "argv": ["ffuf", "-w", default], "started": 1.0}])
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
        Workspace("box").update(lambda st: (setattr(st, "domain", "box.htb"), setattr(st, "urls", ["http://box.htb"])))
        got = c.get("/api/workspaces/box/quests", headers=H).json()["quests"]
    q = next(q for q in got if q["id"].startswith("enum:vhosts:"))
    assert q["values"]["wordlist_vhosts"] == wordlists.locate(wordlists.BY_ID["noms-composes"])


def test_le_playbook_vhosts_essaie_aussi_les_noms_composes(monkeypatch):
    steps = [s for s in load_registry().playbooks["vhosts-domaine"].steps if s.tool == "ffuf-vhosts"]
    assert [s.values.get("wordlist_vhosts", "") for s in steps] == ["", "noms-composes.txt"]

    commands = []

    async def start(self, ws, tool, argv, out_base, *, extra_env=None, use_pty=None):
        commands.append(argv)
        return Job(id="x1", workspace=ws.name, tool=tool.id, tool_name=tool.name, argv=argv, started=time.time(),
                   status="running")
    monkeypatch.setattr(JobManager, "start", start)
    app = create_app("t")
    with TestClient(app) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
        Workspace("box").update(lambda st: (setattr(st, "domain", "box.htb"), st.scope.append("box.htb")))
        import asyncio
        asyncio.run(app.state.runner.launch(Workspace("box"), load_registry().get("ffuf-vhosts"),
                                            {**steps[1].values, "url": "http://box.htb"}, None))
    argv = commands[0]
    assert argv[argv.index("-w") + 1] == wordlists.locate(wordlists.BY_ID["noms-composes"])
