"""Fuzzing selon la techno (IIS → .aspx), -ic par défaut, wordlist absente refusée."""
from pathlib import Path

from fastapi.testclient import TestClient

from chocoscan import fuzzext, wordlists
from chocoscan.registry import build_argv, load_registry
from chocoscan.server import create_app
from chocoscan.workspace import Service, State, WebApp, Workspace

H = {"X-Token": "t"}


def iis_state():
    st = State(name="dt", target="10.10.11.90", domain="darktrust")
    st.services = [Service("10.10.11.90", 443, name="https", product="Microsoft IIS httpd", version="10.0")]
    return st


def test_profile_from_nmap_and_whatweb():
    st = iis_state()
    assert fuzzext.profile(st, "https://darktrust")[0] == "aspx"     # nom du site, service vu sur l'IP
    assert fuzzext.profile(st, "http://10.10.11.90:8080") == ("", "")
    st.webapps = [WebApp("http://10.10.11.5:8080", "10.10.11.5", 8080, "Apache Tomcat", "9.0.1", "cpe:/a:apache:tomcat")]
    st.target = "10.10.11.5"
    assert fuzzext.profile(st, "http://10.10.11.5:8080")[0] == "java"
    php = State(name="p", target="10.10.11.6",
                services=[Service("10.10.11.6", 80, name="http", product="Apache httpd", version="2.4.52")])
    assert fuzzext.profile(php, "http://10.10.11.6")[0] == "php"


def test_auto_options_for_each_fuzzer():
    reg, st = load_registry(), iis_state()
    vals = {"url": "https://darktrust", "wordlist_dirs": "/w", "out": "/tmp/x"}
    ffuf = build_argv(reg.get("ffuf-dirs"), vals, fuzzext.auto_options(reg.get("ffuf-dirs"), st, vals["url"], None))
    assert ".aspx,.asmx,.ashx,.asp,.config,.axd,.txt" in ffuf and "-ic" in ffuf          # -ic coché par défaut
    for tid in ("gobuster-dir", "feroxbuster"):
        argv = build_argv(reg.get(tid), vals, fuzzext.auto_options(reg.get(tid), st, vals["url"], None))
        assert "aspx,asmx,ashx,asp,config,axd,txt" in argv, tid
    # Choix explicite : jamais modifié
    assert fuzzext.auto_options(reg.get("ffuf-dirs"), st, vals["url"], ["ext"]) == ["ext"]
    # Rien de connu : défauts de l'outil
    assert fuzzext.auto_options(reg.get("ffuf-dirs"), State(name="x", target="1.2.3.4"), "http://1.2.3.4", None) is None
    assert "-ic" in build_argv(reg.get("ffuf-vhosts"), {**vals, "wordlist_vhosts": "/w", "domain": "d.htb"})


def test_ext_options_are_exclusive():
    reg = load_registry()
    for tid in ("ffuf-dirs", "gobuster-dir", "feroxbuster"):
        ext = [o for o in reg.get(tid).options if o.get("group") == "ext"]
        assert {o["id"] for o in ext} == {"ext", "ext_aspx", "ext_java", "ext_cgi"}, tid


def test_preview_suggests_and_job_refuses_missing_wordlist(tmp_path):
    wl = tmp_path / "dirs.txt"
    wl.write_text("admin\n")
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "dt", "target": "10.10.11.90", "domain": "darktrust"})
        Workspace("dt").update(lambda st: st.services.append(
            Service("10.10.11.90", 443, name="https", product="Microsoft IIS httpd", version="10.0")))
        r = c.post("/api/workspaces/dt/jobs", headers=H, json={
            "tool": "ffuf-dirs", "preview": True, "values": {"url": "https://darktrust", "wordlist_dirs": str(wl)}}).json()
        assert r["suggest"]["option"] == "ext_aspx" and "IIS" in r["suggest"]["reason"]
        assert ".aspx" in r["command"]                 # sans « options » : la techno décide
        r = c.post("/api/workspaces/dt/jobs", headers=H, json={
            "tool": "ffuf-dirs", "preview": True, "options": ["ext"],
            "values": {"url": "https://darktrust", "wordlist_dirs": str(wl)}}).json()
        assert ".php" in r["command"] and ".aspx" not in r["command"]

        # Lancement réel avec une wordlist absente : refusé avant ffuf, message clair
        missing = "/usr/share/dirbuster/chocoscan-absente/directory-list-2.3-medium.txt"
        r = c.post("/api/workspaces/dt/jobs", headers=H, json={
            "tool": "ffuf-dirs", "values": {"url": "https://darktrust", "wordlist_dirs": missing}})
        assert r.status_code == 400 and "Wordlist introuvable" in r.json()["detail"]


def test_missing_wordlist_points_to_same_list_elsewhere(monkeypatch, tmp_path):
    root = tmp_path / "sys"
    monkeypatch.setattr(wordlists, "_host_path",
                        lambda p: root / p.lstrip("/") if p.startswith("/usr/share/") else Path(p))
    real = root / "usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"
    real.parent.mkdir(parents=True)
    real.write_text("admin\n")
    msg = wordlists.check_values({"wordlist_dirs": "/usr/share/dirbuster/wordlists/nope/directory-list-2.3-medium.txt"})
    assert msg and str(real) in msg[0]
    assert wordlists.exists("/dev/null") or not Path("/dev/null").exists()


def test_clean_log_drops_progress_keeps_hits():
    from chocoscan.jobs import clean_log
    ffuf = ("\r\x1b[2K:: Progress: [100/30000] :: Job [1/1] :: 50 req/sec :: Duration: [0:00:02] :: Errors: 0 ::"
            "\r\x1b[2K:: Progress: [200/30000] :: Job [1/1] :: 50 req/sec :: Duration: [0:00:04] :: Errors: 0 ::"
            "\r\x1b[2Kadmin.aspx              [Status: 200, Size: 1234, Words: 10, Lines: 5, Duration: 20ms]\n"
            "\r\x1b[2K:: Progress: [30000/30000] :: Job [1/1] :: 50 req/sec :: Duration: [0:10:00] :: Errors: 0 ::")
    out = clean_log(ffuf)
    assert out.splitlines()[0].startswith("admin.aspx") and "[Status: 200" in out
    assert out.count("Progress") == 1 and out.splitlines()[-1].startswith("[dernière progression] :: Progress: [30000/30000]")
    ferox = ("200      GET       12l       40w      512c http://box/web.config\n"
             "[####>---------------] - 5s     1200/30000   25s     found:1       errors:0\n"
             "Progress: 1200 / 30000 (4.00%)\n[0:00:05] | Templates: 10 | Hosts: 1 | RPS: 20 | Matched: 0\n")
    out = clean_log(ferox)
    assert out.splitlines()[0].endswith("web.config") and len(out.splitlines()) == 2


def test_log_endpoint_clean_by_default_raw_on_demand():
    from chocoscan.workspace import Workspace as W
    ws = W("box")
    ws.create("10.10.11.5")
    ws.jobs_dir.mkdir(parents=True, exist_ok=True)
    (ws.jobs_dir / "abc123.log").write_bytes(b"\x1b[32mhit\x1b[0m\n\r:: Progress: [1/2] ::\r:: Progress: [2/2] ::")
    with TestClient(create_app("t")) as c:
        assert c.get("/api/workspaces/box/jobs/abc123/log", headers=H).text == "hit\n[dernière progression] :: Progress: [2/2] ::\n"
        assert "\r" in c.get("/api/workspaces/box/jobs/abc123/log?raw=1", headers=H).text
