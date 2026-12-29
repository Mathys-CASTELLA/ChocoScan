"""Mode bug bounty : exclusions de scope, en-tête imposé, outils, parseurs, rapport, méthodo."""

import json
import os
import time

import pytest
import yaml
from fastapi.testclient import TestClient

from chocoscan import dashboard, docs
from chocoscan.parsers import bounty
from chocoscan.registry import build_argv, load_registry
from chocoscan.report import bounty_report
from chocoscan.server import create_app
from chocoscan.workspace import (Finding, HostName, State, Workspace, check_scope, host_in_scope, merge_subdomains,
                                 validate_header, validate_scope_entry)

H = {"X-Token": "t"}


def bb_state(**kw):
    return State(name="bb", target="ex.com", scope=["ex.com"], exclude=["admin.ex.com"], mode="bounty", **kw)


# ── Scope ─────────────────────────────────────────────────────────────────────

def test_exclusions_win_over_scope():
    scope, exclude = ["ex.com", "10.0.0.0/24"], ["admin.ex.com", "10.0.0.5"]
    assert host_in_scope("api.ex.com", scope, exclude)
    assert not host_in_scope("admin.ex.com", scope, exclude)
    assert not host_in_scope("v2.admin.ex.com", scope, exclude)      # sous-domaine d'un exclu
    assert not host_in_scope("10.0.0.5", scope, exclude)
    assert host_in_scope("10.0.0.6", scope, exclude)
    assert not host_in_scope("ex.com.evil.net", scope, exclude)
    with pytest.raises(PermissionError, match="exclu du scope"):
        check_scope({"url": "https://admin.ex.com/login"}, scope, exclude)
    with pytest.raises(PermissionError, match="hors du scope"):
        check_scope({"target": "other.org"}, scope, exclude)
    check_scope({"url": "https://shop.ex.com/"}, scope, exclude)


def test_wildcard_scope_entry_and_header_validation():
    assert validate_scope_entry("*.Ex.com") == "ex.com"
    assert validate_header("X-Bug-Bounty: mathys") == "X-Bug-Bounty: mathys"
    assert validate_header("") == ""
    for bad in ("X-Bug-Bounty mathys", "-H: x", "X: a\r\nInjected: 1", "X:"):
        with pytest.raises(ValueError):
            validate_header(bad)


# ── Commandes ─────────────────────────────────────────────────────────────────

def test_bounty_mode_uses_reel_speed_and_adds_header():
    reg = load_registry()
    vals = {**reg.defaults, "url": "https://a.ex.com", "out": "o", "domain": "ex.com",
            "urls_file": "u.txt", "subdomains_file": "s.txt", "target": "ex.com"}
    ffuf = build_argv(reg.get("ffuf-dirs"), vals, None, "bounty", "X-Bug-Bounty: me")
    assert ffuf[ffuf.index("-rate") + 1] == "20"                       # vitesse du mode réel
    assert ffuf[ffuf.index("X-Bug-Bounty: me") - 1] == "-H"
    whatweb = build_argv(reg.get("whatweb"), vals, None, "bounty", "X-Bug-Bounty: me")
    assert "--header" in whatweb
    arjun = build_argv(reg.get("arjun"), vals, None, "bounty", "X-Bug-Bounty: me")
    assert arjun[arjun.index("X-Bug-Bounty: me") - 1] == "--headers"
    assert "-H" not in build_argv(reg.get("httpx"), vals, None, "ctf", "")   # pas d'en-tête : rien
    nuclei = build_argv(reg.get("nuclei"), vals, None, "bounty", "")
    assert nuclei[:3] == ["nuclei", "-l", "u.txt"] and "-rl" in nuclei and "dos,fuzz,intrusive,bruteforce" in nuclei
    with pytest.raises(ValueError):
        build_argv(reg.get("httpx"), vals, None, "bounty", "X: a\nB: c")


def test_bounty_playbook_and_methodology_reference_real_tools():
    reg = load_registry()
    pb = reg.playbooks["recon-bugbounty"]
    assert [s.tool for s in pb.steps] == ["subfinder", "httpx", "gau", "katana"]
    assert not any(reg.tools[s.tool].noisy for s in pb.steps)
    doc = docs.load("bug-bounty")
    autos = {t for s in doc["sections"] for it in s["items"] for t in it["auto"]}
    assert autos and autos <= set(reg.tools)
    assert {"subfinder", "httpx", "gau", "katana", "nuclei", "arjun"} <= autos
    assert doc["count"] >= 40


# ── Parseurs ──────────────────────────────────────────────────────────────────

def test_subdomain_parser_keeps_scope_only(tmp_path):
    (tmp_path / "j.txt").write_text("api.ex.com\nadmin.ex.com\nEX.COM\nevil.org\nshop.ex.com.\nnot a host\n")
    res = bounty.parse_subdomains(tmp_path / "j", "", bb_state())
    assert res.subdomains == ["api.ex.com", "ex.com", "shop.ex.com"]


def test_httpx_parser(tmp_path):
    lines = [{"url": "https://api.ex.com", "status_code": 200, "title": "API", "webserver": "nginx",
              "tech": ["Nginx", "React"], "content_length": 512},
             {"url": "https://admin.ex.com", "status_code": 403},
             {"url": "http://shop.ex.com:8080/login", "status_code": 302, "final_url": "http://shop.ex.com:8080/home"}]
    (tmp_path / "j.json").write_text("\n".join(json.dumps(x) for x in lines) + "\nnot json\n")
    res = bounty.parse_httpx(tmp_path / "j", "", bb_state())
    assert res.urls == ["https://api.ex.com", "http://shop.ex.com:8080"]
    f = res.findings[0]
    assert f.source == "httpx" and f.status == 200 and f.size == 512
    assert "API" in f.detail and "nginx" in f.detail and "React" in f.detail


def test_urls_parser_flags_interesting_urls(tmp_path):
    (tmp_path / "j.txt").write_text("\n".join([
        "https://ex.com/login?next=/home", "https://ex.com/login?next=/other",
        "https://ex.com/api/orders?id=42", "https://ex.com/backup.zip", "https://ex.com/download?file=a.pdf",
        "https://admin.ex.com/?redirect=x", "https://evil.org/?url=x", "https://ex.com/static/logo.png"]))
    res = bounty.parse_urls(tmp_path / "j", "", bb_state())
    assert "https://admin.ex.com/?redirect=x" not in res.endpoints and len(res.endpoints) == 6
    titles = [f.title for f in res.findings]
    assert sum("« next »" in t for t in titles) == 1                  # une seule ligne par type et par hôte
    assert any("IDOR" in t for t in titles) and any("LFI" in t for t in titles)
    assert any("backup.zip" in t for t in titles) and any("/api" in t for t in titles)


def test_nuclei_and_arjun_parsers(tmp_path):
    (tmp_path / "n.json").write_text("\n".join(json.dumps(x) for x in [
        {"template-id": "git-config", "info": {"name": "Git Config", "severity": "medium"},
         "matched-at": "https://ex.com/.git/config", "extracted-results": ["[core]"]},
        {"template-id": "x", "info": {"name": "Hors scope", "severity": "high"}, "matched-at": "https://admin.ex.com/"},
        {"template-id": "CVE-2021-1", "info": {"name": "Vieux", "severity": "critical",
         "classification": {"cve-id": ["cve-2021-1"]}}, "matched-at": "https://api.ex.com/"}]))
    res = bounty.parse_nuclei(tmp_path / "n", "", bb_state())
    assert [(f.title, f.severity) for f in res.findings] == [("Git Config", "medium"), ("Vieux", "critical")]
    assert "CVE-2021-1" in res.findings[1].detail and "[core]" in res.findings[0].detail

    (tmp_path / "a.json").write_text(json.dumps({"https://ex.com/page": {"params": ["debug", "admin"], "method": "GET",
                                                                          "headers": {}}}))
    res = bounty.parse_arjun(tmp_path / "a", "", bb_state())
    assert res.findings[0].title == "Paramètres cachés : debug, admin"


def test_merge_subdomains_and_lists_written():
    ws = Workspace("bb")
    ws.create("ex.com", mode="bounty", exclude=["admin.ex.com"], header="X-Bug-Bounty: me")

    def add(st):
        assert merge_subdomains(st, ["b.ex.com", "a.ex.com", "admin.ex.com", "evil.org", "a.ex.com"]) == 2
        st.urls += ["https://a.ex.com", "https://admin.ex.com"]
    ws.update(add)
    assert ws.subdomains_file.read_text().split() == ["ex.com", "a.ex.com", "b.ex.com"]
    assert ws.urls_file.read_text().split() == ["https://a.ex.com"]
    assert ws.add_endpoints(["https://ex.com/a", "https://ex.com/a", "https://ex.com/b"]) == 2
    assert ws.add_endpoints(["https://ex.com/b", "https://ex.com/c"]) == 1
    assert ws.endpoints() == ["https://ex.com/a", "https://ex.com/b", "https://ex.com/c"]


def test_httpx_recoit_la_box_son_domaine_et_ses_vhosts():
    # Cible donnée par son IP, comme sur HTB : la liste restait vide, httpx « réussissait » sans rien interroger
    ws = Workspace("box")
    ws.create("10.10.11.5")
    assert ws.subdomains_file.read_text().split() == ["10.10.11.5"]

    def nmap(st):
        st.domain = "box.htb"
        st.scope.append("box.htb")
        st.hostnames += [HostName("box.htb", "10.10.11.5", kind="domain"), HostName("dev.box.htb", "10.10.11.5"),
                         HostName("ailleurs.org", "10.10.11.5")]
    ws.update(nmap)
    assert ws.subdomains_file.read_text().split() == ["10.10.11.5", "box.htb", "dev.box.htb"]      # dans le scope seulement


# ── Rapport et tableau de bord ────────────────────────────────────────────────

def test_bounty_report_template():
    st = bb_state(header="X-Bug-Bounty: me")
    f = Finding(source="nuclei", title="Git Config", url="https://ex.com/.git/config?x=1", severity="high")
    md = bounty_report(st, f)
    assert md.startswith("# Git Config sur https://ex.com/.git/config?x=1")
    assert "GET /.git/config?x=1 HTTP/1.1" in md and "Host: ex.com" in md and "X-Bug-Bounty: me" in md
    for section in ("## Sévérité estimée", "## Étapes pour reproduire", "## Impact", "## Remédiation proposée"):
        assert section in md
    assert "Haute" in md and "Fuite" not in md.split("## Impact")[0]


def test_dashboard_bounty_actions():
    reg = load_registry()
    st = bb_state()
    d = dashboard.build(st, [], [], reg)
    assert d["bounty"]["subdomains"] == 0
    labels = [a["label"] for a in d["actions"]]
    assert labels[:2] == ["Régler l'en-tête du programme", "Lancer la Recon bug bounty"]
    assert not any("ports" in a for a in labels)                       # pas de nmap en bug bounty
    st.header, st.subdomains, st.urls = "X-Bug-Bounty: me", ["a.ex.com"], ["https://a.ex.com"]
    jobs = [{"tool": "subfinder", "status": "done", "tool_name": "Subfinder"}]
    labels = [a["label"] for a in dashboard.build(st, jobs, [], reg)["actions"]]
    assert labels[0].startswith("Sonder 1 sous-domaine") and "Lancer nuclei (base, lent)" in labels


# ── Serveur ───────────────────────────────────────────────────────────────────

def fake_tools(home):
    d = home / "tools.d"
    d.mkdir(parents=True, exist_ok=True)
    py = lambda code: f"python3 -c \"{code}\""                          # noqa: E731
    (d / "fake.yaml").write_text(yaml.safe_dump({"tools": [
        {"id": "fake-subs", "name": "subs", "phase": "recon", "needs": "python3", "parser": "subdomains",
         "cmd": py("print('a.ex.com'); print('admin.ex.com'); print('evil.org')") + " {target}"},
        {"id": "fake-crawl", "name": "crawl", "phase": "recon", "needs": "python3", "parser": "urls",
         "cmd": py("print('https://a.ex.com/go?next=/x'); print('https://a.ex.com/a.js')") + " {url} {header}"},
    ]}))


def wait_job(c, job_id):
    for _ in range(100):
        j = next(j for j in c.get("/api/workspaces/bb/jobs", headers=H).json() if j["id"] == job_id)
        if j["status"] != "running":
            return j
        time.sleep(0.1)
    raise AssertionError(j)


def test_bounty_workspace_end_to_end(isolated_home):
    fake_tools(isolated_home)
    with TestClient(create_app("t")) as c:
        r = c.post("/api/workspaces", headers=H, json={"name": "bb", "target": "*.ex.com", "mode": "bounty",
                                                       "exclude": ["admin.ex.com"], "header": "X-Bug-Bounty: me"})
        assert r.status_code == 201, r.text
        assert r.json()["target"] == "ex.com" and r.json()["exclude"] == ["admin.ex.com"]
        assert c.patch("/api/workspaces/bb", headers=H, json={"header": "pas un en-tête"}).status_code == 400
        assert c.patch("/api/workspaces/bb", headers=H, json={"mode": "bounty"}).status_code == 200
        bad = c.post("/api/workspaces", headers=H, json={"name": "x", "target": "ex.com", "exclude": ["ex.com"]})
        assert bad.status_code == 400

        # Outil visant un hôte exclu : refusé
        r = c.post("/api/workspaces/bb/jobs", headers=H, json={"tool": "whatweb", "preview": True,
                                                               "values": {"url": "https://admin.ex.com"}})
        assert r.status_code == 403 and "exclu" in r.json()["detail"]
        r = c.post("/api/workspaces/bb/jobs", headers=H, json={"tool": "whatweb", "preview": True,
                                                               "values": {"url": "https://a.ex.com"}})
        assert "--header 'X-Bug-Bounty: me'" in r.json()["command"]
        # Les fichiers de listes ne se remplacent pas depuis l'interface
        r = c.post("/api/workspaces/bb/jobs", headers=H, json={"tool": "nuclei", "preview": True,
                                                               "values": {"urls_file": "/etc/passwd"}})
        assert "/etc/passwd" not in r.json()["command"] and "urls.txt" in r.json()["command"]
        # Bruyant en bug bounty : confirmation
        assert c.post("/api/workspaces/bb/jobs", headers=H, json={"tool": "nikto",
                      "values": {"url": "https://a.ex.com"}}).status_code == 409

        job = wait_job(c, c.post("/api/workspaces/bb/jobs", headers=H, json={"tool": "fake-subs"}).json()["id"])
        assert job["parsed"] == "1 sous-domaine(s), 1 nouveau(x)"
        st = c.get("/api/workspaces/bb", headers=H).json()
        assert st["subdomains"] == ["a.ex.com"]
        assert c.get("/api/workspaces/bb/files/subdomains", headers=H).text.split() == ["ex.com", "a.ex.com"]

        job = wait_job(c, c.post("/api/workspaces/bb/jobs", headers=H, json={
            "tool": "fake-crawl", "values": {"url": "https://a.ex.com"}}).json()["id"])
        assert "X-Bug-Bounty: me" in job["command"]
        assert job["parsed"].startswith("2 URL(s), 2 nouvelle(s), 1 à regarder")
        ep = c.get("/api/workspaces/bb/endpoints?q=.js", headers=H).json()
        assert ep == {"total": 1, "items": ["https://a.ex.com/a.js"]}
        assert c.get("/api/workspaces/bb", headers=H).json()["endpoint_count"] == 2
        assert c.get("/api/workspaces/bb/files/nope", headers=H).status_code == 404

        lead = next(f for f in c.get("/api/workspaces/bb", headers=H).json()["findings"] if f["source"] == "urls")
        md = c.post("/api/workspaces/bb/findings/report", headers=H,
                    json={"source": lead["source"], "title": lead["title"], "url": lead["url"]}).text
        assert "redirige la victime" in md and "X-Bug-Bounty: me" in md
        assert c.post("/api/workspaces/bb/findings/report", headers=H,
                      json={"source": "x", "title": "y"}).status_code == 404

        dash = c.get("/api/workspaces/bb/dashboard", headers=H).json()
        assert dash["bounty"]["subdomains"] == 1 and dash["bounty"]["leads"] == 1
        assert c.post("/api/workspaces/bb/autopilot", headers=H).status_code == 400


# ── Vérification des bugs ─────────────────────────────────────────────────────

def test_header_cannot_redirect_requests():
    for bad in ("Host: evil.org", "host:evil.org", "Content-Length: 0", "Transfer-Encoding: chunked",
                "X-Forwarded-Host: evil.org"):
        with pytest.raises(ValueError):
            validate_header(bad)


def test_patch_cannot_exclude_the_target_itself(isolated_home):
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "bb", "target": "ex.com", "mode": "bounty"})
        r = c.patch("/api/workspaces/bb", headers=H, json={"exclude": ["ex.com"]})
        assert r.status_code == 400 and "exclusions" in r.json()["detail"]
        assert c.patch("/api/workspaces/bb", headers=H, json={"header": "Host: evil.org"}).status_code == 400
        assert c.patch("/api/workspaces/bb", headers=H, json={"exclude": ["admin.ex.com"]}).status_code == 200


def _script(path, first_line):
    path.write_text(first_line + "\necho ok\n")
    path.chmod(0o755)


@pytest.mark.skipif(os.name == "nt", reason="faux binaire écrit en script #! : Linux seulement")
def test_python_httpx_is_not_projectdiscovery_httpx(tmp_path, monkeypatch):
    """Kali : /usr/bin/httpx est le client HTTP Python ; le bon outil s'appelle httpx-toolkit."""
    from chocoscan import registry
    sysbin, gobin = tmp_path / "usr-bin", tmp_path / "go-bin"
    sysbin.mkdir(), gobin.mkdir()
    _script(sysbin / "httpx", "#!/usr/bin/python3")
    monkeypatch.setattr(registry, "extra_path", lambda: str(sysbin))
    reg = load_registry()
    assert not reg.get("httpx").installed                      # seul le client Python : absent

    _script(sysbin / "httpx-toolkit", "#!/bin/sh")
    assert reg.get("httpx").installed
    argv = build_argv(reg.get("httpx"), {"subdomains_file": "s", "out": "o"})
    assert argv[0] == str(sysbin / "httpx-toolkit")

    (sysbin / "httpx-toolkit").unlink()
    _script(gobin / "httpx", "#!/bin/sh")                       # go install : plus loin dans le PATH
    monkeypatch.setattr(registry, "extra_path", lambda: f"{sysbin}:{gobin}")
    assert build_argv(reg.get("httpx"), {"subdomains_file": "s", "out": "o"})[0] == str(gobin / "httpx")

    _script(sysbin / "getallurls", "#!/bin/sh")                 # gau sous son nom Kali
    assert reg.get("gau").installed
    assert build_argv(reg.get("gau"), {"target": "ex.com", "out": "o"})[0] == str(sysbin / "getallurls")
