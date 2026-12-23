"""Débit max du programme (bug bounty) : options de chaque outil, un seul outil à la fois, outils non limitables."""

import http.server
import threading
import time

import pytest
import yaml
from fastapi.testclient import TestClient

from chocoscan import ratelimit, repeater, webtools
from chocoscan.playbooks import fit_rate
from chocoscan.registry import Tool, build_argv, load_registry, selected_options, validate_tool
from chocoscan.server import create_app
from chocoscan.workspace import State

H = {"X-Token": "t"}
REG = load_registry()


def argv(tool_id, rate, mode="bounty", **kw):
    tool = REG.get(tool_id)
    return build_argv(tool, {v: "x" for v in tool.variables}, None, mode, "", rate, **kw)


def has(args, *expected):
    """`expected` se suit dans la commande (option puis valeur), et l'option n'y est qu'une fois."""
    n = len(expected)
    return args.count(expected[0]) == 1 and any(tuple(args[i:i + n]) == expected for i in range(len(args)))


@pytest.mark.parametrize("tool,rate,expected", [
    ("wpscan", 2, [("--throttle", "500"), ("--max-threads", "1")]),
    ("wpscan", 3, [("--throttle", "334")]),                                # arrondi vers le plus lent
    ("wpscan", 50, [("--throttle", "300")]),                               # jamais accéléré
    ("nikto", 2, [("-Pause", "1")]),
    ("nikto", 0.5, [("-Pause", "2")]),
    ("whatweb", 0.5, [("--wait", "2"), ("--max-threads", "1")]),
    ("nmap-quick", 0.5, [("--max-rate", "0.5")]),
    ("ffuf-dirs", 2.7, [("-rate", "2")]),
    ("ffuf-dirs", 0.5, [("-p", "2"), ("-t", "1")]),
    ("gobuster-dir", 2, [("--delay", "500ms"), ("-t", "1")]),              # la pause est par thread
    ("feroxbuster", 2, [("--rate-limit", "2"), ("--scan-limit", "1")]),    # la limite est par dossier
    ("httpx", 2, [("-rl", "2")]),
    ("httpx", 0.5, [("-rlm", "30"), ("-delay", "2s"), ("-t", "1")]),
    ("katana", 2, [("-rl", "2")]),
    ("katana", 0.4, [("-rl", "1"), ("-rd", "3"), ("-c", "1"), ("-p", "1")]),
    ("nuclei", 0.5, [("-rl", "1"), ("-rld", "2s")]),
    ("dnsx", 2, [("-rl", "2")]),
    ("arjun", 2, [("--rate-limit", "2")]),
    ("arjun", 0.1, [("--rate-limit", "1"), ("-d", "10")]),
    ("sqlmap", 0.5, [("--threads", "1"), ("--delay", "2")]),
    ("hydra-ssh", 0.1, [("-c", "10"), ("-t", "1")]),
    ("kerbrute-users", 2, [("--delay", "500")]),
    ("upload-probe", 2, [("--delay", "0.5")]),
    ("graphql-probe", 0.3, [("--delay", "3.34")]),
    ("defaultcreds-tomcat", 2, [("--delay", "0.5")]),
])
def test_commands_follow_the_program_rate(tool, rate, expected):
    args = argv(tool, rate)
    for pair in expected:
        assert has(args, *pair), args


def test_flags_that_would_break_the_limit_are_gone():
    assert "-rlm" not in argv("katana", 0.5)        # ignoré par katana (-rl vaut 150 par défaut)
    assert "-rlm" not in argv("dnsx", 0.5)          # n'existe pas dans dnsx
    assert "--stable" not in argv("arjun", 0.1)     # remplacerait -d par 3 à 9 s
    assert argv("git-dumper", 2)[-3] == "1"         # un seul téléchargement à la fois


def test_other_mode_in_a_bounty_workspace_keeps_the_rate():
    assert has(argv("nmap-full", 2, "ctf", force_rate=True), "--max-rate", "2")
    assert "--min-rate" not in argv("nmap-full", 2, "ctf", force_rate=True)
    assert "--max-rate" not in argv("nmap-full", 2, "ctf")
    assert has(argv("ffuf-dirs", 2, "ctf", force_rate=True), "-rate", "2")


def problem(tool_id, rate=2, options=None):
    tool = REG.get(tool_id)
    return ratelimit.problem(tool, selected_options(tool, options), ["-T3"], rate)


def test_tools_that_cannot_hold_the_rate_are_reported():
    assert "aucune option de débit" in problem("git-dumper")
    assert "échappe" in problem("httpx-captures")
    assert "-sC, -sV" in problem("nmap-quick") and problem("nmap-quick", options=["pn"]) == ""
    assert "sous 1 req/s" in problem("dnsx", 0.5) and problem("dnsx", 1) == ""
    assert "sous 1 req/s" in problem("feroxbuster", 0.5)
    for ok in ("katana", "wpscan", "nikto", "ffuf-dirs", "nuclei", "webver", "ssh-client", "subfinder", "hashcat"):
        assert problem(ok) == "", ok
    assert problem("git-dumper", 0) == ""           # pas de débit imposé, rien à signaler


def test_every_builtin_probe_accepts_delay():
    """Un outil intégré réglé par --delay doit connaître l'option, sinon il planterait au lancement."""
    for tool in REG.tools.values():
        if ratelimit._limiter(tool) is ratelimit._builtin:
            assert "{mode}" in tool.cmd.split(), tool.id


def test_custom_tools():
    phases = {"recon": "Recon"}
    base = {"id": "x", "name": "X", "phase": "recon"}
    t = validate_tool({**base, "cmd": "scanr {mode} {url}", "modes": {"bounty": "-t 5 --delay=200ms"}}, phases)
    assert build_argv(t, {"url": "u"}, None, "bounty", "", 5) == ["scanr", "-t", "1", "--delay", "200ms", "u"]
    assert ratelimit.problem(t, [], ["--delay=200ms"], 0.5) == ""
    t = validate_tool({**base, "cmd": "scanr {url}"}, phases)
    assert "aucune option" in ratelimit.problem(t, [], [], 2)
    t = validate_tool({**base, "cmd": "ffuf -u {url}"}, phases)
    assert "{mode}" in ratelimit.problem(t, [], [], 2)
    assert validate_tool({**base, "cmd": "scanr {url}", "rate": "free"}, phases).definition()["rate"] == "free"
    with pytest.raises(ValueError, match="rate"):
        validate_tool({**base, "cmd": "scanr {url}", "rate": "vite"}, phases)


def test_playbook_drops_options_that_break_the_rate():
    st = State(name="b", target="ex.com", mode="bounty", rate_limit=2)
    options, note, why = fit_rate(REG.get("nmap-quick"), None, st)
    assert options == [] and "-sC" in note and why == ""
    assert "follow" not in fit_rate(REG.get("httpx"), None, st)[0]
    assert fit_rate(REG.get("git-dumper"), None, st)[2]
    st.mode = "ctf"
    assert fit_rate(REG.get("nmap-quick"), None, st) == (None, "", "")


# ── Outils intégrés et Repeater : cadence mesurée sur un serveur local ─────────

@pytest.fixture
def site():
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(time.monotonic())
            self.send_response(302 if self.path == "/go" else 200)
            if self.path == "/go":
                self.send_header("Location", "/end")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", hits
    srv.shutdown()


def gaps(hits):
    return [b - a for a, b in zip(hits, hits[1:])]


def test_builtin_tools_space_every_request_even_redirects(site):
    url, hits = site
    op = webtools.opener(state=State(name="b", target="127.0.0.1", scope=["127.0.0.1"]), delay=0.2)
    webtools.fetch(op, url + "/go")
    webtools.fetch(op, url + "/")
    assert len(hits) == 3 and min(gaps(hits)) > 0.15


def test_repeater_series_follows_the_rate(site):
    url, hits = site
    st = State(name="b", target="127.0.0.1", scope=["127.0.0.1"])
    repeater.fuzz(st, "GET", url + "/§FUZZ§", values_text="1..3", rate=5)
    assert len(hits) == 3 and min(gaps(hits)) > 0.15


# ── Un seul outil à la fois ───────────────────────────────────────────────────

@pytest.fixture
def client(isolated_home):
    d = isolated_home / "tools.d"
    d.mkdir(parents=True)
    py = 'python3 -c "import time; time.sleep({s})" {{mode}} {{url}}'
    crawl = {"phase": "recon", "needs": "python3", "modes": {"bounty": "-rl 10"}}
    (d / "fake.yaml").write_text(yaml.safe_dump({
        "tools": [
            {"id": "crawl", "name": "Crawl", "cmd": py.format(s=0.5), **crawl},
            {"id": "long", "name": "Long", "cmd": py.format(s=30), **crawl},
            {"id": "wild", "name": "Wild", "phase": "recon", "needs": "python3", "cmd": 'python3 -c "pass" {url}'},
            {"id": "local", "name": "Local", "phase": "recon", "needs": "python3", "cmd": 'python3 -c "pass"'},
        ],
        "playbooks": [{"id": "pb", "name": "PB", "phase": "recon", "parallel": 2,
                       "steps": [{"tool": "wild", "for_each": "url"}, {"tool": "crawl", "for_each": "url"}]}],
    }), encoding="utf-8")
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "bb", "target": "ex.com"})
        r = c.patch("/api/workspaces/bb", headers=H, json={"mode": "bounty", "rate_limit": 2, "scope": ["ex.com"]})
        assert r.status_code == 200, r.text
        yield c


def launch(c, tool, **kw):
    return c.post("/api/workspaces/bb/jobs", headers=H, json={"tool": tool, "values": {"url": "http://ex.com"}, **kw})


def run_playbook(c, urls):
    from chocoscan.workspace import Workspace
    Workspace("bb").update(lambda s: setattr(s, "urls", urls))
    assert c.post("/api/workspaces/bb/playbooks/pb", headers=H).status_code == 200
    for _ in range(150):
        run = c.app.state.runner.list("bb")[0]
        if run["status"] != "running":
            break
        time.sleep(0.1)
    jobs = sorted((j for j in c.app.state.runner.jobs.jobs.values() if j.tool == "crawl"), key=lambda j: j.started)
    return run, jobs


def test_playbook_never_runs_two_limited_tools_together(client):
    run, jobs = run_playbook(client, ["http://ex.com", "http://ex.com:81", "http://ex.com:82"])
    assert run["status"] == "done" and len(jobs) == 3
    assert all(a.ended <= b.started for a, b in zip(jobs, jobs[1:]))
    assert any("Wild ne peut pas respecter" in line and "sautée" in line for line in run["log"])


def test_playbook_stays_parallel_without_a_rate(client):
    client.patch("/api/workspaces/bb", headers=H, json={"rate_limit": 0})
    _, jobs = run_playbook(client, ["http://ex.com", "http://ex.com:81"])
    assert jobs[1].started < jobs[0].ended


def test_manual_launch_waits_for_the_rate(client):
    job = launch(client, "long").json()
    r = launch(client, "crawl")
    assert r.status_code == 409 and "déjà utilisé par Long" in r.json()["detail"]
    r = client.post("/api/workspaces/bb/repeater/fuzz", headers=H,
                    json={"method": "GET", "url": "http://ex.com/§FUZZ§", "values": "1..2"})
    assert r.status_code == 409
    assert launch(client, "local").status_code == 200           # outil local : pas concerné
    assert client.delete(f"/api/workspaces/bb/jobs/{job['id']}", headers=H).status_code == 200
    for _ in range(50):
        if (r := launch(client, "crawl")).status_code == 200:
            break
        time.sleep(0.1)
    assert r.status_code == 200


def test_unlimited_tool_needs_a_confirmation(client):
    p = launch(client, "wild", preview=True).json()
    assert "ne peut pas respecter le débit max du programme (2 req/s)" in p["too_fast"]
    r = launch(client, "wild")
    assert r.status_code == 409 and "Confirme" in r.json()["detail"]
    assert launch(client, "wild", force=True).status_code == 200
    # Autre mode choisi pour ce lancement : le workspace reste en bug bounty, la limite aussi
    assert "--throttle 500" in launch(client, "wpscan", mode="ctf", preview=True).json()["command"]
    assert launch(client, "crawl", preview=True).json()["too_fast"] == ""
