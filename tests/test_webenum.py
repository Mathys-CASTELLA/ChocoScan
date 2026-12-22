"""gobuster, feroxbuster et nikto remplissent la fiche de la cible (sorties relevées sur les vrais outils)."""

from pathlib import Path
from types import SimpleNamespace

from chocoscan import dashboard
from chocoscan.jobs import strip_ansi
from chocoscan.parsers import get_parser
from chocoscan.registry import load_registry
from chocoscan.report import autopilot_report
from chocoscan.workspace import Finding, State, merge_results

U = "http://10.10.11.5:8090"


def parse(name, console):
    return get_parser(name)(Path("/x"), strip_ansi(console), None).findings


def test_tools_use_their_parser():
    reg = load_registry()
    assert [reg.get(i).parser for i in ("gobuster-dir", "feroxbuster", "nikto")] == ["gobuster", "feroxbuster", "nikto"]


def test_gobuster_paths_sizes_and_redirects():
    found = parse("gobuster", f"$ gobuster dir -u {U}/ -w /w -q -t 50\n"
                  "\r\x1b[2K/secret               (Status: 403) [Size: 2]\n"
                  "\r\x1b[2K/images               (Status: 301) [Size: 0] [--> /images/]\n"
                  "Error: error on running gobuster: context deadline exceeded\n")
    assert [(f.title, f.url, f.status, f.size) for f in found] == [
        (f"403 {U}/secret", f"{U}/secret", 403, 2), (f"301 {U}/images", f"{U}/images", 301, 0)]
    assert found[1].detail == "taille=0 redirection=/images/" and found[0].source == "gobuster"


def test_gobuster_full_urls_option():
    found = parse("gobuster", f"$ gobuster dir -u {U} -w /w -q -e\n\r\x1b[2K{U}/admin               (Status: 200) [Size: 15]\n")
    assert [f.url for f in found] == [f"{U}/admin"]


def test_feroxbuster_keeps_pages_only():
    found = parse("feroxbuster", f"""$ feroxbuster -u {U} -w /w -q --no-state
404      GET        1l        1w        4c Auto-filtering found 404-like response and created new filter; toggle off with --dont-filter

200      GET        1l        1w       18c {U}/
301      GET        0l        0w        0c {U}/images => {U}/images/
404      GET        1l        1w        4c {U}/rien
200      GET        1l        3w       15c {U}/admin
""")
    assert [(f.title, f.size) for f in found] == [(f"301 {U}/images", 0), (f"200 {U}/admin", 15)]
    assert found[0].detail == f"taille=0 mots=0 redirection={U}/images/"


def test_nikto_keeps_remarks_not_scan_info():
    found = parse("nikto", f"""$ nikto -h {U} -nointeractive
- Nikto v2.1.5
+ ERROR: Host maximum execution time of 40 seconds reached
+ Target IP:          10.10.11.5
+ Start Time:         2026-12-22 13:04:59 (GMT0)
+ Server: Apache/2.4.49 (Unix)
+ The anti-clickjacking X-Frame-Options header is not present.
+ No CGI Directories found (use '-C all' to force check all possible dirs)
+ OSVDB-3268: /images/: Directory indexing found.
+ [999957] /: Retrieved x-powered-by header: PHP/8.1.
+ 6493 items checked: 0 error(s) and 3 item(s) reported on remote host
+ End Time:           2026-12-22 13:05:05 (GMT0) (6 seconds)
+ 1 host(s) tested
""")
    assert [(f.title, f.url) for f in found] == [
        ("The anti-clickjacking X-Frame-Options header is not present.", U),
        ("/images/ : Directory indexing found.", f"{U}/images/"),
        ("/ : Retrieved x-powered-by header: PHP/8.1.", f"{U}/")]


def test_page_seen_by_several_fuzzers_is_listed_once():
    st = State(name="x", target="10.10.11.5")
    admin = {"title": f"200 {U}/admin", "url": f"{U}/admin", "status": 200}
    for source in ("ffuf", "gobuster", "feroxbuster", "nikto"):
        merge_results(st, findings=[Finding(source=source, **admin)])
    assert [f.source for f in st.findings] == ["ffuf", "nikto"]


def test_gobuster_pages_reach_dashboard_and_report():
    st = State(name="x", target="10.10.11.5")
    merge_results(st, findings=parse("gobuster", f"$ gobuster dir -u {U}\n/admin (Status: 200) [Size: 15]\n"))
    run = SimpleNamespace(started=0, ended=60, status="done", log=[], jobs=[])
    dash = dashboard.build(st, [], [], load_registry())
    assert dash["counts"]["web"] == 1
    assert f"200 {U}/admin" in autopilot_report(st, run, [], dash, None)
