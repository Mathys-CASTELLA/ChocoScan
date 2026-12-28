"""Une sortie ou une page piégée (longue ligne, base64, points) ne doit jamais figer ChocoScan."""
import time

import pytest

from chocoscan import codec, docsecrets, gpp, osinttools, pivot, postexploit, scopeimport, webapps, webupload
from chocoscan.parsers import get_parser, nmap
from chocoscan.workspace import State

N = 200_000
PIEGES = {
    "points": "." * N, "chiffres": "1." * (N // 2), "a.": "a." * (N // 2), "a-": "a-" * (N // 2), "a@": "a@" * (N // 2),
    "mot": "a" * N, "base64": "<img src=data:image/png;base64," + "A" * N + ">", "shell": "shell." * (N // 6),
    "vides": "\n" * (N // 4), "crlf": "\r\n" * (N // 4), "tabs": "\t" * N, "crochets": "SMB 10.0.0.1 445 DC " + "[+] " * (N // 4),
    "balises": "<" * N, "meta": "<meta " * (N // 6), "script": "<script>" * (N // 8),
    "nombre": "1" * N, "trous": ("a" + " " * 19_000 + "b\n") * 10, "parentheses": "(\n" * (N // 2),
    "groupes": "uid=0(root) groups=" + "1(" * (N // 2), "cron": "* * * * * root " + "chmod " * (N // 6),
    "msi": "AlwaysInstallElevated " * (N // 22), "taches": "Scheduled Task" * (N // 14),
    "nxc": "SMB 10.0.0.1 445 DC [+] a\\b:c" + " " * N + "x", "rpcclient": "user:[\n" * (N // 7), "comptes": "Account:a Name:" * (N // 15),
    "gpp": "<Properties " * (N // 12), "tirets": "X-" * (N // 2), "requete": "rate " + "1" * N, "session": "a_1" * (N // 3),
}


def chrono(fn, text):
    t = time.perf_counter()
    fn(text)
    return time.perf_counter() - t


@pytest.mark.parametrize("piege", sorted(PIEGES))
def test_analyses_des_sorties_et_des_pages(piege, tmp_path):
    text = PIEGES[piege]
    st = State("box", "10.10.11.5")
    checks = [postexploit.scan_secrets, postexploit.analyze_linux_priv, postexploit.analyze_windows_priv,
              postexploit.detect_flags, pivot.parse_network, docsecrets.scan_text, osinttools.scrape_names,
              lambda s: webupload.guesses("http://h/up.php", "", s, "shell.php"), lambda s: webapps.probe(lambda u: (200, {}, s.encode()), "http://h/")]
    checks += [lambda s, p=p: get_parser(p)(tmp_path / "x", "$ tool\n" + s + "\n", st)
               for p in ("responder", "holehe", "logins", "mongo", "users", "gobuster", "ffuf")]
    checks += [gpp._PROPERTIES_TAG.search, scopeimport.parse, lambda s: webapps.from_banner("http://h/", s, "x"),
               lambda s: nmap.script_names("smb-os-discovery", s, "10.0.0.1", "port 445"),
               lambda s: codec._maybe_session(s[:codec.MAX_INPUT]),
               lambda s: webapps._openapi({"info": {"title": s, "version": "1"}}, "")]
    for fn in checks:
        assert chrono(fn, text) < 3, "analyse trop lente (retour en arrière dans une expression)"


def test_ce_qui_etait_trouve_l_est_toujours():
    found = {(f["name"], f["value"]) for f in postexploit.scan_secrets(
        "config.db_password=Sup3r!\nexport API_KEY='abc def'\n- redis-pwd: hunter2\nx.http://bob:pw@db.local/")}
    assert {("config.db_password", "Sup3r!"), ("API_KEY", "abc def"), ("redis-pwd", "hunter2")} <= found
    assert any(v == "x.http://bob:pw@db.local" for _, v in found)
    assert webupload.told_names('{"path":"\\/data\\/shell.php5"} http://h:8000/f/1_shell.phtml') == [
        "/data/shell.php5", "http://h:8000/f/1_shell.phtml"]
    assert osinttools.scrape_names("<p>Fergus Smith</p><script>var x = 'Jean Faux';") == ["Fergus Smith"]
    assert dict(gpp._ATTR.findall('<Properties userName="svc" cpassword="AbC"/>')) == {"userName": "svc", "cpassword": "AbC"}


def test_ce_que_lisaient_les_expressions_corrigees_l_est_toujours(tmp_path):
    st = State("box", "10.10.11.5")
    leads = postexploit.analyze_linux_priv("uid=1000(lea) gid=1000(lea) groups=1000(lea),999(docker)\n"
                                           "    (root) NOPASSWD: /usr/bin/vim\n    (ALL : ALL) /usr/bin/find\n")
    text = str(leads["findings"])
    assert all(x in text for x in ("docker", "vim", "find"))
    peas = postexploit.analyze_windows_priv("AlwaysInstallElevated set to 1 in HKLM! : 1\nScheduled Task X (everyone FullControl)")
    assert {"AlwaysInstallElevated", "Tâche planifiée modifiable"} <= {f["title"] for f in peas["checks"]}
    assert not postexploit.analyze_windows_priv("AlwaysInstallElevated is not enabled = 0")["checks"]
    users = get_parser("users")(tmp_path / "x", "index: 0x1 RID: 0x1f4 acb: 0x10 Account: lea\tName: Lea\tDesc: stage 2026\n"
                                "user:[paul] rid:[0x450]\nSMB x 445 DC 1103: CORP\\svc_web (SidTypeUser)\n", st).users
    assert {(u.name, u.desc) for u in users} == {("lea", "stage 2026"), ("paul", ""), ("svc_web", "")}
    scope = scopeimport.parse("Rate limit: 300 requests per minute\nHeader:X-Bug-Bounty: lea\n*.box.htb")
    assert scope["rate"] == 5 and scope["header"] == "X-Bug-Bounty: lea"
    assert [(a.name, a.version) for a in webapps.from_banner("http://h/", "Apache/2.4.41 (Ubuntu) PHP/7.4.3", "x")] == [
        ("Apache httpd", "2.4.41"), ("PHP", "7.4.3")]
    assert codec._maybe_session('language|s:5:"fr_FR";username|s:3:"lea";')
    assert webapps.host_port("http://[") == ("", 80) and not webapps.allowed("http://[", st)


def test_nom_de_fichier_trop_long_refuse_proprement(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    from chocoscan import filehub
    from chocoscan.workspace import Workspace
    ws = Workspace("box")
    (ws.dir / "files").mkdir(parents=True)
    assert filehub.path_in_hub(ws, "a" * 5000) is None
