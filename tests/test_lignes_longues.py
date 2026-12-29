"""Une sortie ou une page piégée (longue ligne, base64, points) ne doit jamais figer ChocoScan."""
import random
import time
from pathlib import Path

import pytest

from chocoscan import (chromedecrypt, codec, docsecrets, filecrack, filescan, gpp, importer, jobs, kdbx, logins, loot, nsscrypt,
                       osinttools, pivot, postexploit, scopeimport, shells, webapps, webupload)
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
    "chemin": "/a" + " " * 40_000, "chemins": "/a" + "\n" * 40_000, "mots de passe": "password=abc\n" * 4_000,
    "noms": "".join(f"user_{i}=a\nuser_{i}_password=abc\n" for i in range(4_000)), "champs": "token=a&" * (N // 8),
    "jetons": "token=" * (N // 6), "logins": "user=" * (N // 5), "prefixes": "a." * (N // 4) + "user=b\npassword=c1!",
    "PowerShell": "PSCredential(" * (N // 13), "espaces": ("password=" + " " * 4_000 + "\n") * 50,
    "net use": "net use \\\\a" * (N // 11), "echo": "echo 'a' | sudo " * (N // 16), "netrc": "machine a login b\n" * (N // 18),
    "commandes": "PGPASSWORD=abc -U a% ldapsearch -D " * (N // 35), "commentaires": "token: a #b=" * (N // 12),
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
              lambda s: webupload.guesses("http://h/up.php", "", s, "shell.php"), lambda s: webapps.probe(lambda u: (200, {"Server": s}, s.encode()), "http://h/")]
    checks += [lambda s, p=p: get_parser(p)(tmp_path / "x", "$ tool\n" + s + "\n", st)
               for p in ("responder", "holehe", "logins", "mongo", "users", "gobuster", "ffuf")]
    checks += [lambda s: get_parser("showmount")(tmp_path / "x", "Export list for 10.10.11.5:\n/" + s, st)]
    checks += [gpp._PROPERTIES_TAG.search, scopeimport.parse, lambda s: webapps.from_banner("http://h/", s, "x"),
               lambda s: nmap.script_names("smb-os-discovery", s, "10.0.0.1", "port 445"),
               lambda s: codec._maybe_session(s[:codec.MAX_INPUT]),
               lambda s: webapps._openapi({"info": {"title": s, "version": "1"}}, "")]
    for fn in checks:
        assert chrono(fn, text) < 3, "analyse trop lente (retour en arrière dans une expression)"


# Un début normal, puis une suite sans fin au pire endroit : (lecture, début, ce qui se répète, fin)
SUITES = {
    "nxc": (logins.parse, "SMB 10.0.0.1 445", " ", "x"),
    "nxc importé": (lambda s: importer.detect(s), "SMB 10.0.0.1 445", " ", "x"),
    "nxc après le secret": (lambda s: logins.merge(State("box", "10.0.0.1"), logins.parse(s)), "SMB 10.0.0.1 445 DC [+] a\\b:c", " ", "x"),
    "programme sudo": (postexploit.analyze_linux_priv, "    (root) NOPASSWD: /usr/bin/", "0", "x"),
    "groupes": (postexploit.analyze_linux_priv, "uid=0(root) groups=", "1", "x"),
    "processus root": (postexploit.analyze_linux_priv, "==ROOTPROC==\nroot /opt/", ".", "x"),
    "flag d'un fichier": (lambda s: filescan.find_flags(s.encode()), "A0{", "_", ""),
    "generator": (webapps.from_whatweb, "http://h/ [200 OK] MetaGenerator[a", " ", "x]"),
    "phrase": (docsecrets.scan_text, "passcode is", " ", ""),
    "wifi": (postexploit.scan_secrets, "Key Content\nSSID name:", " ", ""),
    "voisin": (pivot.parse_network, "10.0.0.5 dev eth0", " ", "!"),
    "débit": (scopeimport.parse, "rate 100", " ", "x"),
    "SNMP": (lambda s: get_parser("snmp")(None, s, State("box", "10.0.0.1")), 'iso.3.6.1.2.1.25.4.2.1.5.8 = STRING: "--user=a', " ", '!pass"'),
    "dig": (lambda s: get_parser("dns")(None, s, State("box", "10.0.0.1")), "a.htb. 0 IN MX 0", "\t", "a"),
    "hydra": (lambda s: get_parser("hydra")(None, s, State("box", "10.0.0.1")), "[22][ssh] host: h   login: a   password: b", " ", "x"),
    "fichier coupé": (loot.extract, "CHOCOLOOT-START:/a", "\n", "x"),
    "formulaire": (postexploit.scan_secrets, "password=a&", "é", "x"),
    "curl": (postexploit.scan_secrets, "curl -u ", "=", "a"),
    "correctifs Windows": (postexploit.analyze_windows_priv, "Hotfix(s):", " ", "a"),
    "env_keep": (postexploit.analyze_linux_priv, "    (root) NOPASSWD: /usr/bin/vim\nenv_keep+=", " ", "x"),
    "SUID": (postexploit.analyze_linux_priv, "-rws", " ", "x"),
    "socket Docker": (postexploit.analyze_linux_priv, "srw-rw---- 1 root ", "/", "!"),
    "fichier système": (postexploit.analyze_linux_priv, "-rw-rw-rw-", " ", "x"),
    "cron": (postexploit.analyze_linux_priv, "==CRON==\n* * * * *", " ", "x"),
    "whoami": (shells.current_account, "whoami\nbox\\bob", " ", "!"),
    "échec discret": (jobs.quiet_error, "SMB 10.0.0.1 445 DC [-] Principal: ", "failed [-] ", "x"),
    "échec de sqlmap": (jobs.quiet_error, "[", "1:", "] [ERROR] x"),
    "requêtes de ffuf": (lambda s: get_parser("ffuf")(Path("x"), s, None), "", ":: Progress: [1/2] :: Job ", "[1/1]"),
}


@pytest.mark.parametrize("suite", sorted(SUITES))
def test_une_suite_sans_fin_ne_bloque_pas(suite):
    lecture, debut, motif, fin = SUITES[suite]
    assert chrono(lecture, debut + motif * N + fin) < 3, "analyse trop lente (retour en arrière dans une expression)"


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


def test_flags_dans_un_gros_fichier():
    assert chrono(filescan.find_flags, random.Random(1).randbytes(20 * 1024 * 1024)) < 3


def test_reconnaitre_un_fichier_ne_lit_que_son_debut(tmp_path, monkeypatch):
    """Le butin est relu à chaque ouverture de l'onglet : un disque ou une sauvegarde peut y peser des gigaoctets."""
    big = tmp_path / "disque.vmdk"
    with big.open("wb") as f:
        f.truncate(50 * 1024 * 1024)
    monkeypatch.setattr(Path, "read_bytes", lambda self: pytest.fail("fichier lu en entier"))
    assert not kdbx.is_kdbx(big)
    assert chromedecrypt.classify(big) is nsscrypt.classify(big) is filecrack.detect_kind(big) is None


def test_nom_de_fichier_trop_long_refuse_proprement(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    from chocoscan import filehub
    from chocoscan.workspace import Workspace
    ws = Workspace("box")
    (ws.dir / "files").mkdir(parents=True)
    assert filehub.path_in_hub(ws, "a" * 5000) is None
