"""Importer un résultat obtenu hors de ChocoScan : outil reconnu, résultats rangés, scope respecté."""
import json
import time

import pytest
from fastapi.testclient import TestClient

from chocoscan import importer
from chocoscan.server import create_app
from chocoscan.workspace import State, Workspace

IP = "10.10.10.5"
H = {"X-Token": "t"}

NMAP = f"""┌──(kali㉿kali)-[~]
└─$ sudo nmap -sV -sC --reason {IP}
Starting Nmap 7.94SVN ( https://nmap.org ) at 2026-12-28 12:41 UTC
Nmap scan report for {IP}
Host is up, received echo-reply ttl 63 (0.02s latency).
Not shown: 995 closed tcp ports (reset)
PORT     STATE    SERVICE       REASON         VERSION
22/tcp   open     ssh           syn-ack ttl 63 OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 (Ubuntu Linux; protocol 2.0)
| ssh-hostkey:
|_  256 aa:bb (ED25519)
80/tcp   open     http          syn-ack ttl 63 Apache httpd 2.4.41 ((Ubuntu))
|_http-title: Did not follow redirect to http://box.htb/
443/tcp  open     ssl/http      syn-ack ttl 63 nginx
389/tcp  open     ldap          syn-ack ttl 63 Microsoft Windows Active Directory LDAP (Domain: corp.htb, Site: Default)
8080/tcp filtered http-proxy    no-response
"""
NXC = f"""└─$ nxc smb {IP} -u marie -p 'Bonbon1!'
SMB         {IP}      445    DC01             [*] Windows Server 2019 (name:DC01) (domain:corp.htb)
SMB         {IP}      445    DC01             [+] corp.htb\\marie:Bonbon1!
"""


def state(**kw):
    return State(name="b", target=IP, scope=[IP, "box.htb"], **kw)


def read(tmp_path, text, st=None):
    return importer.read(text, tmp_path / "import", st or state())


def test_nmap_copie_du_terminal(tmp_path):
    res, kinds, skipped = read(tmp_path, NMAP)
    assert [k.id for k in kinds] == ["nmap"] and not skipped
    got = {s.port: (s.name, s.product, s.version, s.extrainfo) for s in res.services}
    assert got[22] == ("ssh", "OpenSSH", "8.2p1 Ubuntu 4ubuntu0.5", "Ubuntu Linux; protocol 2.0")
    assert got[80] == ("http", "Apache httpd", "2.4.41", "(Ubuntu)")
    assert got[443] == ("ssl/http", "nginx", "", "") and 8080 not in got
    assert set(res.urls) == {f"http://{IP}", f"https://{IP}"}
    assert {h.name for h in res.hostnames} == {"box.htb", "corp.htb"}             # redirection et LDAP
    assert importer.command(NMAP, kinds) == ["nmap", "-sV", "-sC", "--reason", IP]


def test_nmap_grepable_et_tableau_sans_en_tete(tmp_path):
    res, _, _ = read(tmp_path, f"Host: {IP} (box.htb)\tPorts: 22/open/tcp//ssh//OpenSSH 8.2/, 25/closed/tcp//smtp///\n")
    assert [(s.host, s.port, s.version) for s in res.services] == [(IP, 22, "8.2")]
    res, _, _ = read(tmp_path, "21/tcp open  ftp     vsftpd 3.0.3\n")
    assert [(s.host, s.port, s.product) for s in res.services] == [(IP, 21, "vsftpd")]


def test_une_autre_machine_est_laissee_de_cote(tmp_path):
    text = NMAP.replace(IP, "10.10.10.99")
    res, _, skipped = read(tmp_path, text)
    assert not res.services and not res.urls and not res.hostnames and skipped == ["10.10.10.99"]
    # … sauf si nmap lui donne un nom du scope : la box a une nouvelle IP
    res, _, skipped = read(tmp_path, text.replace("report for 10.10.10.99", "report for box.htb (10.10.10.99)"))
    assert len(res.services) == 4 and not skipped


@pytest.mark.parametrize("text, kind, urls", [
    ("[+] Url:                     http://box.htb/app\n/admin                (Status: 301) [Size: 0] [--> /admin/]\n",
     "gobuster", ["http://box.htb/app/admin"]),
    ("└─$ gobuster dir -u http://box.htb:81 -w x\n/a (Status: 200) [Size: 3]\n", "gobuster", ["http://box.htb:81/a"]),
    (" :: URL              : http://box.htb/FUZZ\nadmin                   [Status: 301, Size: 0, Words: 1, Lines: 1, Duration: 1ms]\n",
     "ffuf", ["http://box.htb/admin"]),
    ('{"commandline":"ffuf -u http://box.htb/FUZZ","results":[{"url":"http://box.htb/x","status":200,"length":1,"words":1}]}',
     "ffuf-json", ["http://box.htb/x"]),
    ("301      GET        9l       28w      313c http://box.htb/js => http://box.htb/js/\n", "feroxbuster", ["http://box.htb/js"]),
])
def test_pages_trouvees(tmp_path, text, kind, urls):
    res, kinds, _ = read(tmp_path, text)
    assert [k.id for k in kinds] == [kind] and [f.url for f in res.findings] == urls


@pytest.mark.parametrize("text, kind, expected", [
    ("http://box.htb [200 OK] Apache[2.4.41], Country[RESERVED][ZZ], WordPress[5.8]\n", "whatweb", "WordPress"),
    ("http://box.htb [301,200] [Accueil] [Apache/2.4.41 (Ubuntu)] [Bootstrap:4,PHP:7.4.3]\n", "httpx", "PHP 7.4.3"),
    ('{"target_url":"http://box.htb/","interesting_findings":[],"version":{"number":"5.8","status":"insecure"},"plugins":{}}',
     "wpscan", "WordPress"),
    ('{"template-id":"git-config","info":{"name":"Git Config","severity":"medium"},"matched-at":"http://box.htb/.git/config"}\n',
     "nuclei", "Git Config"),
    ('{"url":"http://box.htb","status_code":200,"title":"Accueil"}\n', "httpx", "box.htb"),
    ("- Nikto v2.5.0\n+ Target IP:          10.10.10.5\n+ /admin/: This might be interesting.\n", "nikto", "This might be interesting"),
    ("dev.box.htb.\t604800\tIN\tA\t10.10.10.5\n", "dns", "dev.box.htb"),
    ('iso.3.6.1.2.1.1.1.0 = STRING: "Linux pandora 5.4.0"\niso.3.6.1.2.1.1.5.0 = STRING: "pandora"\n', "snmp", "Informations système"),
    ("Export list for 10.10.10.5:\n/srv/partage *\n", "showmount", "/srv/partage"),
    ("2026/12/28 12:00:00 >  [+] VALID USERNAME:\t lea@corp.htb\n", "users", "lea"),
    (f"Administrator:500:{'a' * 32}:{'b' * 32}:::\n", "secretsdump", "Administrator"),
    (f"[SMB] NTLMv2-SSP Hash     : paul::CORP:{'1' * 16}:{'2' * 32}:{'3' * 40}\n", "responder", "paul"),
    (f"$krb5asrep$23$lea@CORP.HTB:{'a' * 32}${'b' * 64}\n", "hashes", "lea"),
])
def test_les_autres_outils_annonces(tmp_path, text, kind, expected):
    res, kinds, skipped = read(tmp_path, text)
    assert [k.id for k in kinds] == [kind] and not skipped
    assert expected in " ".join(importer.summary(res))


def test_nuclei_du_terminal_et_en_liste_json(tmp_path):
    res, kinds, _ = read(tmp_path, """
[git-config] [http] [medium] http://box.htb/.git/config
[2026-12-28 12:00:00] [CVE-2021-41773:LFI] [http] [high] http://box.htb/icons/.%2e/ ["root:x:0:0","bin"]
[ssh-auth-methods] [javascript] [info] 10.10.10.5:22 ["["password"]"]
[apache-detect] [failed] [http] [info] http://box.htb
[git-config] [http] [medium] http://ailleurs.example/.git/config
""")
    assert [k.id for k in kinds] == ["nuclei"]
    assert [(f.title, f.severity, f.url) for f in res.findings] == [
        ("git-config", "medium", "http://box.htb/.git/config"),
        ("CVE-2021-41773 (LFI)", "high", "http://box.htb/icons/.%2e/"), ("ssh-auth-methods", "info", "10.10.10.5:22")]
    assert "CVE-2021-41773" in res.findings[1].detail and "root:x:0:0" in res.findings[1].detail
    row = {"template-id": "git-config", "info": {"name": "Git Config", "severity": "medium"}, "matched-at": "http://box.htb/.git/config"}
    for text in (json.dumps([row, row]), json.dumps([row], indent=2)):                    # nuclei -json-export
        res, kinds, _ = read(tmp_path, text)
        assert [k.id for k in kinds] == ["nuclei"] and res.findings[0].title == "Git Config"


WPSCAN = """_______________________________________________________________
         WordPress Security Scanner by the WPScan Team
                         Version 4.2.1
_______________________________________________________________

[+] URL: http://box.htb/ [10.10.10.5]
[+] Started: Mon Dec 28 12:00:00 2026

Interesting Finding(s):

[+] Headers
 | Interesting Entry: Server: Apache/2.4.41 (Ubuntu)
 | Found By: Headers (Passive Detection)

[+] WordPress version 5.8 identified (Insecure, released on 2021-07-20).
 | Found By: Rss Generator (Passive Detection)
 |
 | [!] 2 vulnerabilities identified:
 |
 | [!] Title: WP < 5.8.3 - SQL Injection via WP_Query
 |     Fixed in: 5.8.3
 |     References:
 |      - https://wpscan.com/vulnerability/7f768bcf
 |      - https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-21661
 |
 | [!] Title: WP < 6.0.2 - Reflected Cross-Site Scripting
 |     Fixed in: 5.8.5

[+] WordPress theme in use: twentytwentyone
 | Location: http://box.htb/wp-content/themes/twentytwentyone/
 | Version: 1.4 (80% confidence)

[+] Enumerating Vulnerable Plugins (via Passive Methods)

[i] Plugin(s) Identified:

[+] mail-masta
 | Location: http://box.htb/wp-content/plugins/mail-masta/
 |
 | [!] 1 vulnerability identified:
 |
 | [!] Title: Mail Masta <= 1.0 - Unauthenticated Local File Inclusion (LFI)
 |     Reference: https://www.exploit-db.com/exploits/40290/
 |
 | Version: 1.0 (100% confidence)

[+] Enumerating Users (via Passive and Aggressive Methods)

[i] User(s) Identified:

[+] admin
 | Found By: Author Posts - Author Pattern (Passive Detection)

[+] lea
 | Found By: Author Id Brute Forcing

[+] Performing password attack on Wp Login against 2 user/s
[SUCCESS] - lea / Praline9!

[!] Valid Combinations Found:
 | Username: lea, Password: Praline9!

[!] No WPScan API Token given, as a result vulnerability data has not been output.
[+] Finished: Mon Dec 28 12:01:00 2026
"""


def test_wpscan_du_terminal_comme_son_json(tmp_path):
    res, kinds, skipped = read(tmp_path, WPSCAN)
    assert [k.id for k in kinds] == ["wpscan"] and not skipped
    assert [(a.name, a.version) for a in res.webapps] == [("WordPress", "5.8")]
    assert [(f.title, f.detail) for f in res.findings] == [
        ("Cœur WordPress : WP < 5.8.3 - SQL Injection via WP_Query", "CVE-2022-21661"),
        ("Cœur WordPress : WP < 6.0.2 - Reflected Cross-Site Scripting", ""),
        ("Extension mail-masta : Mail Masta <= 1.0 - Unauthenticated Local File Inclusion (LFI)", ""),
        ("2 compte(s) WordPress énuméré(s)", "admin, lea")]
    assert [(c.user, c.secret, c.valid) for c in res.creds] == [("lea", "Praline9!", True)]
    res, _, _ = read(tmp_path, json.dumps({
        "target_url": "http://box.htb/", "interesting_findings": [], "version": None, "password_attack": {"lea": {"password": "Praline9!"}},
        "main_theme": {"slug": "vieux", "vulnerabilities": [{"title": "Vieux < 2 - XSS", "references": {"cve": ["2020-1234"]}}]}}))
    assert [(f.title, f.detail) for f in res.findings] == [("Thème vieux : Vieux < 2 - XSS", "CVE-2020-1234")]
    assert [(c.user, c.secret) for c in res.creds] == [("lea", "Praline9!")]


@pytest.mark.parametrize("shown, product, version, extra", [
    ("OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 (Ubuntu Linux; protocol 2.0)", "OpenSSH", "8.2p1 Ubuntu 4ubuntu0.5", "Ubuntu Linux; protocol 2.0"),
    ("OpenSSH for_Windows_8.1 (protocol 2.0)", "OpenSSH", "for_Windows_8.1", "protocol 2.0"),
    ("Apache httpd 2.4.52 ((Ubuntu) OpenSSL/1.1.1)", "Apache httpd", "2.4.52", "(Ubuntu) OpenSSL/1.1.1"),
    ("Microsoft SQL Server 2017 14.00.1000.00; RTM", "Microsoft SQL Server 2017", "14.00.1000.00; RTM", ""),
    ("Microsoft SQL Server 2008 R2 10.50.1600.00; RTM", "Microsoft SQL Server 2008 R2", "10.50.1600.00; RTM", ""),
    ("Windows Server 2016 Standard 14393 microsoft-ds", "Windows Server 2016 Standard 14393 microsoft-ds", "", ""),
    ("Microsoft DNS 6.1.7601 (1DB15D39) (Windows Server 2008 R2 SP1)", "Microsoft DNS", "6.1.7601 (1DB15D39)", "Windows Server 2008 R2 SP1"),
    ("Samba smbd 3.X - 4.X (workgroup: WORKGROUP)", "Samba smbd", "3.X - 4.X", "workgroup: WORKGROUP"),
    ("PostgreSQL DB 9.6.0 or later", "PostgreSQL DB", "9.6.0 or later", ""),
    ("2-4 (RPC #100000)", "", "2-4", "RPC #100000"),
    ("Apache Tomcat/Coyote JSP engine 1.1", "Apache Tomcat/Coyote JSP engine", "1.1", ""),
    ("nginx", "nginx", "", ""), ("", "", "", ""),
])
def test_produit_et_version_coupes_comme_dans_le_xml(shown, product, version, extra):
    assert importer._product(shown) == (product, version, extra)


def test_vhosts_de_ffuf(tmp_path):
    text = (f" :: URL              : http://{IP}/\n :: Header           : Host: FUZZ.box.htb\n"
            "dev                     [Status: 200, Size: 10, Words: 1, Lines: 1, Duration: 1ms]\n")
    res, _, _ = read(tmp_path, text, state(domain="box.htb"))
    assert [h.name for h in res.hostnames] == ["dev.box.htb"] and res.urls == ["http://dev.box.htb"]


def test_un_terminal_avec_plusieurs_outils(tmp_path):
    res, kinds, _ = read(tmp_path, NMAP + NXC + f"[22][ssh] host: {IP}   login: paul   password: Sucre2\n")
    assert [k.id for k in kinds] == ["nmap", "logins", "hydra"]
    assert len(res.services) == 4 and res.logins[0].success and [c.user for c in res.creds] == ["paul"]


def test_un_texte_quelconque_garde_ses_mots_de_passe(tmp_path):
    res, kinds, _ = read(tmp_path, "Voir intranet.box.htb\nusername: lea\npassword: Praline9!\n", state(domain="box.htb"))
    assert not kinds and [(c.user, c.secret) for c in res.creds] == [("lea", "Praline9!")]
    assert [h.name for h in res.hostnames] == ["intranet.box.htb"]


def test_comptes_d_enum4linux_ng(tmp_path):
    res, kinds, _ = read(tmp_path, "'1103':\n  username: lea\n  name: Lea\n  acb: '0x00000210'\n")
    assert [k.id for k in kinds] == ["users"] and [u.name for u in res.users] == ["lea"]


def test_un_fichier_abime_garde_ce_qui_se_lit(tmp_path):
    port = '<port protocol="tcp" portid="{}"><state state="open"/><service name="ssh"/></port>'
    xml = f'<nmaprun><host><address addr="{IP}" addrtype="ipv4"/><ports>{port.format("2%2")}{port.format(22)}</ports></host></nmaprun>'
    assert [s.port for s in read(tmp_path, xml)[0].services] == [22]
    res, _, _ = read(tmp_path, "http://[cassé [200 OK] PHP[7.4.3]\nhttp://box.htb [200 OK] PHP[7.4.3]\n")
    assert [a.host for a in res.webapps] == ["box.htb"]


def test_un_xml_piege_n_est_pas_lu(tmp_path):
    bomb = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>'
    assert not read(tmp_path, bomb)[0].services


@pytest.mark.parametrize("text", [
    "a " * 1_000_000 + "\n" + " " * 1_000_000 + "\n" + "x\n" * 100_000,
    "\n" * 1_000_000, " \n" * 500_000,
    ("a" + " " * 19_000 + "b\n") * 100, ("[" * 19_000 + "\n") * 100,
    "<nmaprun " * 100_000, "<nmaprun args=" * 50_000,
    '[{"a":1},' * 200_000, "[" * 1_000_000,
    ("http://a [200]" + " [a" * 6000 + "\n") * 100, ("[a] [http] [info] x" + " [" * 9000 + "\n") * 100,
], ids=["mots", "lignes vides", "espaces", "trous", "crochets", "xml", "xml args", "json", "json profond", "httpx", "nuclei"])
def test_un_texte_enorme_ne_fige_pas(text):
    start = time.monotonic()
    importer.preview(text, state())
    importer.command(text, importer.detect(text))
    assert time.monotonic() - start < 10


def test_un_gros_json_n_est_lu_qu_une_fois_pour_le_reconnaitre(monkeypatch):
    text = json.dumps({"url": "http://box.htb", "status_code": 200, "title": "x" * 1000})
    calls, real = [], json.loads
    monkeypatch.setattr(importer.json, "loads", lambda t: calls.append(1) or real(t))
    assert [k.id for k in importer.detect(text)] == ["httpx"] and len(calls) == 1


def test_importer_dans_une_fiche_sans_dossier_de_jobs():
    ws = Workspace("neuve")
    ws.create(IP)
    if ws.jobs_dir.exists():
        ws.jobs_dir.rmdir()
    with TestClient(create_app("t")) as c:
        r = c.post("/api/workspaces/neuve/import", headers=H, content=b"22/tcp open  ssh  OpenSSH 8.2\n")
        assert r.status_code == 200, r.text


def test_par_l_interface(monkeypatch):
    ws = Workspace("importe")
    ws.create(IP, domain="box.htb")
    app = create_app("t")
    cve = []
    with TestClient(app) as c:
        monkeypatch.setattr(app.state.jobs, "after_scan", lambda w: cve.append(w.name))
        url = "/api/workspaces/importe/import"
        seen = c.post(f"{url}?preview=true", headers=H, content=(NMAP + NXC).encode()).json()
        assert seen["kinds"] == ["nmap", "NetExec"] and any("22/tcp ssh" in x for x in seen["found"])
        assert not ws.load().services                                             # un aperçu ne range rien
        r = c.post(f"{url}?filename=../scan.txt", headers=H, content=(NMAP + NXC).replace("\n", "\r\n").encode("utf-16"))
        assert r.status_code == 200, r.text
        job = r.json()["job"]
        assert job["status"] == "done" and job["tool_name"] == "Importé : nmap + NetExec" and "4 service(s)" in job["parsed"]
        assert cve == ["importe"]                                                 # CVE cherchées comme après nmap
        st = ws.load()
        assert len(st.services) == 4 and st.creds[0].user == "marie" and st.creds[0].access == {"smb": "ok"}
        assert any(e.kind == "job" and e.command.startswith("nmap ") for e in st.journal)
        assert [j["id"] for j in c.get("/api/workspaces/importe/jobs", headers=H).json()] == [job["id"]]
        for bad in (b"", b"\x7fELF\x00\x00", b"rien ici"):
            assert c.post(url, headers=H, content=bad).status_code == 400
        assert json.loads((ws.jobs_dir / f"{job['id']}.job.json").read_text(encoding="utf-8"))["status"] == "done"
