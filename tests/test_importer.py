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


def test_un_xml_piege_n_est_pas_lu(tmp_path):
    bomb = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>'
    assert not read(tmp_path, bomb)[0].services


def test_un_texte_enorme_ne_fige_pas():
    start = time.monotonic()
    importer.preview("a " * 1_000_000 + "\n" + " " * 1_000_000 + "\n" + "x\n" * 100_000, state())
    assert time.monotonic() - start < 20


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
