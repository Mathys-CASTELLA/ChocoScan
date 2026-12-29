"""Ce qui se note tout seul (accès obtenus, flags lus dans un shell), et l'AD retiré d'une cible Linux."""
import asyncio
import sys

import pytest
from fastapi.testclient import TestClient

from chocoscan import dashboard, docs, journal, overview, postexploit, quests, shells
from chocoscan.jobs import SHELL_CONNECT_RE, JobManager
from chocoscan.registry import Tool, load_registry
from chocoscan.report import writeup
from chocoscan.server import create_app
from chocoscan.workspace import Service, State, Workspace, linux_only

H = {"X-Token": "t"}
USER = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
ROOT = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
OPENBSD = "Listening on 0.0.0.0 4444\nConnection received on 10.10.11.35 41234\n"
KALI = "listening on [any] 4444 ...\nconnect to [10.10.14.3] from (UNKNOWN) [10.10.11.35] 41234\n"
NCAT = "Ncat: Listening on 0.0.0.0:4444\nNcat: Connection from 10.10.11.35.\nNcat: Connection from 10.10.11.35:41234.\n"


def listener(*chunks):
    """Ce qui se note, morceau après morceau, pour un listener."""
    watch = shells.AccessWatch({"tool": "listener", "argv": ["nc", "-lvnp", "4444"]})
    return [t for t in (watch.feed(c, True) for c in chunks) if t]


# ── Shells reçus ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("start", [OPENBSD, KALI, NCAT])
def test_reverse_shell_note_avec_son_compte(start):
    assert listener(start, "bash: no job control in this shell\r\nwww-data@box:/var/www/html$ ") \
        == ["Reverse shell reçu : www-data@box"]
    # Le compte n'arrive qu'après : la note est précisée
    assert listener(start, "$ ", "id\r\n", "uid=33(www-data) gid=33(www-data)\n$ ") \
        == ["Reverse shell reçu de 10.10.11.35", "Reverse shell reçu : www-data@10.10.11.35"]


def test_shells_windows_et_red_hat():
    assert listener(KALI, "Microsoft Windows [Version 10.0.17763.1]\r\n\r\nC:\\inetpub>", "whoami\r\nwhoami\r\ncorp\\svc_web\r\n") \
        == ["Reverse shell reçu de 10.10.11.35", "Reverse shell reçu : corp\\svc_web@10.10.11.35"]
    assert listener(OPENBSD, "PS C:\\Users\\bob> ") == ["Reverse shell reçu de 10.10.11.35"]
    assert listener(OPENBSD, "[apache@web html]$ ") == ["Reverse shell reçu : apache@web"]


@pytest.mark.parametrize("data", [
    "", "\n", "GET /test HTTP/1.1\r\nHost: 10.10.14.3:4444\r\nUser-Agent: curl/8.5\r\n\r\n",
    "root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n",      # nc … < /etc/passwd
    '<?xml version="1.0"?><data>$</data>', "SSH-2.0-OpenSSH_9.6\r\n",
])
def test_une_connexion_sans_shell_n_est_pas_un_acces(data):
    assert listener(OPENBSD, data) == []


def test_rien_avant_la_connexion():
    assert listener("Listening on 0.0.0.0 4444\n", "bob@kali:~$ ") == []


@pytest.mark.parametrize("tool, argv, text", [
    ("ssh-client", ["ssh", "-tt", "-p", "22", "bob@10.10.11.35"], "Shell SSH : bob@10.10.11.35"),
    ("ssh-key", ["ssh", "-tt", "-i", "/tmp/id_rsa", "-p", "22", "root@10.10.11.35"], "Shell SSH : root@10.10.11.35"),
    ("evil-winrm", ["evil-winrm", "-i", "10.10.11.35", "-u", "bob", "-p", "P@ss"], "Shell WinRM : bob@10.10.11.35"),
    ("evil-winrm-hash", ["evil-winrm", "-i", "10.10.11.35", "-u", "bob", "-H", ROOT], "Shell WinRM : bob@10.10.11.35"),
    ("impacket-psexec", ["impacket-psexec", "corp.local/admin:S3cr@t!@10.10.11.35"], "Shell PsExec : admin@10.10.11.35"),
    ("impacket-wmiexec-hash", ["impacket-wmiexec", "-hashes", ":" + ROOT, "corp/admin@10.10.11.35"],
     "Shell WmiExec : admin@10.10.11.35"),
])
def test_shell_ouvert_avec_un_compte_sans_son_mot_de_passe(tool, argv, text):
    watch = shells.AccessWatch({"tool": tool, "argv": argv})
    assert watch.feed("connexion…", False) == ""
    assert watch.feed("prompt", True) == text and watch.feed("suite", True) == ""


def test_les_invites_que_chocoscan_ne_reconnaissait_pas():
    for out in ("[!] Launching semi-interactive shell - Careful what you execute\n[!] Press help\nC:\\>",
                "Last login: Thu Dec 24 09:00:01 2026 from 10.10.14.3\n$ ", "[bob@web ~]$ "):
        assert SHELL_CONNECT_RE.search(out), out
    for out in ("bob@10.10.11.35's password: ", "bob@10.10.11.35: Permission denied (publickey,password).\n",
                "Info: Establishing connection to remote endpoint\n"):
        assert not SHELL_CONNECT_RE.search(out), out
    for tool in ("evil-winrm-hash", "impacket-psexec-hash", "impacket-wmiexec-hash"):
        assert shells.is_shell_job({"tool": tool}) and shells.guess_os({"tool": tool}) == "windows"


class FakeJob:
    def __init__(self, jid="j1"):
        self.id, self.command = jid, "nc -lvnp 4444"


def test_un_acces_se_note_une_fois_et_ta_version_reste():
    st = State(name="b", target="10.10.11.35")
    texts = lambda: [e.text for e in st.journal]
    first = journal.note_access(st, FakeJob(), "Reverse shell reçu de 10.10.11.35")
    assert journal.note_access(st, FakeJob(), "Reverse shell reçu : bob@box", first, "Reverse shell reçu de 10.10.11.35") == first
    assert texts() == ["Reverse shell reçu : bob@box"] and st.journal[0].phase == "access"
    # Le shell tombe, un autre arrive avec le même compte : rien de plus
    second = journal.note_access(st, FakeJob("j2"), "Reverse shell reçu de 10.10.11.35")
    assert journal.note_access(st, FakeJob("j2"), "Reverse shell reçu : bob@box", second, "Reverse shell reçu de 10.10.11.35") == ""
    assert texts() == ["Reverse shell reçu : bob@box"]
    # Une note modifiée à la main n'est plus touchée
    third = journal.note_access(st, FakeJob("j3"), "Reverse shell reçu de 10.10.11.36")
    st.journal[-1].text = "Shell via l'upload PHP"
    journal.note_access(st, FakeJob("j3"), "Reverse shell reçu : eve@db", third, "Reverse shell reçu de 10.10.11.36")
    assert texts() == ["Reverse shell reçu : bob@box", "Shell via l'upload PHP"]


# ── Flags ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text, flag, expected", [
    (f"bob@box:~$ cat user.txt\n{USER}\nbob@box:~$ ", USER, ("user.txt", False)),
    (f"# cat /root/root.txt\r\n{ROOT}\r\n", ROOT, ("root.txt", True)),
    (f"C:\\> type C:\\Users\\Administrator\\Desktop\\root.txt\n{ROOT}\n", ROOT, ("root.txt", True)),
    (f"cat proof.txt\n{ROOT}\n", ROOT, ("root (proof.txt)", True)),
    (f"cat local.txt\n{USER}\n", USER, ("user (local.txt)", False)),
    (f"cat /root/flag.txt\n{ROOT}\n", ROOT, ("root (flag.txt)", True)),
    # root.txt puis user.txt dans la même console : chacun son nom
    (f"cat /root/root.txt\n{ROOT}\n# cat /home/bob/user.txt\n{USER}\n", USER, ("user.txt", False)),
    (f"cat /home/bob/user.txt /root/root.txt\n{USER}\n{ROOT}\n", ROOT, ("root.txt", True)),
    # Commande longue coupée par le terminal, ou envoyée entre deux marqueurs
    (f"$ cat $(find / -name user.txt 2>/dev/null | hea\nd -1)\n{USER}\n", USER, ("user.txt", False)),
    (f"echo __CS_ab_S__\ncat user.txt\necho __CS_ab_E__\n__CS_ab_S__\n{USER}\n__CS_ab_E__\n", USER, ("user.txt", False)),
    ("$ cat user.txt\nTHM{b13n_j0u3}bob@box:~$ ", "THM{b13n_j0u3}", ("user.txt", False)),
    ("Bravo : HTB{ch0c0_sc4n}\n", "HTB{ch0c0_sc4n}", ("Flag CTF", False)),
    # À confirmer d'un clic : un MD5, du code, un exemple
    (f"user.txt\nbob@box:~$ cat hash.md5\n{USER}\n", USER, None),
    ("cat style.css\n.flag{display:none}\n", "flag{display:none}", None),
    ("Format : HTB{fake_flag}\n", "HTB{fake_flag}", None),
])
def test_flag_certain_ou_a_confirmer(text, flag, expected):
    assert postexploit.flag_source(text, flag) == expected


@pytest.mark.parametrize("flag", [
    "DANTE{ch0c0_un!}", "JET{Ch0co@deux_&_demi}", "AKERVA{choco_Trois}", "POO{ch0c0-4}", "LABO2{ch0c0_c1nq?}", "picoCTF{choco_six}",
])
def test_flag_au_nom_d_un_labo(flag):
    """Un Pro Lab ou un Fortress met son propre nom devant l'accolade."""
    for out in (f"bob@box:~$ cat flag.txt\n{flag}\nbob@box:~$ ", f"$ cat flag.txt\n{flag}[bob@box ~]$ ",
                f"$ cat flag.txt\n{flag}bob@box:~$ ", f"Bravo : {flag}.\n", f"<p>{flag}</p>\n"):
        assert postexploit.detect_flags(out) == [{"flag": flag, "kind": "flag"}]
        assert postexploit.flag_source(out, flag) == ("Flag CTF", False)
    assert postexploit.flag_source(f"# cat /root/flag.txt\n{flag}\n", flag) == ("root (flag.txt)", True)


@pytest.mark.parametrize("line", [
    'ENV{ID_MODEL_1}=="disque", ATTRS{idVendor}=="0bda", ENV{x_1}+="y", ATTR{size_2}!="0"',            # règle udev
    "my $home = $ENV{HOME_dir_1}; print %SIG{INT_1};", r"\LARGE{Titre_du_doc} \LARGE{Titre_1}", "LI{color:red_1}",
    "cp FILE{1,2,3}.txt /tmp", "KEY{{VALUE_1}}", "ENV{HOME}", "SELECT{colonne}", "Config{ident_1}",
    "URL{http://a_1}", "@BOOK{knuth_84, title={Art}}",
])
def test_du_code_n_est_pas_un_flag_de_labo(line):
    assert postexploit.detect_flags(f"$ cat fichier\n{line}\n") == []


def run_shell(ws, tool_id, *lines):
    """Lance un faux shell qui affiche ces lignes, et rend les événements publiés."""
    jm, events = JobManager(), []
    script = ws.dir / "shell.py"           # dans un fichier : la commande du job ne contient pas les flags
    script.write_text(f"import time\nfor l in {list(lines)!r}:\n    print(l, flush=True); time.sleep(.03)", encoding="utf-8")

    async def scenario():
        q = jm.subscribe()
        tool = Tool(id=tool_id, name="Shell", phase="access", cmd="python")
        job = await jm.start(ws, tool, [sys.executable, str(script)], jm.new_out_base(ws, tool))
        await asyncio.wait_for(jm.wait(job.id), 20)
        while not q.empty():
            events.append(q.get_nowait())

    asyncio.run(scenario())
    return events


def test_un_shell_et_ses_flags_vont_dans_le_journal_et_le_writeup(tmp_path):
    ws = Workspace("box", tmp_path)
    ws.create("10.10.11.35")
    session = (*KALI.splitlines(), "www-data@box:/$ cat /home/bob/user.txt", USER, "www-data@box:/$ cat notes.md5", ROOT)
    events = run_shell(ws, "listener", *session)
    st = ws.load()
    auto = [(e.kind, e.text, e.detail, e.phase) for e in st.journal if e.kind in ("foothold", "flag")]
    assert auto == [("foothold", "Reverse shell reçu : www-data@box", "", "access"), ("flag", "user.txt", USER, "access")]
    flags = [e for e in events if e["type"] == "flag_detected"]
    assert [(e["flag"], e.get("noted", False)) for e in flags] == [(USER, True), (ROOT, False)]
    main = {q["cat"]: q["status"] for q in quests.build(st, [])["quests"] if q["line"] == "main"}
    assert main["foothold"] == main["user"] == "done" and main["root"] == "todo"
    assert overview._flags(st) == {"user": True, "root": False, "total": 1}
    md = writeup(st, [], {"access": "Accès initial"})
    assert "Reverse shell reçu : www-data@box" in md and USER not in md

    # Même shell rouvert, même flag relu : le journal ne bouge pas, rien à signaler
    again = run_shell(ws, "listener", *session[:4])
    assert len([e for e in ws.load().journal if e.kind in ("foothold", "flag")]) == 2
    assert not [e for e in again if e["type"] == "flag_detected"]


def test_un_outil_qui_n_est_pas_un_shell_ne_note_ni_acces_ni_flag(tmp_path):
    ws = Workspace("box", tmp_path)
    ws.create("10.10.11.35")
    run_shell(ws, "nmap-quick", *KALI.splitlines(), "bob@box:~$ cat user.txt", USER)
    assert {e.kind for e in ws.load().journal} == {"start", "job"}


def test_un_journal_illisible_ne_coupe_pas_la_console(tmp_path, monkeypatch):
    ws = Workspace("box", tmp_path)
    ws.create("10.10.11.35")
    monkeypatch.setattr(journal, "note_flag", lambda *a: 1 / 0)
    events = run_shell(ws, "ssh-client", "bob@box:~$ cat user.txt", USER, "la suite")
    assert "la suite" in "".join(e["data"] for e in events if e["type"] == "output")


def test_noter_a_la_main_un_flag_deja_note_le_precise(isolated_home):
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.35"})
        for text, value in (("Flag CTF", USER), ("user.txt", USER.upper()), ("root.txt", ROOT)):
            assert c.post("/api/workspaces/box/journal", headers=H,
                          json={"kind": "flag", "text": text, "detail": value}).status_code == 201
        flags = [e for e in c.get("/api/workspaces/box", headers=H).json()["journal"] if e["kind"] == "flag"]
        assert [e["text"] for e in flags] == ["user.txt", "root.txt"]


# ── Pas d'Active Directory sur une cible Linux ───────────────────────────────

IP = "10.10.11.35"
SSH = Service(IP, 22, name="ssh", product="OpenSSH", version="8.9p1 Ubuntu 3ubuntu0.1", extrainfo="Ubuntu Linux; protocol 2.0")
SMB = Service(IP, 445, name="netbios-ssn", product="Samba smbd", version="4.6.2")
LDAP = Service(IP, 389, name="ldap", product="OpenLDAP", version="2.2.X - 2.3.X")
IIS = Service(IP, 80, name="http", product="Microsoft IIS httpd", version="10.0", cpe=["cpe:/o:microsoft:windows"])


@pytest.mark.parametrize("services, expected", [
    ([SSH], True), ([SSH, SMB, LDAP], True),
    ([Service(IP, 80, name="http", product="nginx", cpe=["cpe:/o:linux:linux_kernel"])], True),
    ([], False), ([Service(IP, 80, name="http", product="nginx", version="1.24.0")], False),
    ([IIS], False), ([SSH, IIS], False),
    ([Service(IP, 22, name="ssh", product="OpenSSH", version="for_Windows_8.1")], False),
    ([SSH, SMB, Service(IP, 88, name="kerberos-sec")], False),                  # Samba contrôleur de domaine
    ([SSH, Service("10.10.11.36", 445, name="microsoft-ds")], False),           # réseau : une machine inconnue
])
def test_reconnaitre_une_cible_linux(services, expected):
    assert linux_only(State(name="b", target=IP, services=services)) is expected


def test_l_ad_disparait_de_l_avancement_d_une_cible_linux():
    reg = load_registry()
    jobs = [{"tool": t, "status": "done", "tool_name": t} for t in ("nmap-quick", "ldap-base")]
    linux = dashboard.build(State(name="b", target=IP, services=[SSH, SMB, LDAP]), jobs, [], reg)
    assert linux["linux"] and "ad" not in {p["id"] for p in linux["phases"]}
    texts = " ".join([a["label"] + a["why"] for a in linux["actions"]] + [c["label"] for c in linux["categories"]])
    assert "Active Directory" not in texts and "AD" not in texts.split()
    assert "active-directory" not in {a["target"] for a in linux["actions"]}

    windows = dashboard.build(State(name="b", target=IP, services=[IIS, Service(IP, 88, name="kerberos-sec")]), jobs, [], reg)
    assert not windows["linux"] and "ad" in {p["id"] for p in windows["phases"]}
    assert "active-directory" in {a["target"] for a in windows["actions"]}


def test_le_pense_bete_masque_l_ad_et_windows_sur_linux():
    def shown(services):
        out = docs.for_workspace(docs.load("checklist-machine"), State(name="b", target=IP, services=services), set())
        return {s["title"] for s in out["sections"] if s["relevant"]}
    linux, unknown = shown([SSH, SMB, LDAP]), shown([LDAP])
    assert "Privesc Linux" in linux and "Privesc Windows" not in linux
    assert not [t for t in linux if t.startswith("6. Active Directory")] and "Avec un compte valide" not in linux
    assert "Privesc Windows" in unknown and "Avec un compte valide" in unknown
