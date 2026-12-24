"""Le carnet : ce qui a marché sur les anciennes boxes, ressorti sur une box qui leur ressemble."""
import pytest

from chocoscan import shells
from chocoscan.jobs import strip_ansi


def lines(*rows):
    return "\r\n".join(rows) + "\r\n"


ROOTED = [
    # sudo, puis l'invite root
    (lines("www-data@box:/$ id", "uid=33(www-data) gid=33(www-data)", "www-data@box:/$ sudo -l",
           "www-data@box:/$ sudo /usr/bin/vim", "root@box:/# cat /root/root.txt"), "sudo /usr/bin/vim"),
    # changement de compte d'abord, puis root
    (lines("www-data@box:/$ su bob", "Password: ", "bob@box:/$ ./script.sh", "root@box:~# "), "./script.sh"),
    # sh sans TTY : pas de nom dans l'invite
    (lines("$ id", "uid=33(www-data) gid=33(www-data)", "$ /tmp/outil", "# whoami", "root"), "/tmp/outil"),
    # root sans invite : `id` le dit
    (lines("[bob@box ~]$ /opt/outil --debug", "uid=0(root) gid=0(root) groups=0(root)"), "/opt/outil --debug"),
    # faute de frappe corrigée au clavier, puis la commande rappelée avec la flèche du haut
    ("bob@box:~$ sudo vmi\b\b\b\x1b[Kvim\r\nroot@box:~# ", "sudo vim"),
    ("bob@box:~$ ls\b\b\x1b[Ksudo less /var/log/x\r\nroot@box:~# ", "sudo less /var/log/x"),
    # couleurs autour de l'invite
    ("\x1b[01;32mbob@box\x1b[00m:\x1b[01;34m~\x1b[00m$ sudo find\r\n\x1b[01;31mroot@box\x1b[00m:\x1b[01;34m~\x1b[00m# ", "sudo find"),
]


@pytest.mark.parametrize("log, command", ROOTED)
def test_commande_qui_a_fait_passer_root(log, command):
    assert shells.escalation(log, strip_ansi) == command


@pytest.mark.parametrize("log", [
    lines("root@3f2a1b4c5d6e:/# id", "uid=0(root) gid=0(root)"),             # conteneur : root dès le départ
    lines("www-data@box:/$ sudo -l", "www-data@box:/$ cat /etc/crontab", "# /etc/crontab: system-wide crontab",
          "# m h dom mon dow user command", "www-data@box:/$ "),              # « # » d'un commentaire
    lines("$ /tmp/outil", "# whoami est utile", "$ ls"),                     # texte affiché, pas une invite
    lines("C:\\Users\\svc> whoami", "box\\svc"),
    "",
])
def test_pas_de_passage_root(log):
    assert shells.escalation(log, strip_ansi) == ""


def test_gros_log_lu_vite():
    import time
    noise = "\r\n".join(f"\x1b[1;32m# ligne {i} $HOME\x1b[0m" for i in range(60_000))
    t = time.perf_counter()
    assert shells.escalation(lines("bob@box:~$ ./linpeas.sh") + noise + lines("", "bob@box:~$ sudo vim", "root@box:~# "),
                             strip_ansi) == "sudo vim"
    assert time.perf_counter() - t < 3


# ── Pages et rapprochements ───────────────────────────────────────────────────

import json                                                                            # noqa: E402

from fastapi.testclient import TestClient                                              # noqa: E402

from chocoscan import carnet, journal                                                  # noqa: E402
from chocoscan.jobs import JobManager                                                  # noqa: E402
from chocoscan.server import create_app                                                # noqa: E402
from chocoscan.workspace import Finding, Service, WebApp, Workspace, retarget          # noqa: E402

H = {"X-Token": "t"}
FLAG = "0123456789abcdef0123456789abcdef"


def job(ws, job_id, tool, argv, started, log="", **kw):
    ws.jobs_dir.mkdir(parents=True, exist_ok=True)
    meta = {"id": job_id, "workspace": ws.name, "tool": tool, "tool_name": tool, "argv": argv, "status": "done",
            "started": started, "ended": started + 5, "command": " ".join(argv), **kw}
    (ws.jobs_dir / f"{job_id}.job.json").write_text(json.dumps(meta), encoding="utf-8")
    (ws.jobs_dir / f"{job_id}.log").write_text(log, encoding="utf-8")


def redis_box(name="vieille", ip="10.10.10.16", version="1.910", mode="ctf"):
    """Webmin et Redis ; entré par un script, passé root avec un outil, un mot de passe cassé."""
    ws = Workspace(name)
    ws.create(ip, f"{name}.htb", mode=mode)
    script = f"{ws.dir}/exploits/entree.py"
    job(ws, "1-script", "script-entree.py", ["python3", script, "--rhost", ip, "--url", f"http://{name}.htb:10000/",
                                             "--lhost", "10.10.14.7"], 100)
    job(ws, "2-shell", "listener", ["nc", "-lvnp", "4444"], 90, shell_connected=True, log=lines(
        "connect to [10.10.14.7] from (UNKNOWN) [10.10.10.16] 40000", "redis@vieille:/$ id", "redis@vieille:/$ sudo /opt/outil",
        "root@vieille:/# cat /root/root.txt", FLAG))
    job(ws, "3-john", "john-hash", ["john", "--wordlist=rockyou.txt", "hash"], 200)

    def fill(st):
        st.services += [Service(ip, 22, name="ssh", product="OpenSSH", version="7.6p1"),
                        Service(ip, 80, name="http", product="Apache httpd", version="2.4.29"),
                        Service(ip, 6379, name="redis", product="Redis key-value store", version="4.0.9"),
                        Service(ip, 10000, name="http", product="MiniServ", version=version)]
        st.webapps.append(WebApp(f"http://{ip}:10000", ip, 10000, "Webmin", version, "cpe:/a:webmin:webmin"))
        journal.add_entry(st, "foothold", "Reverse shell reçu : redis@vieille", ts=110, phase="access", job="2-shell",
                          command="nc -lvnp 4444")
        journal.add_entry(st, "cracked", "Mot de passe cassé : matt", ts=205, phase="access", job="3-john")
        journal.add_entry(st, "flag", "user.txt", ts=210, detail=FLAG, phase="access")
        journal.add_entry(st, "flag", "root.txt", ts=300, detail=FLAG, phase="post")
        journal.add_entry(st, "note", "Scope : x.htb ajouté(s) (noms trouvés par les scans)", ts=50)
    ws.update(fill)
    return ws


def new_box(*services, name="neuve", ip="10.10.11.42", domain="neuve.htb", apps=()):
    ws = Workspace(name)
    ws.create(ip, domain)

    def fill(st):
        st.services += [Service(ip, port, name=n, product=p, version=v) for port, n, p, v in services]
        st.webapps += [WebApp(f"http://{ip}:{port}", ip, port, n, v, "") for port, n, v in apps]
    ws.update(fill)
    return ws


PLAIN = [(22, "ssh", "OpenSSH", "7.6p1"), (80, "http", "Apache httpd", "2.4.29")]


def similar(ws, lhost="10.10.14.99"):
    return carnet.similar(ws.name, ws.load(), carnet.pages(JobManager().list_jobs, skip=ws.name), lhost)


def test_ce_qui_a_marche_est_adapte_a_la_nouvelle_box():
    redis_box()
    ws = new_box(*PLAIN, (6379, "redis", "Redis key-value store", "5.0.7"), (10000, "http", "MiniServ", "1.890"),
                 apps=[(10000, "Webmin", "1.890")])             # MiniServ est le serveur de Webmin : un seul des deux noms
    [card] = similar(ws)
    assert card["box"] == "vieille" and card["stage"] == "root"
    assert card["common"] == ["Webmin 1.910 (ici : Webmin 1.890)", "Redis key-value store 4.0.9 (ici : Redis key-value store 5.0.7)"]
    steps = {s["kind"]: s for s in card["steps"]}
    entry = steps["foothold"]                                   # le script lancé juste avant, pas `nc -lvnp`
    assert entry["command"] == "python3 ./exploits/entree.py --rhost 10.10.11.42 --url http://neuve.htb:10000/ --lhost 10.10.14.99"
    assert "10.10.10.16" in entry["original"]
    assert steps["root"]["command"] == "sudo /opt/outil" and steps["root"]["original"] == ""
    assert steps["cracked"]["command"].startswith("john ")
    assert [k for k, s in sorted(steps.items(), key=lambda x: x[1]["top"]) if s["top"]] == ["foothold", "root", "cracked"]
    assert FLAG not in json.dumps(card)
    assert not any("Scope" in s["text"] for s in card["steps"])


def test_ssh_et_un_site_ne_rapprochent_rien():
    redis_box()
    assert similar(new_box(*PLAIN)) == []
    assert similar(new_box(*PLAIN, (445, "microsoft-ds", "Samba smbd", "4.6.2"), name="autre")) == []


@pytest.mark.parametrize("mode", ["reel", "bounty"])
def test_une_vraie_cible_ne_ressort_jamais_ailleurs(mode):
    redis_box(mode=mode)
    ws = new_box((6379, "redis", "Redis key-value store", "4.0.9"), apps=[(10000, "Webmin", "1.910")])
    assert similar(ws) == [] and carnet.pages(JobManager().list_jobs) == []


def test_la_techno_rare_passe_avant_la_plus_courante():
    for i in range(4):
        redis_box(f"redis{i}", f"10.10.10.{20 + i}")
    rare = redis_box("rare", "10.10.10.30")
    rare.update(lambda st: st.webapps.append(WebApp("http://10.10.10.30:3000", "10.10.10.30", 3000, "Gitea", "1.19.0", "")))
    ws = new_box((6379, "redis", "", ""), apps=[(3000, "Gitea", "1.19.4"), (10000, "Webmin", "1.910")])
    cards = similar(ws)
    assert len(cards) == 3 and cards[0]["box"] == "rare" and "Gitea 1.19.0 (ici : Gitea 1.19.4)" in cards[0]["common"]


def test_controleurs_de_domaine():
    dc = [(53, "domain", "Simple DNS Plus", ""), (88, "kerberos-sec", "Microsoft Windows Kerberos", ""),
          (389, "ldap", "Microsoft Windows Active Directory LDAP", ""), (445, "microsoft-ds", "", ""), (5985, "http", "Microsoft HTTPAPI httpd", "2.0")]
    ws = new_box(*dc, name="foret", ip="10.10.10.161", domain="foret.local")
    job(ws, "1-asrep", "asrep", ["impacket-GetNPUsers", "foret.local/", "-dc-ip", "10.10.10.161"], 10)
    ws.update(lambda st: journal.add_entry(st, "cred", "1 hash AS-REP récupéré(s) : svc", ts=15, phase="ad", job="1-asrep"))
    [card] = similar(new_box(*dc, ip="10.10.11.7", domain="lac.local"))
    assert card["common"][0] == "Active Directory" and "LDAP" not in card["common"]
    [step] = card["steps"]
    assert step["here"] and step["command"] == "impacket-GetNPUsers lac.local/ -dc-ip 10.10.11.7"


def test_piste_d_elevation_deja_vue():
    ws = redis_box()
    finding = {"kind": "sudo", "title": "sudo NOPASSWD: vim (ALL)", "evidence": "/usr/bin/vim", "severity": "high"}
    ws.update(lambda st: st.privesc.update(findings=[finding]))
    ws.update(lambda st: journal.add_entry(st, "privesc", "root via sudo vim", ts=400, detail="sudo vim fichier", phase="post"))
    now = new_box(*PLAIN)
    now.update(lambda st: st.privesc.update(findings=[finding]))
    [card] = similar(now)
    assert card["common"] == ["sudo NOPASSWD: vim (ALL)"]
    first = next(s for s in card["steps"] if s["kind"] == "privesc")
    assert first["here"] and first["top"] and first["command"] == "sudo vim fichier"


@pytest.mark.parametrize("command, domain, expected", [
    ("curl http://vieille.htb/ -H 'Host: dev.vieille.htb'", "neuve.htb", "curl http://neuve.htb/ -H 'Host: dev.neuve.htb'"),
    ("curl http://vieille.htb/ -H 'Host: dev.vieille.htb'", "", "curl http://10.10.11.42/ -H 'Host: dev.vieille.htb'"),
    ("nmap 10.10.10.16 10.10.10.160", "", "nmap 10.10.11.42 10.10.10.160"),
    ("nmap 10.10.10.7", "", "nmap 10.10.11.42"),                                    # l'adresse d'avant un changement d'IP
    ("outil --lhost 10.10.16.3 --lhost2 192.168.1.4", "", "outil --lhost 10.10.14.99 --lhost2 192.168.1.4"),
])
def test_adapter_une_commande(command, domain, expected):
    page = {"target": "10.10.10.16", "moved": ["10.10.10.7"], "domain": "vieille.htb", "lhost": ""}
    st = new_box(domain=domain).load()
    assert carnet.adapt(command, page, st, "10.10.14.99") == expected


def test_routes_et_phrase_a_retenir():
    old = redis_box()
    with TestClient(create_app("t")) as c:
        me = c.get("/api/workspaces/vieille/carnet", headers=H).json()
        assert me == {"similar": [], "ask": True}                                    # rootée : reste à écrire la phrase
        assert c.put("/api/workspaces/vieille/lesson", headers=H, json={"text": "x" * 2001}).status_code == 400
        assert c.put("/api/workspaces/vieille/lesson", headers=H, json={"text": " Redis ouvert : y écrire sa clé SSH "}).json() == {
            "lesson": "Redis ouvert : y écrire sa clé SSH"}
        assert c.get("/api/workspaces/vieille/carnet", headers=H).json()["ask"] is False
        new_box((6379, "redis", "Redis key-value store", "4.0.9"))
        view = c.get("/api/workspaces/neuve/carnet", headers=H).json()
        assert view["similar"][0]["lesson"] == "Redis ouvert : y écrire sa clé SSH" and view["ask"] is False
        [page] = c.get("/api/carnet", headers=H).json()["pages"]
        assert page["box"] == "vieille" and "Webmin 1.910" in page["techs"] and FLAG not in json.dumps(page)
        writeup = c.get("/api/workspaces/vieille/writeup.md?style=htb", headers=H).text
        assert "## À retenir\n\nRedis ouvert : y écrire sa clé SSH\n" in writeup
        assert "À retenir" not in c.get("/api/workspaces/vieille/writeup.md?style=pentest", headers=H).text


def test_la_phrase_n_est_pas_reecrite_quand_la_box_change_d_adresse():
    old = redis_box()
    old.update(lambda st: setattr(st, "lesson", "Le Redis de 10.10.10.16 était ouvert"))
    old.update(lambda st: retarget(st, "10.10.10.99"))
    assert old.load().lesson == "Le Redis de 10.10.10.16 était ouvert"


def test_dix_shells_et_dix_resultats_ne_cachent_pas_l_essentiel():
    old = redis_box()

    def fill(st):
        for i in range(10):
            journal.add_entry(st, "vuln", f"nuclei [medium] redis {i} sur 10.10.10.16:6379", ts=400 + i)
            journal.add_entry(st, "foothold", "Shell SSH : redis@vieille", ts=500 + i, detail=f"ssh -p 2{i} redis@10.10.10.16")
        journal.add_entry(st, "foothold", "Shell SSH : redis@vieille", ts=600)
    old.update(fill)
    [card] = similar(new_box((6379, "redis", "Redis key-value store", "4.0.9")))
    assert [s["command"] for s in card["steps"] if s["text"].startswith("Shell SSH")] == ["ssh -p 29 redis@10.10.11.42"]
    assert sorted(s["kind"] for s in card["steps"] if s["top"]) == ["foothold", "root", "vuln"]


def test_une_box_qui_a_change_d_adresse():
    old = redis_box()

    def move(st):
        journal.add_entry(st, "foothold", "Shell WinRM", ts=120, detail="evil-winrm -i 10.10.10.16 -u bob")
        journal.add_entry(st, "note", "Nouvelle adresse de la cible : 10.10.10.77", ts=130, detail="Avant : 10.10.10.16")
        retarget(st, "10.10.10.77")
        journal.add_entry(st, "privesc", "root", ts=140, detail="ssh root@10.10.10.77")
    old.update(move)
    [card] = similar(new_box((6379, "redis", "Redis key-value store", "4.0.9")))
    commands = {s["text"]: s["command"] for s in card["steps"]}
    assert commands["Shell WinRM"] == "evil-winrm -i 10.10.11.42 -u bob" and commands["root"] == "ssh root@10.10.11.42"


def test_un_flag_epingle_ne_sort_pas_dans_le_carnet():
    old = redis_box()
    old.update(lambda st: journal.add_entry(st, "pin", "Fin de la box", ts=310, detail=f"# cat /root/root.txt\n{FLAG}\n# exit"))
    new = new_box((6379, "redis", "Redis key-value store", "4.0.9"))
    [card] = similar(new)
    pin = next(s for s in card["steps"] if s["kind"] == "pin")
    assert pin["detail"] == "# cat /root/root.txt\n[flag]\n# exit" and FLAG not in json.dumps(card)


def test_pas_de_commandes_de_box_sur_un_programme_de_bug_bounty():
    redis_box()
    new = new_box((6379, "redis", "Redis key-value store", "4.0.9"))
    with TestClient(create_app("t")) as c:
        view = lambda: c.get("/api/workspaces/neuve/carnet", headers=H).json()["similar"]
        assert [x["box"] for x in view()] == ["vieille"]
        new.update(lambda st: setattr(st, "mode", "bounty"))
        assert view() == []
