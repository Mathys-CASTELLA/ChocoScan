"""Quêtes après l'accès : la sonde alimente des missions à valider, la ligne principale suit le parcours."""
import asyncio
import re
import time

import pytest
from fastapi.testclient import TestClient

from chocoscan import quests
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Entry, State, Workspace

H = {"X-Token": "t"}
API = "/api/workspaces/box"

PROBE = (
    "uid=1000(www) gid=1000(www) groups=1000(www),999(docker)\n"
    "==SUDO==\n(root) NOPASSWD: /usr/bin/find\n"
    "==SUID==\n/usr/bin/bash\n/usr/bin/mount\n"
    "==CRON==\n* * * * * root /opt/clean.sh\n"
    "==NET==\nLISTEN 0 128 127.0.0.1:8080 0.0.0.0:*\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
    "==CONTAINER==\n-rwxr-xr-x 1 root root 0 /.dockerenv\n"
)


def st(**kw):
    return State("box", "10.10.10.5", **kw)


def probed(**kw):
    s = st(**kw)
    s.privesc = {"ts": time.time(), "os": "linux", "raw": PROBE, "summary": "",
                 "findings": [{"kind": "sudo", "title": "sudo NOPASSWD: find (root)", "severity": "high",
                               "why": "sans mot de passe", "evidence": "/usr/bin/find", "ref": "x"},
                              {"kind": "suid", "title": "SUID bash", "severity": "high", "why": "shell -p",
                               "evidence": "/usr/bin/bash", "ref": ""},
                              {"kind": "group", "title": "Groupe docker", "severity": "high",
                               "why": "root via volume", "evidence": "", "ref": ""}]}
    return s


# ── Moteur ────────────────────────────────────────────────────────────────────

def test_ligne_principale_progresse_avec_le_parcours():
    s = st()
    r = quests.build(s, [])
    assert r["main_done"] == 0 and r["current"].startswith("Prendre pied")
    # Un shell connecté valide le pied-à-terre, et désigne l'étape suivante
    r = quests.build(s, [{"connected": True}])
    assert next(q for q in r["quests"] if q["id"] == "main:foothold")["status"] == "done"
    assert r["current"].startswith("Stabiliser") or r["current"].startswith("Lire le flag")
    # Flags : user puis root
    s.journal = [Entry(id="1", ts=1, kind="flag", text="user.txt", detail="a" * 32, phase="access")]
    u = next(q for q in quests.build(s, [{"connected": True}])["quests"] if q["id"] == "main:user")
    assert u["status"] == "done"
    s.journal.append(Entry(id="2", ts=2, kind="flag", text="root.txt", detail="b" * 32, phase="post"))
    r = quests.build(s, [{"connected": True}])
    assert next(q for q in r["quests"] if q["id"] == "main:root")["status"] == "done"
    assert "à toi" in r["current"]


def test_chaque_piste_a_sa_commande():
    r = quests.build(probed(), [{"connected": True}])
    cmd = {q["title"]: q["command"] for q in r["quests"]}
    assert "find . -exec /bin/sh" in cmd["sudo NOPASSWD: find (root)"]
    assert cmd["SUID bash"] == "/usr/bin/bash -p"
    assert "chroot /mnt" in cmd["Groupe docker"]
    titles = [q["title"] for q in r["quests"]]
    assert any("conteneur" in t.lower() for t in titles)
    assert any("8080" in t for t in titles)              # port interne, pas le 22 public
    assert not any(":22" in q["command"] for q in r["quests"] if "interne" in q["title"].lower())
    assert any("cron" in t.lower() and "clean.sh" in t for t in titles)


def test_mot_de_passe_devient_une_quete():
    s = probed()
    s.creds = [Cred(id="c1", user="bob", secret="Winter2024!", kind="mot de passe", source="loot")]
    q = next(q for q in quests.build(s, [])["quests"] if q["cat"] == "creds")
    assert "bob" in q["title"] and "su bob" in q["command"]


def test_cocher_et_masquer_une_quete_secondaire():
    s = probed()
    quests.toggle(s, "side:cred:x", True)
    quests.toggle(s, "side:suid:SUID bash", True)
    assert next(q for q in quests.build(s, [])["quests"] if q["id"] == "side:suid:SUID bash")["status"] == "done"
    quests.hide(s, "side:suid:SUID bash")
    ids = [q["id"] for q in quests.build(s, [])["quests"]]
    assert "side:suid:SUID bash" not in ids
    for bad in ("main:root", "main:user"):
        with pytest.raises(ValueError):
            quests.toggle(s, bad, True)
        with pytest.raises(ValueError):
            quests.hide(s, bad)


# ── API ───────────────────────────────────────────────────────────────────────

@pytest.fixture
def client():
    Workspace("box").create("10.10.10.5")
    return TestClient(create_app("t"))


def test_api_probe_puis_quetes_persistees(client):
    r = client.post(f"{API}/quests/probe", headers=H, json={"text": PROBE, "os": "linux"})
    assert r.status_code == 200, r.text
    titles = [q["title"] for q in r.json()["quests"]]
    assert any("find" in t for t in titles) and any("docker" in t.lower() for t in titles)
    # La sonde est gardée : on retrouve les quêtes sans re-sonder
    again = client.get(f"{API}/quests", headers=H).json()
    assert [q["title"] for q in again["quests"]] == titles
    assert Workspace("box").load().privesc["findings"]

    side = next(q for q in again["quests"] if q["line"] == "side")
    assert client.post(f"{API}/quests/{side['id']}", headers=H, json={"done": True}).status_code == 200
    assert next(q for q in client.get(f"{API}/quests", headers=H).json()["quests"] if q["id"] == side["id"])["status"] == "done"
    assert client.delete(f"{API}/quests/{side['id']}", headers=H).status_code == 200
    assert side["id"] not in [q["id"] for q in client.get(f"{API}/quests", headers=H).json()["quests"]]
    # Une quête principale ne se touche pas à la main
    assert client.post(f"{API}/quests/main:root", headers=H, json={"done": True}).status_code == 400


def test_api_probe_refuse_sortie_enorme(client):
    assert client.post(f"{API}/quests/probe", headers=H, json={"text": "x" * 500_001}).status_code == 400


def test_ancien_workspace_sans_quetes_ni_sonde():
    s = State.from_dict({"name": "box", "target": "10.0.0.1"})
    assert s.privesc == {} and s.quest_done == []
    r = quests.build(s, [])
    assert r["main_total"] == 5 and all(q["line"] == "main" for q in r["quests"])


# ── Sonde lue dans un vrai shell ──────────────────────────────────────────────

def test_la_commande_reaffichee_par_le_shell_n_est_pas_un_resultat():
    from chocoscan.postexploit import analyze_linux_priv, privesc_probe_command
    cmd = privesc_probe_command("linux")
    assert "\n" not in cmd and not re.search(r"==[A-Z]+==", cmd)
    out = f"www@box:/$ {cmd}\nuid=33(www) gid=33(www) groups=33(www)\n==CONTAINER==\n9:name=systemd:/\n"
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": out, "findings": analyze_linux_priv(out)["findings"]}
    assert not any("conteneur" in q["title"] for q in quests.build(s, [])["quests"])


def test_pistes_maison_de_la_sonde():
    from chocoscan.postexploit import analyze_linux_priv
    out = ("uid=33(www) gid=33(www) groups=33(www)\n==SUDO==\n(root) /opt/scripts/backup.sh *\n"
           "==SUID==\n/usr/bin/mount\n/usr/bin/su\n/home/bob/sysbackup\n/snap/core/1/bin/x\n"
           "==CRON==\n*/5 * * * * root /opt/clean.sh\n==WRITABLE==\n/opt/clean.sh\n")
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": out, "findings": analyze_linux_priv(out)["findings"]}
    cmd = {q["title"]: q["command"] for q in quests.build(s, [])["quests"] if q["line"] == "side"}
    assert cmd["SUID inhabituel sysbackup"].startswith("ls -l /home/bob/sysbackup;")
    assert cmd["sudo backup.sh (root, avec mot de passe)"] == "ls -l /opt/scripts/backup.sh; cat /opt/scripts/backup.sh"
    assert "Tâche cron root : /opt/clean.sh" in cmd and "Fichier modifiable : /opt/clean.sh" in cmd
    assert not any(t.endswith(("mount", " su", " x")) for t in cmd)


def test_le_mot_de_passe_ne_finit_pas_dans_l_identifiant_de_quete():
    s = st(creds=[Cred(id="c1", user="bob", secret="Winter2024!", kind="mot de passe")])
    q = next(q for q in quests.build(s, [])["quests"] if q["cat"] == "creds")
    assert "Winter" not in q["id"]


# ── Boutons « Tester » et « Tunnel direct » ───────────────────────────────────

def test_quete_credential_porte_le_cred_id():
    s = st(creds=[Cred(id="c1", user="bob", secret="Winter2024!", kind="mot de passe")])
    q = next(q for q in quests.build(s, [])["quests"] if q["cat"] == "creds")
    assert q["cred_id"] == "c1"


def test_quete_service_interne_porte_le_port():
    s = probed()
    q = next(q for q in quests.build(s, [])["quests"] if q["cat"] == "pivot" and "8080" in q["title"])
    assert q["port"] == 8080


def test_tester_mot_de_passe_refuse_sans_cred_ni_shell(client):
    r = client.post(f"{API}/quests/creds/nope/test", headers=H, json={})
    assert r.status_code == 404
    Workspace("box").update(lambda st: st.creds.append(Cred(id="c1", user="bob", secret="x", kind="mot de passe")))
    r = client.post(f"{API}/quests/creds/c1/test", headers=H, json={})
    assert r.status_code == 409  # aucun shell actif


def test_tester_mot_de_passe_reutilise_sur_un_autre_compte(client, monkeypatch):
    from chocoscan.jobs import JobManager

    async def fake_exec_shell(self, job_id, cmd, timeout=15.0):
        # Simule su : seul bob/Winter2024! fonctionne, même rejoué sur alice.
        out = []
        for secret, user in re.findall(r"echo '([^']*)' \| su (\S+) -c id", cmd):
            out.append(f"OK:{user}" if (user == "bob" and secret == "Winter2024!") else f"NO:{user}")
        return {"stdout": "\n".join(out)}

    monkeypatch.setattr(JobManager, "exec_shell", fake_exec_shell)
    ws = Workspace("box")
    ws.update(lambda st: (
        st.creds.append(Cred(id="c1", user="eve", secret="Winter2024!", kind="mot de passe")),
        setattr(st, "privesc", {"ts": 1, "os": "linux", "raw": "==USERS==\nbob:1000:/home/bob:/bin/bash\n"})))
    r = client.post(f"{API}/quests/creds/c1/test", headers=H, json={"job_id": "fake-job"})
    assert r.status_code == 200, r.text
    assert r.json()["ok"] == ["bob"]
    creds = Workspace("box").load().creds
    reused = next(c for c in creds if c.user == "bob")
    assert reused.valid is True and "réutilisé" in reused.source
    assert next(c for c in creds if c.id == "c1").valid is None  # eve elle-même n'a pas marché


def test_tunnel_direct_refuse_sans_identifiant_valide(client):
    r = client.post(f"{API}/quests/tunnel", headers=H, json={"cred_id": "nope"})
    assert r.status_code == 400
    Workspace("box").update(lambda st: st.creds.append(
        Cred(id="c1", user="bob", secret="x", kind="mot de passe", valid=False)))
    r = client.post(f"{API}/quests/tunnel", headers=H, json={"cred_id": "c1"})
    assert r.status_code == 400  # pas encore validé


def test_tunnel_direct_refuse_si_ssh_absent(client, monkeypatch):
    from chocoscan.registry import Tool
    monkeypatch.setattr(Tool, "installed", property(lambda self: False))
    Workspace("box").update(lambda st: st.creds.append(
        Cred(id="c1", user="bob", secret="x", kind="mot de passe", valid=True)))
    r = client.post(f"{API}/quests/tunnel", headers=H, json={"cred_id": "c1"})
    assert r.status_code == 400
    assert "installé" in r.json()["detail"]


def test_tunnel_direct_monte_et_route(client, monkeypatch):
    from chocoscan import jobs as jobs_mod
    from chocoscan import pivot as pivot_mod
    from chocoscan.jobs import Job
    from chocoscan.registry import Tool

    monkeypatch.setattr(Tool, "installed", property(lambda self: True))

    async def fake_start(self, ws, tool, argv, out_base, *, extra_env=None, use_pty=None):
        return Job(id="tun1", workspace=ws.name, tool=tool.id, tool_name=tool.name, argv=argv,
                   started=time.time(), pty=True, status="running")

    class FakeQueue:
        def __init__(self):
            self.sent = False

        async def get(self):
            if not self.sent:
                self.sent = True
                return {"type": "output", "job": "tun1", "data": "bob@target's password: "}
            raise asyncio.TimeoutError

    written = []

    async def fake_write(self, job_id, data):
        written.append((job_id, data))

    async def fake_cancel(self, job_id):
        pass

    monkeypatch.setattr(jobs_mod.JobManager, "start", fake_start)
    monkeypatch.setattr(jobs_mod.JobManager, "subscribe", lambda self: FakeQueue())
    monkeypatch.setattr(jobs_mod.JobManager, "unsubscribe", lambda self, q: None)
    monkeypatch.setattr(jobs_mod.JobManager, "write", fake_write)
    fake_jobs = [{"id": "tun1", "tool": "ssh-socks", "status": "running", "started": time.time(),
                  "argv": ["ssh", "-D", "1080", "-N", "bob@10.10.10.5"]}]
    monkeypatch.setattr(jobs_mod.JobManager, "list_jobs", lambda self, ws: fake_jobs)
    monkeypatch.setattr(jobs_mod.JobManager, "cancel", fake_cancel)
    monkeypatch.setattr(pivot_mod, "socks_alive", lambda port, host="127.0.0.1", timeout=1.0: True)

    Workspace("box").update(lambda st: st.creds.append(
        Cred(id="c1", user="bob", secret="s3cret", kind="mot de passe", valid=True)))
    r = client.post(f"{API}/quests/tunnel", headers=H, json={"cred_id": "c1"})
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True and r.json()["port"] == 1080
    assert written and written[0][1] == "s3cret\n"
    view = pivot_mod.tunnels(Workspace("box"), fake_jobs)
    assert view["active"] == "tun1" and view["route_tools"] is True
