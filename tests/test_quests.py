"""Quêtes après l'accès : la sonde alimente des missions à valider, la ligne principale suit le parcours."""
import asyncio
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from chocoscan import quests
from chocoscan.jobs import JobManager
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Entry, Finding, Service, State, Workspace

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


def test_un_flag_sans_nom_ne_dit_pas_ou_on_en_est():
    """Fortress, Pro Lab : plusieurs flags avant le premier shell. L'énumération continue."""
    s = st(services=[Service("10.10.10.5", 80, name="http")], urls=["http://10.10.10.5"])
    before = quests.build(s, [])
    assert any(q["cat"] == "enum" for q in before["quests"])
    for i in range(3):
        s.journal.append(Entry(id=str(i), ts=i, kind="flag", text="Flag CTF", detail=f"LABO{{ch0c0_{i}}}", phase="access"))
        r = quests.build(s, [])
        assert r["main_done"] == 0 and [q["id"] for q in r["quests"]] == [q["id"] for q in before["quests"]]


@pytest.mark.parametrize("text, phase, done", [
    ("user.txt", "access", {"user"}), ("user", "access", {"user"}), ("user (local.txt)", "access", {"user"}),
    ("root.txt", "post", {"root"}), ("root", "", {"root"}), ("root (flag.txt)", "post", {"root"}), ("Flag de l'admin", "", {"root"}),
    ("Flag CTF", "access", set()), ("Flag 3/11", "", set()),
])
def test_un_flag_nomme_valide_son_etape(text, phase, done):
    s = st(journal=[Entry(id="1", ts=1, kind="flag", text=text, detail="HTB{root-user}", phase=phase)])
    assert {q["cat"] for q in quests.build(s, [])["quests"] if q["cat"] in ("user", "root") and q["status"] == "done"} == done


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


def test_cron_root_via_un_interpreteur_est_quand_meme_repere():
    """root ... /bin/bash /opt/x.sh : avant, seul « /bin/bash » était vu (et aussitôt écarté,
    car toujours présent), le vrai script jamais signalé (Cronos, Networked)."""
    from chocoscan.postexploit import analyze_linux_priv
    out = ("uid=33(www)\n==CRON==\n* * * * * root /bin/bash /opt/scripts/backup.sh\n"
           "*/5 * * * * root /usr/bin/python3 /opt/check.py --verbose\n"
           "@reboot root run-parts /etc/cron.hourly\n")
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": out, "findings": analyze_linux_priv(out)["findings"]}
    titles = [q["title"] for q in quests.build(s, [])["quests"] if q["line"] == "side"]
    assert "Tâche cron root : /opt/scripts/backup.sh" in titles
    assert "Tâche cron root : /opt/check.py" in titles
    assert not any("run-parts" in t for t in titles)


def test_sudo_all_propose_un_shell_direct():
    from chocoscan.postexploit import analyze_linux_priv
    out = "uid=1000(bob)\n==SUDO==\n(ALL : ALL) NOPASSWD: ALL\n"
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": out, "findings": analyze_linux_priv(out)["findings"]}
    cmd = {q["title"]: q["command"] for q in quests.build(s, [])["quests"] if q["line"] == "side"}
    assert cmd["sudo NOPASSWD: ALL (ALL : ALL)"] == "sudo su -   # accès sudo complet (ALL) : shell root direct"


def test_sudo_une_seule_commande_ne_propose_pas_shell_direct():
    """« (ALL : ALL) NOPASSWD: /usr/sbin/nginx » n'est PAS un sudo complet : le « ALL » est le
    contexte utilisateur/groupe. Proposer « sudo su - » ici serait faux (régression Broker)."""
    from chocoscan.postexploit import analyze_linux_priv
    out = "uid=1000(bob)\n==SUDO==\n(ALL : ALL) NOPASSWD: /usr/sbin/nginx\n"
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": out, "findings": analyze_linux_priv(out)["findings"]}
    cmd = {q["title"]: q["command"] for q in quests.build(s, [])["quests"] if q["line"] == "side"}
    titre = "sudo NOPASSWD: nginx (ALL : ALL)"
    assert titre in cmd and cmd[titre] != "sudo su -   # accès sudo complet (ALL) : shell root direct"
    assert "nginx -c" in cmd[titre]            # technique GTFOBins (config servant /)


def test_sudo_systemctl_commande_figee_garde_echappement_pager():
    """systemctl/journalctl ouvrent un pager quel que soit l'argument : l'échappement « !sh »
    marche même quand sudoers fige la commande (« systemctl status trail.service » — Sau)."""
    from chocoscan.postexploit import analyze_linux_priv
    out = "uid=1000(bob)\n==SUDO==\n(ALL : ALL) NOPASSWD: /usr/bin/systemctl status trail.service\n"
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": out, "findings": analyze_linux_priv(out)["findings"]}
    cmd = {q["title"]: q["command"] for q in quests.build(s, [])["quests"] if q["line"] == "side"}
    titre = "sudo NOPASSWD: systemctl (ALL : ALL)"
    assert titre in cmd and "status trail.service" in cmd[titre] and "!/bin/sh" in cmd[titre]


@pytest.mark.parametrize("name", ["systemctl", "journalctl"])
def test_systemctl_suid_ne_casse_pas_les_quetes(name):
    # L'échappement par le pager ne vaut que pour sudo : en SUID, la fiche GTFOBins suffit
    from chocoscan.postexploit import analyze_linux_priv
    out = f"uid=1000(bob)\n==SUID==\n/usr/bin/{name}\n"
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": out, "findings": analyze_linux_priv(out)["findings"]}
    quest = next(q for q in quests.build(s, [])["quests"] if q["title"] == f"SUID {name}")
    assert quest["command"] == "" and f"/gtfobins/{name}/" in quest["ref"]


def test_sudo_joker_apres_binaire_vs_script_fige():
    """« ssh * » laisse les arguments libres → échappement GTFOBins. « python3 script.py * » fige
    le script, seuls SES arguments sont libres → pas de one-liner générique (CozyHosting vs Busqueda)."""
    from chocoscan.postexploit import analyze_linux_priv
    out = ("uid=1000(bob)\n==SUDO==\n(root) /usr/bin/ssh *\n"
           "(root) /usr/bin/python3 /opt/scripts/system-checkup.py *\n")
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": out, "findings": analyze_linux_priv(out)["findings"]}
    cmd = {q["title"]: q["command"] for q in quests.build(s, [])["quests"] if q["line"] == "side"}
    assert "ProxyCommand" in cmd["sudo ssh (root)"]
    assert cmd["sudo python3 (root)"] == "sudo -l   # puis exploiter l'entrée (voir GTFOBins)"


def test_binaire_suid_ou_sudo_versionne_reste_reconnu():
    """python3.11, pas juste python3 : sinon un vrai linpeas (qui donne toujours la version
    exacte) ne proposait plus aucune commande pour le binaire le plus courant d'un GTFOBins."""
    from chocoscan.postexploit import analyze_linux_priv
    out = ("uid=1000(bob)\n==SUDO==\n(root) NOPASSWD: /usr/bin/python3.11\n"
           "==SUID==\n/usr/bin/python3.10\n")
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": out, "findings": analyze_linux_priv(out)["findings"]}
    cmd = {q["title"]: q["command"] for q in quests.build(s, [])["quests"] if q["line"] == "side"}
    assert cmd["sudo NOPASSWD: python3.11 (root)"] == "sudo python3.11 -c 'import os;os.system(\"/bin/sh\")'"
    assert cmd["SUID python3.10"] == "/usr/bin/python3.10 -c 'import os;os.setuid(0);os.system(\"/bin/sh\")'"


def test_sudo_sur_un_script_precis_reste_prudent():
    """Un argument figé après le binaire restreint sudoers à CE script : pas de one-liner
    GTFOBins générique (qui tenterait d'invoquer l'interpréteur librement)."""
    from chocoscan.postexploit import analyze_linux_priv
    out = "uid=1000(bob)\n==SUDO==\n(root) NOPASSWD: /usr/bin/python3.11 /opt/x.py\n"
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": out, "findings": analyze_linux_priv(out)["findings"]}
    cmd = {q["title"]: q["command"] for q in quests.build(s, [])["quests"] if q["line"] == "side"}
    assert cmd["sudo NOPASSWD: python3.11 (root)"] == "ls -l /usr/bin/python3.11; cat /usr/bin/python3.11"


def test_capability_setuid_colle_au_langage_du_binaire():
    from chocoscan.postexploit import analyze_linux_priv
    out = "uid=1000(bob)\n/usr/bin/perl cap_setuid=ep\n/usr/bin/python3.10 cap_setuid=ep\n"
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": out, "findings": analyze_linux_priv(out)["findings"]}
    cmd = {q["title"]: q["command"] for q in quests.build(s, [])["quests"] if q["line"] == "side"}
    assert "exec \"/bin/sh\"" in cmd["perl (cap_setuid)"] and "POSIX::setuid" in cmd["perl (cap_setuid)"]
    assert cmd["python3.10 (cap_setuid)"] == "python3.10 -c 'import os;os.setuid(0);os.system(\"/bin/sh\")'"


def test_sonde_windows_fait_apparaitre_des_quetes():
    """analyze_windows_priv() range ses pistes dans privileges/checks, pas findings : sans
    conversion, aucune quête secondaire n'apparaissait jamais pour une cible Windows."""
    from chocoscan.postexploit import analyze_windows_priv, windows_findings
    out = "SeImpersonatePrivilege  Impersonate a client  Enabled"
    s = st()
    analyzed = analyze_windows_priv(out)
    s.privesc = {"ts": 1, "os": "windows", "raw": out, "findings": windows_findings(analyzed)}
    titles = [q["title"] for q in quests.build(s, [])["quests"] if q["line"] == "side"]
    assert "SeImpersonatePrivilege" in titles


def test_les_quetes_windows_portent_une_commande_concrete():
    """Chaque piste du triage Windows doit livrer une commande à tenter (GodPotato pour
    SeImpersonate, msiexec pour AlwaysInstallElevated…) : sans elle, la quête n'était pas
    actionnable, contrairement à une piste Linux (commande GTFOBins)."""
    from chocoscan.postexploit import analyze_windows_priv, windows_findings
    out = ("SeImpersonatePrivilege  Impersonate a client  Enabled\n"
           "SeBackupPrivilege  Back up files  Disabled\n"
           "AlwaysInstallElevated: 1\n")
    s = st()
    s.privesc = {"ts": 1, "os": "windows", "raw": out,
                 "findings": windows_findings(analyze_windows_priv(out))}
    side = [q for q in quests.build(s, [])["quests"] if q["line"] == "side"]
    cmd = {q["title"]: q["command"] for q in side}
    assert "GodPotato" in cmd["SeImpersonatePrivilege"]
    assert "reg save HKLM\\SAM" in cmd["SeBackupPrivilege"]
    assert "msiexec" in cmd["AlwaysInstallElevated"]
    # Toute piste Windows reconnue est actionnable (aucune commande vide).
    assert all(q["command"] for q in side)


def test_une_piste_windows_a_identifiants_est_classee_en_creds():
    """AutoLogon / Unattend donnent des identifiants, pas une exécution : catégorie « creds »."""
    from chocoscan.postexploit import analyze_windows_priv, windows_findings
    out = "DefaultPassword : Sup3rS3cret!\n"
    s = st()
    s.privesc = {"ts": 1, "os": "windows", "raw": out,
                 "findings": windows_findings(analyze_windows_priv(out))}
    q = next(q for q in quests.build(s, [])["quests"]
             if q["line"] == "side" and q["title"] == "AutoLogon Windows")
    assert q["cat"] == "creds"
    assert "Winlogon" in q["command"]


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


def test_machine_atteinte_via_un_pivot_propose_le_double_pivot_ligolo():
    s = st(via="boxB", lhost="10.10.14.5")
    q = next(q for q in quests.build(s, [])["quests"] if q["id"] == "side:pivot:double-ligolo")
    # Cette machine ne joint presque jamais le LHOST : aucune commande toute faite à envoyer au shell
    assert not q["command"] and "10.10.14.5" in q["why"] and "boxB" in q["why"]
    assert q["ref"].startswith("https://github.com/nicocha30/ligolo-ng")
    # Pas de pivot connu derrière cette machine : pas de quête.
    assert not any(x["id"] == "side:pivot:double-ligolo" for x in quests.build(st(), [])["quests"])


def test_cle_aws_trouvee_propose_de_verifier_l_identite():
    s = st(creds=[Cred(id="c1", secret="AKIAABCDEFGHIJKLMNOP", kind="autre", source="post-exploit : Clé AWS")])
    q = next(q for q in quests.build(s, [])["quests"] if q["id"].startswith("side:cred:Clé AWS:"))
    assert "AKIAABCDEFGHIJKLMNOP" in q["command"] and "aws sts get-caller-identity" in q["command"]
    assert q["local"]


def test_jeton_github_trouve_propose_de_verifier_ses_droits():
    s = st(creds=[Cred(id="c1", secret="ghp_" + "a" * 36, kind="autre", source="post-exploit : Jeton GitHub")])
    q = next(q for q in quests.build(s, [])["quests"] if q["id"].startswith("side:cred:Jeton GitHub:"))
    assert "api.github.com/user" in q["command"]


def test_cle_api_openai_trouvee_propose_de_verifier_ses_droits():
    s = st(creds=[Cred(id="c1", secret="sk-" + "a" * 20 + "T3BlbkFJ" + "b" * 20, kind="autre",
                       source="post-exploit : Clé API OpenAI")])
    q = next(q for q in quests.build(s, [])["quests"] if q["id"].startswith("side:cred:Clé API OpenAI:"))
    assert "api.openai.com/v1/models" in q["command"] and "api.openai.com/v1/files" in q["command"]
    assert q["local"]


def test_cle_privee_trouvee_propose_une_connexion_ssh():
    s = st(creds=[Cred(id="c1", user="bob", secret="-----BEGIN OPENSSH PRIVATE KEY-----", kind="autre",
                       source="post-exploit : Clé privée")])
    q = next(q for q in quests.build(s, [])["quests"] if q["id"].startswith("side:cred:Clé privée:"))
    assert "ssh -i cle_trouvee bob@10.10.10.5" in q["command"]


def test_cle_privee_lue_dans_un_shell_se_garde_en_entier():
    """Seule la ligne BEGIN était gardée : il fallait retourner chercher la clé sur la cible."""
    from chocoscan.postexploit import findings_to_creds, scan_secrets
    body = "\n".join(["b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gt"] * 80)   # RSA 8192 bits
    for label, head in (("OPENSSH ", ""), ("ENCRYPTED ", ""), ("", ""),
                        ("RSA ", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\n")):
        pem = f"-----BEGIN {label}PRIVATE KEY-----\n{head}{body}\n-----END {label}PRIVATE KEY-----"
        for text in (f"$ cat id_rsa\n{pem}\n$ ", pem.replace("\n", "\r\n"), json.dumps({"private_key": pem + "\n"}),
                     "key: |\n" + "\n".join("    " + x for x in pem.split("\n"))):
            found = scan_secrets(text)                                       # une seule fois, même sous un nom JSON
            assert [f["value"] for f in found] == [pem], (label, text[:40])
            assert body[:30] not in found[0]["masked"]
            assert findings_to_creds(found)[0]["kind"] == "clé SSH"      # d'où le bouton « SSH 🔑 »


def test_cle_privee_coupee_reste_signalee():
    from chocoscan.postexploit import scan_secrets
    assert [f["kind"] for f in scan_secrets("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n")] == ["Clé privée"]


def test_cle_stripe_trouvee_propose_la_basic_auth():
    s = st(creds=[Cred(id="c1", secret="sk_test_" + "a" * 24, kind="autre", source="post-exploit : Clé API Stripe")])
    q = next(q for q in quests.build(s, [])["quests"] if q["id"].startswith("side:cred:Clé API Stripe:"))
    assert "api.stripe.com/v1/charges" in q["command"] and "-u 'sk_test_" in q["command"]


def test_jeton_npm_trouve_propose_whoami():
    s = st(creds=[Cred(id="c1", secret="npm_" + "b" * 36, kind="autre", source="post-exploit : Jeton npm")])
    q = next(q for q in quests.build(s, [])["quests"] if q["id"].startswith("side:cred:Jeton npm:"))
    assert "registry.npmjs.org/-/whoami" in q["command"]


def test_azure_storage_trouvee_propose_az_storage_container_list():
    conn = "DefaultEndpointsProtocol=https;AccountName=x;AccountKey=" + "Q" * 86 + "==;EndpointSuffix=core.windows.net"
    s = st(creds=[Cred(id="c1", secret=conn, kind="autre", source="post-exploit : Chaîne de connexion Azure Storage")])
    q = next(q for q in quests.build(s, [])["quests"]
             if q["id"].startswith("side:cred:Chaîne de connexion Azure Storage:"))
    assert "AZURE_STORAGE_CONNECTION_STRING" in q["command"] and "az storage container list" in q["command"]


def test_cle_service_gcp_trouvee_propose_activate_service_account():
    s = st(creds=[Cred(id="c1", secret="sa@proj.iam.gserviceaccount.com", kind="autre",
                       source="post-exploit : Clé de service GCP")])
    q = next(q for q in quests.build(s, [])["quests"] if q["id"].startswith("side:cred:Clé de service GCP:"))
    assert "gcloud auth activate-service-account" in q["command"]


def test_secret_key_flask_trouvee_propose_flask_unsign():
    s = st(creds=[Cred(id="c1", secret="dev-abc123", kind="autre", source="post-exploit : Clé Flask (SECRET_KEY)")])
    q = next(q for q in quests.build(s, [])["quests"] if q["id"].startswith("side:cred:Clé Flask (SECRET_KEY):"))
    assert "flask-unsign --sign" in q["command"] and "--secret 'dev-abc123'" in q["command"]


def test_cle_aws_et_bucket_s3_protege_propose_de_le_lister():
    s = st(creds=[Cred(id="c1", user="AKIAABCDEFGHIJKLMNOP", kind="clé AWS", service="aws")],
          cloud_assets=[{"platform": "aws", "kind": "Protected S3 Bucket",
                        "url": "http://contoso-dev.s3.amazonaws.com", "access": "protected", "name": "contoso-dev"}])
    q = next(q for q in quests.build(s, [])["quests"] if q["id"].startswith("side:cred:aws-bucket:"))
    assert "AKIAABCDEFGHIJKLMNOP" in q["command"] and "s3://contoso-dev" in q["command"]
    assert q["local"]


def test_bucket_s3_deja_public_ne_propose_pas_la_correlation():
    s = st(creds=[Cred(id="c1", user="AKIAABCDEFGHIJKLMNOP", kind="clé AWS", service="aws")],
          cloud_assets=[{"platform": "aws", "kind": "Open S3 Bucket",
                        "url": "http://contoso-backup.s3.amazonaws.com", "access": "public", "name": "contoso-backup"}])
    assert not any(q["id"].startswith("side:cred:aws-bucket:") for q in quests.build(s, [])["quests"])


def test_bucket_s3_sans_clé_aws_ne_propose_rien():
    s = st(cloud_assets=[{"platform": "aws", "kind": "Protected S3 Bucket",
                         "url": "http://x.s3.amazonaws.com", "access": "protected", "name": "contoso-dev"}])
    assert not any(q["id"].startswith("side:cred:aws-bucket:") for q in quests.build(s, [])["quests"])


def test_secret_sans_forme_reconnue_ne_propose_rien():
    s = st(creds=[Cred(id="c1", user="bob", secret="valeur quelconque", kind="autre",
                       source="post-exploit : Identifiant")])
    assert not any(q["id"].startswith("side:cred:Identifiant:") for q in quests.build(s, [])["quests"])


def test_secret_contenant_des_accolades_ne_casse_pas_le_gabarit():
    s = st(creds=[Cred(id="c1", secret="eyJhbGciOi{raw}.eyJzdWIiOi{raw}.sig", kind="autre",
                       source="post-exploit : Jeton JWT")])
    q = next(q for q in quests.build(s, [])["quests"] if q["id"].startswith("side:cred:Jeton JWT:"))
    assert "{raw}" in q["command"]


# Un secret lu sur la cible peut avoir été écrit exprès par elle : collée dans ton terminal, la commande
# ne doit rien lancer d'autre. Une redirection suffit à le voir, sans programme ni réseau (PATH vide).
PIEGES = ["x';>pwned;'", "$(>pwned)", "`>pwned`", "a;>pwned;", "x\n>pwned\n", '";>pwned;"']


def lance_en_local(command, tmp_path):
    subprocess.run([shutil.which("bash"), "-c", command], cwd=tmp_path, env={"PATH": str(tmp_path)},
                   stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    return (tmp_path / "pwned").exists()


@pytest.mark.skipif(os.name == "nt", reason="commandes pour un terminal Linux")
@pytest.mark.parametrize("piege", PIEGES)
@pytest.mark.parametrize("kind", sorted(quests._SECRET_ADVICE))
def test_un_secret_piege_n_execute_rien_sur_ta_machine(kind, piege, tmp_path):
    s = st(creds=[Cred(id="c1", user=f"bob{piege}", secret=f"secret{piege}", kind="autre", source=f"post-exploit : {kind}")])
    [q] = [q for q in quests.build(s, [])["quests"] if q["id"].startswith(f"side:cred:{kind}:")]
    assert q["local"]
    assert not lance_en_local(q["command"], tmp_path)


@pytest.mark.skipif(os.name == "nt", reason="commandes pour un terminal Linux")
@pytest.mark.parametrize("piege", PIEGES)
def test_un_compte_ou_un_bucket_piege_n_execute_rien(piege, tmp_path):
    s = st(creds=[Cred(id="c1", user=f"bob{piege}", secret="Ete2026!", kind="mot de passe"),
                  Cred(id="c2", user=f"AKIA{piege}", kind="clé AWS", service="aws")],
           cloud_assets=[{"platform": "aws", "name": f"contoso{piege}", "access": "protected"}])
    todo = [q for q in quests.build(s, [])["quests"] if q["id"].startswith("side:cred:")]
    assert len(todo) == 2
    for q in todo:
        assert not lance_en_local(q["command"], tmp_path), q["command"]


def test_jeton_jwt_dont_le_contenu_utilise_l_alphabet_url(tmp_path):
    """En base64url, « - » et « _ » arrêtaient « base64 -d » en plein milieu du contenu."""
    s = st(creds=[Cred(id="c1", secret="eyJhbGciOiJIUzI1NiJ9.eyJuIjoiw7_DvsO_In0.c2ln", kind="autre",
                       source="post-exploit : Jeton JWT")])
    [q] = [q for q in quests.build(s, [])["quests"] if q["id"].startswith("side:cred:Jeton JWT:")]
    out = subprocess.run(["sh", "-c", q["command"].split(";")[0]], capture_output=True, timeout=10)
    assert out.stdout.decode().strip() == '{"n":"ÿþÿ"}'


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


# ── Assistant d'entrée : du CVE au foothold ───────────────────────────────────

def test_cve_devient_une_quete_d_entree_avant_le_shell():
    s = st()
    s.services = [Service(host="10.10.10.5", port=80, product="nginx", version="1.18.0")]
    s.findings = [Finding(source="cve", title="CVE-2021-23017", cve="CVE-2021-23017",
                          confidence="probable", host="10.10.10.5", port=80, score=9.4, kev=True,
                          exploit="https://www.exploit-db.com/exploits/50000", target="10.10.10.5:80 nginx 1.18.0")]
    quests_ = quests.build(s, [])["quests"]
    q = next(q for q in quests_ if q["cat"] == "exploit" and q.get("cve") == "CVE-2021-23017")
    assert q["severity"] == "high" and q["command"] == "searchsploit nginx 1.18.0"
    assert "exploit-db" in q["ref"]
    assert q["local"]      # commande de ta machine : pas de bouton « ▶ Shell »


def test_pas_de_quete_d_entree_une_fois_le_shell_obtenu():
    s = st()
    s.findings = [Finding(source="cve", title="CVE-x", cve="CVE-2020-1", confidence="probable",
                          host="10.10.10.5", port=80)]
    s.journal = [Entry(id="e1", ts=time.time(), kind="foothold", text="shell")]
    assert not any(q["cat"] == "exploit" for q in quests.build(s, [{"connected": True}])["quests"])


def test_searchsploit_devient_une_quete_poc():
    s = st()
    s.findings = [Finding(source="searchsploit", title="nginx 1.18 RCE", edb_id="50000",
                          poc_path="linux/remote/50000.py", url="https://www.exploit-db.com/exploits/50000")]
    q = next(q for q in quests.build(s, [])["quests"] if q.get("edb_id") == "50000")
    assert q["command"] == "searchsploit -m 50000" and q["poc_path"] == "linux/remote/50000.py"
    assert q["local"]


def test_poc_fetch_lit_et_detecte_l_interpreteur(client, monkeypatch):

    async def fake_exec(*argv, cwd=None, stdout=None, stderr=None):
        poc = Path(cwd) / "50000.py"
        poc.write_text("#!/usr/bin/env python3\nimport sys\nprint('pwn', sys.argv)\n")

        class P:
            async def communicate(self):
                return (f"  Exploit: nginx\n  Path: /x\n  Copied to: {poc}\n".encode(), b"")
        return P()

    monkeypatch.setattr(shutil, "which", lambda b, path=None: "/usr/bin/searchsploit")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    r = client.post(f"{API}/quests/poc", headers=H, json={"edb_id": "50000"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["interpreter"] == "python3" and "pwn" in d["content"]
    assert d["run_command"].startswith("python3 ") and "10.10.10.5" in d["run_command"]


def test_poc_fetch_refuse_un_id_invalide(client):
    assert client.post(f"{API}/quests/poc", headers=H, json={"edb_id": "../etc"}).status_code == 400


def test_lancer_exploit_refuse_hors_du_workspace(client, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda b: "/usr/bin/python3")
    r = client.post(f"{API}/quests/exploit", headers=H, json={"path": "/etc/passwd", "args": ""})
    assert r.status_code == 400


def test_lancer_exploit_scope_et_lancement(client, monkeypatch):
    from chocoscan.jobs import Job

    ws = Workspace("box")
    poc_dir = ws.dir / "pocs"
    poc_dir.mkdir(parents=True, exist_ok=True)
    poc = poc_dir / "50000.py"
    poc.write_text("#!/usr/bin/env python3\nprint('go')\n")

    started = {}

    async def fake_start(self, ws_, tool, argv, out_base, *, extra_env=None, use_pty=None):
        started["argv"] = argv
        return Job(id="x1", workspace=ws_.name, tool=tool.id, tool_name=tool.name, argv=argv,
                   started=time.time(), pty=True, status="running")

    monkeypatch.setattr(shutil, "which", lambda b: "/usr/bin/python3")
    monkeypatch.setattr(JobManager, "start", fake_start)
    # cible hors scope → refus
    bad = client.post(f"{API}/quests/exploit", headers=H, json={"path": str(poc), "args": "8.8.8.8"})
    assert bad.status_code == 400
    # cible dans le scope → lancement
    ok = client.post(f"{API}/quests/exploit", headers=H, json={"path": str(poc), "args": "10.10.10.5"})
    assert ok.status_code == 200, ok.text
    assert started["argv"][:2] == ["python3", str(poc.resolve())] and started["argv"][-1] == "10.10.10.5"


def test_conteneur_evasion_devient_des_quetes():
    probe = ("uid=0(root) gid=0(root) groups=0(root)\n"
             "==CONTAINER==\n-rwxr-xr-x 1 root root 0 /.dockerenv\n"
             "srw-rw---- 1 root root 0 /var/run/docker.sock\n"
             "9:name=systemd:/docker/abc\nCapEff:\t000001ffffffffff\nvda\nsda\n")
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": probe, "findings": []}
    q = {x["id"]: x for x in quests.build(s, [])["quests"]}
    # Socket monté : une quête d'évasion par l'API du démon
    assert "unix:///var/run/docker.sock" in q["side:container-sock"]["command"]
    assert "chroot /mnt" in q["side:container-sock"]["command"]
    # CAP_SYS_ADMIN + disque de l'hôte : monter la partition système
    priv = q["side:container-priv"]
    assert "fdisk" in priv["command"] and "chroot /mnt" in priv["command"]
    assert "CAP_SYS_ADMIN" in priv["why"] and "/dev/vda" in priv["why"]
    # L'orientation reste là quoi qu'il arrive
    assert "172.17.0.1" in q["side:container"]["why"]


def test_conteneur_sans_sortie_evidente_donne_l_orientation():
    probe = ("uid=33(www) gid=33(www) groups=33(www)\n"
             "==CONTAINER==\n-rwxr-xr-x 1 root root 0 /.dockerenv\n9:name=systemd:/docker/abc\n"
             "CapEff:\t00000000a80425fb\n")
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": probe, "findings": []}
    ids = {x["id"] for x in quests.build(s, [])["quests"]}
    assert "side:container" in ids
    assert "side:container-priv" not in ids and "side:container-sock" not in ids


def test_socket_deja_repere_pas_de_doublon_conteneur():
    probe = ("uid=0(root) gid=0(root) groups=0(root)\n==CONTAINER==\n/.dockerenv\n"
             "srw-rw---- 1 root docker 0 /var/run/docker.sock\nCapEff:\t00000000a80425fb\n")
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": probe,
                 "findings": [{"kind": "socket", "title": "Socket Docker accessible", "severity": "high",
                               "why": "x", "evidence": "", "ref": ""}]}
    ids = {x["id"] for x in quests.build(s, [])["quests"]}
    assert "side:container-sock" not in ids and "side:container" in ids


def test_un_hote_avec_docker_n_est_pas_un_conteneur():
    probe = ("uid=1000(bob) gid=1000(bob) groups=1000(bob),999(docker)\n==CONTAINER==\n"
             "srw-rw---- 1 root docker 0 /var/run/docker.sock\n1:name=systemd:/init.scope\n"
             "CapEff:\t0000000000000000\nsda\nsda1\n")
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": probe, "findings": []}
    assert not any(x["id"].startswith("side:container") for x in quests.build(s, [])["quests"])


def _container_quests(extra: str, caps: str = "0000000000000000"):
    """Quêtes générées pour un conteneur dont la sonde contient les lignes supplémentaires `extra`."""
    probe = ("uid=0(root) gid=0(root) groups=0(root)\n==CONTAINER==\n"
             "-rwxr-xr-x 1 root root 0 /.dockerenv\n9:name=systemd:/docker/abc\n"
             f"CapEff:\t{caps}\n{extra}")
    s = st()
    s.privesc = {"ts": 1, "os": "linux", "raw": probe, "findings": []}
    return {x["id"]: x for x in quests.build(s, [])["quests"]}


def test_cap_sys_admin_seule_propose_l_evasion_cgroup():
    # CAP_SYS_ADMIN présente, mais ni socket Docker ni disque hôte visible : la sortie par
    # release_agent (cgroup v1) doit quand même être proposée.
    q = _container_quests("", caps="00000000a82425fb")      # CAP_SYS_ADMIN (bit 21) activé
    assert "side:container-cgroup" in q
    cmd = q["side:container-cgroup"]["command"]
    assert "release_agent" in cmd and "notify_on_release" in cmd
    assert q["side:container-cgroup"]["severity"] == "high"
    # Sans CAP_SYS_ADMIN, pas de quête cgroup.
    assert "side:container-cgroup" not in _container_quests("")


def test_cap_sys_module_propose_le_chargement_de_module():
    # CAP_SYS_MODULE (bit 16) seule : root direct sur l'hôte via insmod.
    q = _container_quests("", caps="0000000000010000")
    assert "side:container-sys-module" in q
    assert "insmod" in q["side:container-sys-module"]["command"]
    assert q["side:container-sys-module"]["severity"] == "high"
    assert "side:container-sys-module" not in _container_quests("")


def test_cap_dac_read_search_propose_shocker():
    # CAP_DAC_READ_SEARCH (bit 2) seule, sans CAP_SYS_ADMIN/CAP_SYS_MODULE : exploit shocker.
    q = _container_quests("", caps="0000000000000004")
    assert "side:container-shocker" in q
    cmd = q["side:container-shocker"]["command"]
    assert "open_by_handle_at" in cmd and "/.dockerenv" in cmd
    assert "side:container-shocker" not in _container_quests("")
    # Redondant si CAP_SYS_ADMIN (ou CAP_SYS_MODULE) donne déjà un accès plus direct : masqué.
    assert "side:container-shocker" not in _container_quests("", caps="00000000a82425fb")
    assert "side:container-shocker" not in _container_quests("", caps="0000000000010004")


def test_runc_vulnerable_devient_une_quete_cve():
    assert _container_quests("runc version 1.0.0-rc6\n")["side:container-cve-runc"]["title"].endswith("(CVE-2019-5736)")
    assert _container_quests("runc version 1.0.0-rc9\n")["side:container-cve-runc"]["title"].endswith("(CVE-2024-21626)")
    assert _container_quests("runc version 1.1.5\n")["side:container-cve-runc"]["title"].endswith("(CVE-2024-21626)")
    # Version corrigée : aucune quête.
    assert "side:container-cve-runc" not in _container_quests("runc version 1.1.12\n")


def test_containerd_vulnerable_devient_une_quete_cve():
    q = _container_quests("containerd github.com/containerd/containerd 1.3.7 abc\n")
    assert q["side:container-cve-containerd"]["title"].endswith("(CVE-2020-15257)")
    assert "side:container-cve-containerd" not in _container_quests(
        "containerd github.com/containerd/containerd 1.6.9 abc\n")


def test_namespace_pid_partage_propose_nsenter():
    q = _container_quests("PID1=systemd\n")
    assert "side:container-hostpid" in q
    assert "nsenter --target 1" in q["side:container-hostpid"]["command"]
    # PID 1 propre au conteneur (le process applicatif) : pas de quête.
    assert "side:container-hostpid" not in _container_quests("PID1=node\n")


def test_confinement_desactive_est_signale():
    q = _container_quests("SECCOMP=Seccomp:\t0\nAPPARMOR=unconfined\n")
    assert "seccomp" in q["side:container-confinement"]["title"].lower()
    assert "apparmor" in q["side:container-confinement"]["title"].lower()
    # Filtre seccomp actif (2) et profil AppArmor en place : rien.
    assert "side:container-confinement" not in _container_quests(
        "SECCOMP=Seccomp:\t2\nAPPARMOR=docker-default\n")


def test_user_namespaces_non_privilegies_signales():
    assert "side:container-userns" in _container_quests("USERNS=63359\n")
    assert "side:container-userns" not in _container_quests("USERNS=0\n")


def test_montages_hors_chemins_habituels_signales():
    q = _container_quests("MOUNT=/backup\nMOUNT=/host-root\n")
    assert "side:container-mounts" in q
    assert "/backup" in q["side:container-mounts"]["command"]
    assert "/host-root" in q["side:container-mounts"]["command"]
    assert "side:container-mounts" not in _container_quests("")


def test_sonde_container_contient_les_nouveaux_signaux():
    from chocoscan.postexploit import privesc_probe_command
    cmd = privesc_probe_command("linux")
    assert "\n" not in cmd and not re.search(r"==[A-Z]+==", cmd)
    for marker in ("PID1=", "SECCOMP=", "APPARMOR=", "USERNS=", "MOUNT=", "mountinfo", "runc --version"):
        assert marker in cmd
