"""Compte ordinaire dans le groupe root (gid 0), fréquent en conteneur : aucune piste n'était donnée."""
import os
import subprocess

import pytest

from chocoscan import postexploit, quests
from chocoscan.workspace import State

ID = "uid=1000(user) gid=0(root) groups=0(root)"


def leads(text):
    return {f["title"]: f for f in postexploit.analyze_linux_priv(text)["findings"]}


def quest_list(text):
    s = State(name="box", target="10.10.10.5")
    s.privesc = {"ts": 1, "os": "linux", "raw": text, "findings": postexploit.analyze_linux_priv(text)["findings"]}
    return {q["title"]: q for q in quests.build(s, [])["quests"]}


@pytest.mark.parametrize("line", [
    ID,
    "uid=1000650000(1000650000) gid=0(root) groups=0(root),1000650000",      # OpenShift
    "uid=1000 gid=0(root)",                                                   # busybox, sans la liste des groupes
    "uid=1000(bob) gid=1000(bob) groups=1000(bob),0(root)",
    "uid=1000(bob) gid=1000(bob) groupes=1000(bob),0(root)",                  # système en français
])
def test_gid_0_sans_etre_root_donne_une_piste(line):
    f = leads(line)["Groupe root (gid 0) sans être root"]
    assert f["severity"] == "medium" and f["evidence"] == line


@pytest.mark.parametrize("line", [
    "uid=0(root) gid=0(root) groups=0(root)",
    "uid=1000(bob) gid=1000(bob) euid=0(root) groups=1000(bob),0(root)",      # déjà root
    "uid=1000(bob) gid=1000(bob) groups=1000(bob),100(users)",
    "uid=1000(bob) gid=10(wheel) groups=10(wheel),20(games)",
])
def test_pas_de_piste_pour_root_ni_pour_un_compte_ordinaire(line):
    assert "Groupe root (gid 0) sans être root" not in leads(line)


def test_la_piste_dit_ce_que_le_groupe_ouvre():
    q = quest_list(f"{ID}\n==ROOTGROUP==\nW /etc/passwd\nW /data/conf\nW /data/conf\nR /etc/sudoers\nR /var/lib/dpkg/lock-frontend\n==CONTAINER==\n/.dockerenv\n")
    lead = q["Groupe root (gid 0) sans être root"]
    assert lead["severity"] == "high"                    # /etc/passwd inscriptible : root dans le conteneur
    assert "/etc/passwd, /data/conf." in lead["why"] and "Lisible : /etc/sudoers. " in lead["why"]
    assert "find / " in lead["command"] and "NoNewPrivs" in lead["command"] and not lead.get("local")


def test_socket_docker_reserve_au_groupe_root():
    sock = "srw-rw---- 1 root root 0 Dec 21 00:00 /var/run/docker.sock"
    assert "Socket Docker accessible" in leads(f"{ID}\n{sock}")
    assert "Socket Docker accessible" not in leads(f"uid=1000(bob) gid=1000(bob) groups=1000(bob)\n{sock}")


def test_no_new_privs_ecarte_suid_sudo_et_su():
    title = "SUID, sudo et su bloqués (no_new_privs)"
    assert leads(f"{ID}\n==CONTAINER==\nNoNewPrivs:\t1\n")[title]["severity"] == "low"
    assert title not in leads(f"{ID}\n==CONTAINER==\nNoNewPrivs:\t0\n")


@pytest.mark.skipif(os.name == "nt", reason="droits Unix")
def test_la_sonde_trouve_les_fichiers_ouverts_au_groupe(tmp_path):
    for name, mode in (("ecriture", 0o664), ("lecture", 0o640), ("a tous", 0o666), ("ferme", 0o600), ("normal", 0o644)):
        (tmp_path / name).write_text("x", encoding="utf-8")
        (tmp_path / name).chmod(mode)
    (tmp_path / "dossier").mkdir()
    (tmp_path / "dossier").chmod(0o770)
    st = (tmp_path / "ferme").stat()
    out = subprocess.run(["sh", "-c", postexploit._root_group_files(str(tmp_path), st.st_uid, st.st_gid)],
                         capture_output=True, text=True, timeout=20).stdout
    found = {line for line in out.replace(str(tmp_path) + "/", "").splitlines() if not line.endswith(str(tmp_path))}
    assert {"W ecriture", "W dossier", "R lecture", "R dossier"} == found


def test_la_sonde_tient_sur_une_ligne_de_terminal():
    """Un terminal coupe une ligne tapée à 4095 caractères : le reste de la sonde serait perdu."""
    cmd = postexploit.privesc_probe_command("linux")
    assert "ROOTGROUP" in cmd and "NoNewPrivs" in cmd and len(cmd.encode()) < 4000
