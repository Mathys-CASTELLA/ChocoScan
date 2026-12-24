"""Fiabilité de l'élévation Linux : commandes proposées justes (sudo à argument fixe,
NOEXEC, SUID cp) et détection correcte des pistes."""

from chocoscan import postexploit, quests
from chocoscan.workspace import State


def _probe(raw):
    s = State("box", "10.10.10.5")
    s.privesc = {"ts": 1.0, "os": "linux", "raw": raw,
                 "summary": "", "findings": postexploit.analyze_linux_priv(raw)["findings"]}
    return s


def _cmd_by_title(state):
    return {q["title"]: q["command"] for q in quests.build(state, [{"connected": True}])["quests"]}


def test_sudo_argument_fixe_pas_de_gtfobins_generique():
    # sudoers restreint tar à un fichier précis : la technique --checkpoint générique serait
    # refusée (l'argument est figé), on ne doit donc PAS la proposer.
    raw = "(root) NOPASSWD: /usr/bin/tar cf /var/backups/web.tar /var/www\n"
    cmds = _cmd_by_title(_probe(raw))
    tar_cmd = next(v for k, v in cmds.items() if "tar" in k.lower())
    assert "--checkpoint" not in tar_cmd
    assert "/bin/sh" not in tar_cmd

    # Sans argument fixe, la technique GTFOBins reste proposée.
    bare = _cmd_by_title(_probe("(root) NOPASSWD: /usr/bin/tar\n"))
    tar_bare = next(v for k, v in bare.items() if "tar" in k.lower())
    assert "--checkpoint" in tar_bare


def test_sudo_noexec_bloque_les_echappements_shell():
    raw = "(root) NOPASSWD: NOEXEC: /usr/bin/vim\n"
    res = postexploit.analyze_linux_priv(raw)
    vim = next(x for x in res["findings"] if "vim" in x["title"].lower())
    assert "NOEXEC" in vim["why"]
    cmd = quests._finding_command(vim)
    # Pas de ':!/bin/sh' : l'échappement est bloqué par NOEXEC.
    assert "/bin/sh" not in cmd
    assert "NOEXEC" in cmd


def test_suid_cp_lit_shadow_et_pas_de_chmod_s_inutile():
    raw = "==SUID==\n/usr/bin/cp\n"
    cmds = _cmd_by_title(_probe(raw))
    cp_cmd = next(v for k, v in cmds.items() if "cp" in k.lower())
    assert "/etc/shadow" in cp_cmd
    # L'ancienne commande (chmod +s par l'utilisateur sur une copie root) ne marchait pas.
    assert "chmod +s" not in cp_cmd


def test_suid_gtfobins_connu_donne_la_bonne_commande():
    raw = "==SUID==\n/usr/bin/find\n/usr/bin/python3\n"
    cmds = _cmd_by_title(_probe(raw))
    find_cmd = next(v for k, v in cmds.items() if k.startswith("SUID find"))
    py_cmd = next(v for k, v in cmds.items() if "python3" in k)
    assert "-exec /bin/sh -p" in find_cmd
    assert "os.setuid(0)" in py_cmd


def test_fichier_et_dossier_inscriptibles_deviennent_une_piste():
    # Sections remplies par `find -writable -type f`/`-type d` : jusque-là récoltées par la
    # sonde mais jamais relues par l'analyse (aucune piste WRITABLE/WRITABLEDIR n'en sortait).
    raw = "==WRITABLE==\n/opt/app/config.yml\n==WRITABLEDIR==\n/opt/app/scripts\n==NET==\n"
    findings = postexploit.analyze_linux_priv(raw)["findings"]
    kinds = {f["title"]: f["kind"] for f in findings}
    assert kinds["Fichier inscriptible /opt/app/config.yml"] == "writable-file"
    assert kinds["Dossier inscriptible /opt/app/scripts"] == "writable-dir"
    cmds = _cmd_by_title(_probe(raw))
    # Pas de binaire GTFOBins à détourner ici : une piste d'orientation, pas de commande fausse.
    assert cmds["Dossier inscriptible /opt/app/scripts"] == ""
    assert cmds["Fichier inscriptible /opt/app/config.yml"] == ""
