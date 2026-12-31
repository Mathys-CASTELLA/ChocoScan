"""Boutons « Tâches planifiées » et « Surveiller root » du shell, et la quête qui y renvoie."""
import os
import shutil
import subprocess
import threading
import time

import pytest
from fastapi.testclient import TestClient

from chocoscan import postexploit, quests
from chocoscan.server import create_app
from chocoscan.workspace import State
from test_pivot_shell_buttons import press
from ui_source import JS

unix = pytest.mark.skipif(os.name == "nt" or not os.path.isdir("/proc/self"), reason="commandes pour un Linux")


def sh(command, timeout=30):
    return subprocess.run(["sh", "-c", command], capture_output=True, text=True, timeout=timeout)


@unix
def test_toutes_les_sources_sont_lues(tmp_path):
    files = {
        "etc/crontab": "# commentaire\n* * * * * root /opt/un.sh\n", "etc/cron.d/app": "*/5 * * * * root /opt/deux.sh\n",
        "etc/crontabs/root": "0 * * * * /opt/alpine.sh\n", "var/spool/cron/crontabs/bob": "@daily /home/bob/trois.sh\n",
        "etc/incron.d/surveille": "/data IN_CREATE /opt/quatre.sh $#\n", "etc/anacrontab": "1 5 cron.daily run-parts x\n",
        "lib/systemd/system/save.timer": "[Timer]\nOnCalendar=hourly\n",
        "lib/systemd/system/save.service": "[Service]\nExecStart=/opt/cinq.sh\n",
        "etc/supervisor/conf.d/web.conf": "[program:web]\ncommand=/opt/six.sh\nuser=root\n",
        "etc/cron.daily/menage": "#!/bin/sh\n",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    r = sh(postexploit.scheduled_tasks_command(str(tmp_path)))
    for wanted in ("un.sh", "deux.sh", "alpine.sh", "trois.sh", "quatre.sh", "cinq.sh", "six.sh", "menage", "run-parts"):
        assert wanted in r.stdout, wanted
    assert "commentaire" not in r.stdout and not r.stderr
    mine = r.stdout.split("== MODIFIABLE PAR TOI ==")[1]
    assert f"{tmp_path}/etc/crontab" in mine and f"{tmp_path}/etc/cron.daily/menage" in mine


@unix
def test_un_programme_lance_pendant_la_surveillance_est_vu_une_fois():
    marks = ["sleep 0.317", "sleep 0.318"]

    def cron():
        time.sleep(1.5)
        for m in (*marks, marks[0]):
            subprocess.run(m.split())
    t = threading.Thread(target=cron)
    t.start()
    r = sh(postexploit.watch_command(5, everyone=True))
    t.join()
    lines = r.stdout.splitlines()
    assert lines[0].startswith("[*] 5 s") and lines[-1] == "[*] fini" and not r.stderr
    for m in marks:
        assert sum(line.rstrip().endswith(m) for line in lines) == 1, r.stdout


@unix
def test_la_surveillance_ne_montre_pas_tes_propres_commandes():
    assert sh(postexploit.watch_command(2) + " & sleep 1; sleep 0.319; wait").stdout.count("sleep") == 0


def test_les_commandes_tiennent_sur_une_ligne_de_terminal():
    for cmd in (postexploit.scheduled_tasks_command(), postexploit.watch_command(), postexploit.privesc_probe_command("linux")):
        assert "\n" not in cmd and len(cmd.encode()) < 4000


@unix
@pytest.mark.skipif(not shutil.which("busybox"), reason="busybox absent")
def test_la_commande_tient_dans_la_ligne_de_busybox_interactif():
    """Un BusyBox interactif (fréquent dans un conteneur) coupe une ligne collée à 2048 caractères :
    au-delà, la fin de la commande est perdue avant même d'être lancée."""
    import pty
    import select

    cmd = postexploit.scheduled_tasks_command()
    assert len(cmd) < 2048
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("busybox", ["busybox", "sh", "-i"])
    out = b""
    deadline = time.time() + 3
    os.write(fd, (cmd + "\n").encode())
    while time.time() < deadline:
        if select.select([fd], [], [], 0.2)[0]:
            try:
                out += os.read(fd, 65536)
            except OSError:
                break
    os.close(fd)
    os.waitpid(pid, 0)
    assert b"MODIFIABLE PAR TOI" in out


def test_les_boutons_du_shell_et_la_quete():
    with TestClient(create_app("t")) as c:
        extra = c.get("/api/tools", headers={"X-Token": "t"}).json()["shell_extra"]
    assert [(x[0], x[1]) for x in extra] == [("Tâches planifiées", postexploit.scheduled_tasks_command()),
                                             ("Surveiller root (70 s)", postexploit.watch_command())]
    assert "S.reg.shell_extra" in JS

    def lead(who):
        s = State(name="box", target="10.10.10.5")
        s.privesc = {"ts": 1, "os": "linux", "raw": who + "\n==CRON==\n", "findings": []}
        return next((q for q in quests.build(s, [])["quests"] if q["id"] == "side:watch-root"), None)
    assert lead("uid=1000(user) gid=0(root) groups=0(root)")["command"] == postexploit.watch_command()
    assert lead("uid=0(root) gid=0(root) groups=0(root)") is None


def test_la_crontab_personnelle_de_root_donne_une_piste(tmp_path):
    """Elle n'a pas de colonne « utilisateur » : lue telle quelle (Alpine, crontab -e), ChocoScan ne la reconnaissait pas."""
    f = tmp_path / "root"
    f.write_text("*/5 * * * * cd /opt/app && ./save.sh\n@hourly /opt/b.py\n", encoding="utf-8")
    if os.name != "nt":
        # le premier fichier n'existe pas sur la plupart des machines : mawk s'arrêterait là s'il l'ouvrait lui-même
        lines = sh(postexploit._root_crontabs(f"{tmp_path}/absent {f}")).stdout
        assert lines == "*/5 * * * * root cd /opt/app && ./save.sh\n@hourly root /opt/b.py\n"
    assert "/etc/crontabs/root" in postexploit.privesc_probe_command("linux")


def test_le_bouton_windows_ecarte_les_taches_de_windows():
    assert press("Tâches planifiées", "8000", os_name="windows").strip() == (
        r'schtasks /query /fo csv /v | findstr /v /i /l "\\Microsoft\\Windows"')
