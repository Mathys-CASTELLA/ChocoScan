"""Boutons « Tâches planifiées » et « Surveiller root » du shell, et la quête qui y renvoie."""
import asyncio
import os
import re
import shutil
import subprocess
import threading
import time

import pytest
from fastapi.testclient import TestClient

from chocoscan import postexploit, quests, shells
from chocoscan.jobs import JobManager
from chocoscan.registry import Tool
from chocoscan.server import create_app
from chocoscan.workspace import State, Workspace
from test_pivot_shell_buttons import press
from ui_source import JS

unix = pytest.mark.skipif(os.name == "nt" or not os.path.isdir("/proc/self"), reason="commandes pour un Linux")


def sh(command, timeout=30):
    return subprocess.run(["sh", "-c", command], capture_output=True, text=True, timeout=timeout)


@unix
def test_toutes_les_sources_sont_lues(tmp_path):
    script = tmp_path / "opt/sauve.sh"
    files = {
        "opt/sauve.sh": "#!/bin/sh\n",
        "etc/crontab": f"# commentaire\n* * * * * root /opt/un.sh\n* * * * * root {script}\n", "etc/cron.d/app": "*/5 * * * * root /opt/deux.sh\n",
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
    assert str(script) in mine, "le script qu'un cron de root lance, et que tu peux modifier"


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


def test_une_longue_commande_est_decoupee_sans_changer_de_sens():
    cmd = "echo un; case x in x) echo 'a; b';; esac; find . -maxdepth 0 -exec echo {} \\; ; echo \"$(echo c; echo d)\"; " \
          + "".join(f"echo {i}; " for i in range(300)) + "echo fin"
    typed = shells.typed(cmd)
    assert "\n" in typed and max(len(line.encode()) for line in typed.split("\n")) <= shells.MAX_TYPED
    if os.name != "nt":
        assert sh(typed).stdout == sh(cmd).stdout != ""
    assert shells.typed("echo court; id") == "echo court; id"


@unix
@pytest.mark.parametrize("sh_name", ["sh", "bash", "busybox sh"])
def test_une_coupure_juste_avant_do_ne_casse_pas_la_boucle(sh_name):
    """« while cond; do » coupé en « while cond » / « do » : sans le ; de fin de ligne gardé, la sonde
    (TRIGGERS) s'arrêtait là en silence sur certains ash, et tout ce qui suit (dont USERS) manquait."""
    pad = "x" * 855
    cmd = (f"echo {pad}; i=0; while [ $i -lt 3 ]; do i=$((i+1)); echo got$i; done; echo apres")
    typed = shells.typed(cmd)
    lines = typed.split("\n")
    assert any(ln.strip().startswith("do ") for ln in lines), "coupure pas au bon endroit, le test ne prouve rien"
    out = subprocess.run(sh_name.split() + ["-c", typed], capture_output=True, text=True, timeout=10)
    assert out.stdout.splitlines()[-4:] == ["got1", "got2", "got3", "apres"], out.stdout + out.stderr


@unix
@pytest.mark.parametrize("cmd", [postexploit.scheduled_tasks_command(), postexploit.privesc_probe_command("linux")])
def test_les_longues_commandes_passent_dans_un_terminal(cmd):
    """BusyBox coupe une ligne tapée à 1024 caractères (2048 sous Alpine), un terminal à 4095 : la suite serait perdue."""
    typed = shells.typed(cmd)
    assert max(len(line.encode()) for line in typed.split("\n")) <= shells.MAX_TYPED < 1000
    assert subprocess.run(["sh", "-n", "-c", typed], capture_output=True, timeout=10).returncode == 0


@unix
@pytest.mark.parametrize("argv", [["busybox", "sh", "-i"], ["bash", "--norc", "-i"], ["sh", "-i"]], ids=lambda a: a[0])
def test_la_sonde_et_les_taches_repondent_dans_un_vrai_terminal(isolated_home, argv):
    if not shutil.which(argv[0]):
        pytest.skip(f"{argv[0]} absent")

    async def run():
        ws = Workspace("ptybox")
        ws.create("10.10.10.2")
        jm = JobManager()
        tool = Tool(id="shell-pty", name="Shell", phase="access", cmd="sh")
        job = await jm.start(ws, tool, argv, jm.new_out_base(ws, tool), use_pty=True)
        await asyncio.sleep(0.5)            # l'invite est là : le shell édite lui-même la ligne
        try:
            return [await jm.exec_shell(job.id, c, timeout=75) for c in (
                postexploit.scheduled_tasks_command(), postexploit.privesc_probe_command("linux"), "echo RENDU")]
        finally:
            await jm.cancel(job.id)
            await jm.shutdown()
    tasks, probe, after = asyncio.run(run())
    assert tasks["ok"] and "== MODIFIABLE PAR TOI ==" in tasks["stdout"].splitlines(), tasks
    assert probe["ok"] and postexploit.section(probe["stdout"], "USERS"), probe
    assert after["ok"] and "RENDU" in after["stdout"].splitlines(), after


def test_les_boutons_du_shell_et_la_quete():
    with TestClient(create_app("t")) as c:
        extra = c.get("/api/tools", headers={"X-Token": "t"}).json()["shell_extra"]
    assert [(x[0], x[1]) for x in extra] == [("Tâches planifiées", shells.typed(postexploit.scheduled_tasks_command())),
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


@unix
def test_le_suid_de_la_sonde_ne_descend_pas_dans_proc_ou_docker(tmp_path):
    """find / sans filtre a bloqué en silence sur un agent CI qui tournait des conteneurs (pile Docker, /proc
    avec un dossier par processus) : il doit ignorer ces montages, pas juste leurs résultats a posteriori."""
    cmd = postexploit.privesc_probe_command("linux")
    assert re.search(r"find / \\\( [^;]*-path /proc[^;]*\\\) -prune -o .*-perm -4000", cmd)
    (tmp_path / "suid").write_bytes(b"\0")
    (tmp_path / "suid").chmod(0o4755)
    real = cmd.split("find / ", 1)[1].split(" 2>/dev/null", 1)[0]
    out = sh(f"find {tmp_path} {real} 2>/dev/null").stdout
    assert str(tmp_path / "suid") in out.splitlines()


def test_le_bouton_windows_ecarte_les_taches_de_windows():
    assert press("Tâches planifiées", "8000", os_name="windows").strip() == (
        r'schtasks /query /fo csv /v | findstr /v /i /l "\\Microsoft\\Windows"')
