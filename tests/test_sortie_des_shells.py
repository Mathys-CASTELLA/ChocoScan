"""La sortie d'une commande envoyée dans un shell : sans l'invite, sans l'écho de la frappe, quel que soit le shell."""
import asyncio
import os
import shutil
import sys

import pytest

from chocoscan.jobs import JobManager
from chocoscan.registry import Tool
from chocoscan.workspace import Workspace

pytestmark = pytest.mark.skipif(os.name == "nt", reason="shells Unix")

SHELLS = {"sh": ["sh", "-i"], "bash": ["bash", "--norc", "-i"], "busybox": ["busybox", "sh", "-i"]}
LONG = "echo OK:un; " + ": 2>/dev/null; " * 80 + "echo OK:deux"


def run(argv, use_pty, *commands):
    async def go():
        ws = Workspace("shellbox")
        ws.create("10.10.10.2")
        jm = JobManager()
        tool = Tool(id="shell-test", name="Shell", phase="access", cmd="sh")
        job = await jm.start(ws, tool, argv, jm.new_out_base(ws, tool), use_pty=use_pty)
        await asyncio.sleep(0.5)            # l'invite est là
        try:
            return [(await jm.exec_shell(job.id, c, timeout=15))["stdout"].splitlines() for c in commands]
        finally:
            await jm.cancel(job.id)
            await jm.shutdown()
    return asyncio.run(go())


@pytest.mark.parametrize("use_pty", [False, True], ids=["tube", "terminal"])
@pytest.mark.parametrize("name", SHELLS)
def test_seule_la_sortie_de_la_commande_revient(isolated_home, name, use_pty):
    """« # OK:root » au lieu de « OK:root » : le test d'un mot de passe ratait toujours le premier compte."""
    if not shutil.which(name):
        pytest.skip(f"{name} absent")
    short, long, prompt_like, empty = run(SHELLS[name], use_pty, "echo OK:root; echo OK:bob", LONG,
                                          "echo '> cité'; echo '# titre'", "true")
    assert short == ["OK:root", "OK:bob"]
    assert long == ["OK:un", "OK:deux"]
    assert prompt_like == ["> cité", "# titre"] and empty == []


def test_une_sortie_qui_finit_par_le_nom_de_la_commande_est_gardee(isolated_home):
    assert run(["sh", "-i"], False, "echo 'pas de echo'; echo ps")[0] == ["pas de echo", "ps"]


def _windows_cmd_code():
    """Faux cmd.exe/PowerShell : comprend echo (une commande par ligne), pas printf."""
    return (
        "import sys\n"
        "for line in sys.stdin:\n"
        "    for part in line.strip().split('; '):\n"
        "        if part.startswith('echo '):\n"
        "            print(part[5:])\n"
        "        elif part.startswith('printf'):\n"
        "            print(\"'printf' n'est pas reconnu\", file=sys.stderr)\n"
        "    sys.stdout.flush()\n"
    )


def test_un_shell_windows_n_a_pas_besoin_de_printf(isolated_home):
    """evil-winrm et impacket pilotent cmd.exe ou PowerShell : ni l'un ni l'autre ne connaît printf."""
    async def go():
        ws = Workspace("winbox")
        ws.create("10.10.10.3")
        jm = JobManager()
        tool = Tool(id="evil-winrm", name="WinRM", phase="access", cmd="python3")
        job = await jm.start(ws, tool, [sys.executable, "-u", "-c", _windows_cmd_code()], jm.new_out_base(ws, tool))
        await asyncio.sleep(0.3)
        try:
            return await jm.exec_shell(job.id, "echo whoami-ok", timeout=10)
        finally:
            await jm.cancel(job.id)
            await jm.shutdown()
    res = asyncio.run(go())
    assert res["ok"] and res["stdout"] == "whoami-ok"


def test_un_shell_windows_recu_par_un_simple_listener_marche_aussi(isolated_home):
    """nc.exe vers une cible Windows : le job est un « listener » comme pour Linux, seul l'appelant sait
    que la cible est Windows (étiquette posée dans l'interface). Il peut le dire à exec_shell."""
    async def go():
        ws = Workspace("winlistener")
        ws.create("10.10.10.4")
        jm = JobManager()
        tool = Tool(id="listener", name="nc", phase="access", cmd="python3")
        job = await jm.start(ws, tool, [sys.executable, "-u", "-c", _windows_cmd_code()], jm.new_out_base(ws, tool))
        await asyncio.sleep(0.3)
        try:
            return await jm.exec_shell(job.id, "echo whoami-ok", timeout=10, windows=True)
        finally:
            await jm.cancel(job.id)
            await jm.shutdown()
    res = asyncio.run(go())
    assert res["ok"] and res["stdout"] == "whoami-ok"
