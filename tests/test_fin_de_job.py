"""Un job n'est annoncé terminé qu'une fois ses résultats rangés, et il se termine toujours, même disque plein."""
import asyncio
import errno
import json
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from chocoscan.jobs import JobManager
from chocoscan.registry import Tool
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

H = {"X-Token": "t"}


def test_termine_veut_dire_que_les_resultats_sont_la(isolated_home, monkeypatch):
    d = isolated_home / "tools.d"
    d.mkdir(parents=True)
    exe = json.dumps(sys.executable)
    (d / "subs.yaml").write_text(json.dumps({"id": "faux-subs", "name": "subs", "phase": "recon", "parser": "subdomains",
                                             "cmd": f"{exe} -c 'print(\"a.ex.com\")' {{target}}"}))
    analyse = JobManager._analyse

    def lente(*args):
        time.sleep(0.5)                        # grosse fiche ou machine chargée : l'analyse prend du temps
        return analyse(*args)
    monkeypatch.setattr(JobManager, "_analyse", lente)

    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "ex.com"})
        r = c.post("/api/workspaces/box/jobs", headers=H, json={"tool": "faux-subs", "values": {}})
        assert r.status_code in (200, 201), r.text
        for _ in range(200):
            job = c.get("/api/workspaces/box/jobs", headers=H).json()[0]
            if job["status"] != "running":
                break
            time.sleep(0.05)
        assert job["status"] == "done"
        assert job["parsed"] == "1 sous-domaine(s), 1 nouveau(x)"
        assert c.get("/api/workspaces/box", headers=H).json()["subdomains"] == ["a.ex.com"]


class Disque:
    """Un disque qu'on remplit quand on veut : dès lors plus rien ne s'y écrit, ni log ni fiche."""

    def __init__(self, monkeypatch):
        self.plein = False
        ouvrir, disque = Path.open, self

        class Fichier:
            def __init__(self, vrai):
                self.vrai = vrai

            def write(self, data):
                if disque.plein:
                    raise OSError(errno.ENOSPC, "No space left on device")
                return self.vrai.write(data)

            def __getattr__(self, name):
                return getattr(self.vrai, name)

            def __enter__(self):
                return self

            def __exit__(self, *_):
                self.vrai.close()

        def open_(path, mode="r", *args, **kwargs):
            f = ouvrir(path, mode, *args, **kwargs)
            return Fichier(f) if set(mode) & set("wax") else f
        monkeypatch.setattr(Path, "open", open_)
        # write_text passe par io.open selon la version de Python : même disque
        monkeypatch.setattr(Path, "write_text", lambda path, data, encoding=None, errors=None, newline=None:
                            self._write(path, data.encode(encoding or "utf-8")))

    def _write(self, path, data):
        with path.open("wb") as f:
            return f.write(data)


@pytest.fixture
def disque(monkeypatch):
    return Disque(monkeypatch)


OUTIL = Tool(id="bavard", name="Outil bavard", phase="enum", cmd="python3")
BAVARD = [sys.executable, "-c", "import time\nwhile True: print('x' * 5000, flush=True); time.sleep(0.05)"]


def test_disque_plein_pendant_un_job(disque):
    # Le job restait « en cours » pour toujours, « Arrêter » ne faisait plus rien et l'outil continuait dans le dos
    async def go():
        ws, jm = Workspace("box"), JobManager()
        ws.create("10.10.10.10")
        events = jm.subscribe()
        job = await jm.start(ws, OUTIL, BAVARD, jm.new_out_base(ws, OUTIL))
        proc = jm._procs[job.id]
        while events.empty() or events.get_nowait()["type"] != "output":
            await asyncio.sleep(0.02)
        disque.plein = True
        await asyncio.wait_for(jm.wait(job.id), 15)
        try:
            await asyncio.wait_for(proc.wait(), 5)
        except asyncio.TimeoutError:
            proc.kill()
            pytest.fail("l'outil tourne toujours")
        last = None
        while not events.empty():
            e = events.get_nowait()
            last = e["job"] if e["type"] == "job" else last
        return job, last, jm.active(job)
    job, annonce, actif = asyncio.run(go())
    assert job.status == "failed" and not actif
    assert "Disque plein" in job.parsed
    assert annonce["status"] == "failed" and annonce["ended"]          # l'interface l'apprend tout de suite


def test_disque_plein_avant_un_job_rien_n_est_lance(disque, isolated_home):
    marque = isolated_home / "lance"
    d = isolated_home / "tools.d"
    d.mkdir(parents=True)
    (d / "marque.yaml").write_text(json.dumps({"id": "marque", "name": "marque", "phase": "recon", "cmd":
                                               f"{json.dumps(sys.executable)} -c \"open('{marque.as_posix()}', 'w')\" {{target}}"}))
    with TestClient(create_app("t"), raise_server_exceptions=False) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.10"})
        disque.plein = True
        r = c.post("/api/workspaces/box/jobs", headers=H, json={"tool": "marque", "values": {}})
        assert r.status_code == 507 and "Disque plein" in r.json()["detail"]
        disque.plein = False
        assert c.get("/api/workspaces/box/jobs", headers=H).json() == []
        time.sleep(0.5)
        assert not marque.exists()


def test_outil_absent_ne_laisse_pas_de_job(isolated_home):
    async def go():
        ws, jm = Workspace("box"), JobManager()
        ws.create("10.10.10.10")
        with pytest.raises(RuntimeError, match="n'est pas installé"):
            await jm.start(ws, OUTIL, ["outil-qui-n-existe-pas"], jm.new_out_base(ws, OUTIL))
        return jm.list_jobs(ws), jm.busy("box")
    assert asyncio.run(go()) == ([], False)


HYDRA_OK = "[22][ssh] host: 10.10.10.10   login: bob   password: chocolat"
SAM = "Administrator:500:aad3b435b51404eeaad3b435b51404ee:0123456789abcdef0123456789abcdef:::"


@pytest.mark.parametrize("parser, sortie, resume", [
    ("hydra", HYDRA_OK, "1 identifiant(s) ajouté(s)"),              # « 1 hash(es) » pour un mot de passe en clair
    ("hydra", "0 valid password found", "aucun mot de passe trouvé"),
    ("secretsdump", SAM, "1 hash(es) ajouté(s) aux identifiants"),
    ("secretsdump", "[-] rpc_s_access_denied", "aucun hash trouvé"),
    ("dns", "box.htb. 600 IN NS ns1.box.htb.", "2 nom(s) d'hôte"),   # sans « 0 service(s), 0 URL(s), 0 résultat(s) » devant
    ("ffuf", "rien", "aucun résultat")])
def test_le_resume_dit_ce_que_le_job_a_trouve(parser, sortie, resume):
    async def go():
        ws, jm = Workspace("box"), JobManager()
        ws.create("10.10.10.10")
        outil, fins = Tool(id="o", name="Outil", phase="enum", cmd="python3", parser=parser), []
        for _ in range(2):
            job = await jm.start(ws, outil, [sys.executable, "-c", f"print({sortie!r})"], jm.new_out_base(ws, outil))
            fins.append((await asyncio.wait_for(jm.wait(job.id), 20)).parsed)
        return fins
    premier, second = asyncio.run(go())
    assert resume in premier and not premier.startswith("0 ")
    if "ajouté" in resume:
        assert second == "rien de nouveau dans les identifiants"         # relancé : déjà connu, ce n'est pas un échec


def test_un_playbook_sur_un_disque_plein_le_dit_clairement(monkeypatch):
    async def plein(self, *a, **k):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(JobManager, "start", plein)
    monkeypatch.setattr(Tool, "installed", property(lambda self: True))
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.10"})
        r = c.post("/api/workspaces/box/playbooks/recon-complete", headers=H, json={})
        assert r.status_code in (200, 201), r.text
        for _ in range(200):
            run = c.get("/api/workspaces/box/playbooks", headers=H).json()[0]
            if run["status"] != "running":
                break
            time.sleep(0.05)
    log = "\n".join(run["log"])
    assert "Disque plein" in log and "Errno" not in log


@pytest.mark.skipif(sys.platform == "win32", reason="SIGTERM ne s'ignore pas sous Windows")
def test_fermer_chocoscan_arrete_tous_les_jobs_en_meme_temps():
    """Chaque outil qui traîne prenait trois secondes, l'un après l'autre : on coupait ChocoScan avant, et des scans continuaient."""
    async def go():
        ws, jm = Workspace("box"), JobManager()
        ws.create("10.10.10.10")
        outil = Tool(id="o", name="Outil", phase="enum", cmd="python3")
        sourd = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('prêt', flush=True); time.sleep(60)"
        jobs = [await jm.start(ws, outil, [sys.executable, "-c", sourd], jm.new_out_base(ws, outil)) for _ in range(4)]
        for j in jobs:
            log = ws.jobs_dir / f"{j.id}.log"
            for _ in range(200):
                if log.exists() and "prêt" in log.read_text(encoding="utf-8"):
                    break
                await asyncio.sleep(0.05)
        debut = time.perf_counter()
        await jm.shutdown()
        return time.perf_counter() - debut, [j.status for j in jobs], len(jm._procs)
    duree, statuts, restants = asyncio.run(go())
    assert statuts == ["cancelled"] * 4 and restants == 0
    assert duree < 7
