"""Shells reçus : plusieurs sessions en parallèle."""
from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from chocoscan import shells as shells_mod
from chocoscan.routes.context import Context


class ShellSelect(BaseModel):
    job: str = ""                         # session de shell à rendre active (vide = aucune)


class ShellName(BaseModel):
    job: str
    name: str = ""                        # vide : retour au nom automatique (« shell 2 »)


class ShellOs(BaseModel):
    job: str
    os: str = "linux"                     # linux | windows : décide des commandes proposées


class ShellExec(BaseModel):
    cmd: str
    timeout: float = 15.0


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

    # ── Shells reçus : plusieurs sessions en parallèle ────────────────────────
    @app.get("/api/workspaces/{name}/shells", dependencies=[api])
    def shells_list(name: str):
        """Sessions de shell du workspace (vivantes d'abord) et session active."""
        ws = ws_or_404(name)
        return shells_mod.sessions(ws, jobs.list_jobs(ws))

    @app.post("/api/workspaces/{name}/shells/active", dependencies=[api])
    def shells_select(name: str, body: ShellSelect):
        """Bascule sur une autre session : c'est elle que visent les boutons « Lancer »."""
        ws = ws_or_404(name)
        try:
            return shells_mod.set_active(ws, jobs.list_jobs(ws), body.job)
        except ValueError as e:
            raise HTTPException(404, str(e))

    @app.post("/api/workspaces/{name}/shells/name", dependencies=[api])
    def shells_rename(name: str, body: ShellName):
        """Nomme une session (« conteneur web », « DC01 ») pour s'y retrouver."""
        ws = ws_or_404(name)
        try:
            return shells_mod.rename(ws, jobs.list_jobs(ws), body.job, body.name)
        except ValueError as e:
            raise HTTPException(404, str(e))

    @app.post("/api/workspaces/{name}/shells/os", dependencies=[api])
    def shells_os(name: str, body: ShellOs):
        """Étiquette l'OS d'une session (commandes Linux ou Windows dans la console)."""
        ws = ws_or_404(name)
        try:
            return shells_mod.set_os(ws, jobs.list_jobs(ws), body.job, body.os)
        except ValueError as e:
            raise HTTPException(404, str(e))

    @app.post("/api/workspaces/{name}/shells/{job_id}/exec", dependencies=[api])
    async def shells_exec(name: str, job_id: str, body: ShellExec):
        """Exécute une commande sur un job de shell actif et renvoie sa sortie isolée entre marqueurs."""
        ws = ws_or_404(name)
        job = jobs.jobs.get(job_id)
        if job is None or job.workspace != name:
            raise HTTPException(404, "Session de shell introuvable ou arrêtée")
        # L'étiquette posée dans l'interface (y compris un listener nc.exe vers une cible Windows) prime sur
        # le type d'outil : cmd.exe/PowerShell n'ont pas printf, utilisé sinon pour une sortie plus fiable.
        sess = next((s for s in shells_mod.sessions(ws, jobs.list_jobs(ws))["sessions"] if s["id"] == job_id), None)
        windows = str(sess["os"]).startswith("win") if sess else None
        try:
            res = await jobs.exec_shell(job_id, body.cmd, timeout=body.timeout, windows=windows)
        except KeyError as e:
            raise HTTPException(409, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))
        shells_mod.record_command(ws, job_id, body.cmd, res)
        return res

    @app.get("/api/workspaces/{name}/shells/{job_id}/history", dependencies=[api])
    def shells_history(name: str, job_id: str):
        """Historique des commandes exécutées sur une session de shell + aides d'upgrade TTY."""
        ws = ws_or_404(name)
        view = shells_mod.sessions(ws, jobs.list_jobs(ws))
        sess = next((s for s in view["sessions"] if s["id"] == job_id), None)
        os_name = sess["os"] if sess else "linux"
        return {"history": shells_mod.get_history(ws, job_id),
                "upgrade": shells_mod.upgrade_commands(os_name)}
