"""Sauvegardes de session."""
from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from chocoscan import sessions
from chocoscan.routes.context import Context


class SaveBody(BaseModel):
    label: str = ""


class RestoreBody(BaseModel):
    into: str = ""                        # vide : remplace la cible ; sinon nouvelle cible (copie)


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

    # ── Sauvegardes de session ────────────────────────────────────────────────
    def busy(name: str) -> bool:
        return (jobs.busy(name)
                or any(r.workspace == name and r.status == "running" for r in ctx.runner.runs.values()))

    def session_error(e: Exception):
        if isinstance(e, KeyError):
            raise HTTPException(404, "Sauvegarde introuvable")
        if isinstance(e, FileExistsError):
            raise HTTPException(409, str(e))
        if isinstance(e, FileNotFoundError):
            raise HTTPException(404, "Workspace introuvable")
        if isinstance(e, ValueError):
            raise HTTPException(400, str(e))
        raise e

    @app.get("/api/sauvegardes", dependencies=[api])
    def all_saves():
        """Historique de toutes les sauvegardes, même d'une cible supprimée depuis."""
        return sessions.list_all()

    @app.get("/api/workspaces/{name}/sauvegardes", dependencies=[api])
    def list_saves(name: str):
        try:
            return sessions.list_saves(name)
        except ValueError as e:
            session_error(e)

    @app.post("/api/workspaces/{name}/sauvegardes", dependencies=[api], status_code=201)
    def save_session(name: str, body: SaveBody):
        try:
            return sessions.save(ws_or_404(name), body.label)
        except (ValueError, FileNotFoundError) as e:
            session_error(e)

    @app.patch("/api/workspaces/{name}/sauvegardes/{save_id}", dependencies=[api])
    def rename_save(name: str, save_id: str, body: SaveBody):
        try:
            return sessions.rename(name, save_id, body.label)
        except (KeyError, ValueError) as e:
            session_error(e)

    @app.delete("/api/workspaces/{name}/sauvegardes/{save_id}", dependencies=[api])
    def delete_save(name: str, save_id: str):
        try:
            sessions.delete(name, save_id)
        except (KeyError, ValueError) as e:
            session_error(e)
        return {"ok": True}

    @app.get("/api/workspaces/{name}/sauvegardes/{save_id}.zip", dependencies=[api])
    def download_save(name: str, save_id: str):
        try:
            path = sessions.archive_path(name, save_id)
        except (KeyError, ValueError) as e:
            session_error(e)
        return FileResponse(path, media_type="application/zip", filename=f"chocoscan-{name}-{save_id}.zip")

    @app.post("/api/workspaces/{name}/sauvegardes/{save_id}/restaurer", dependencies=[api])
    def restore_save(name: str, save_id: str, body: RestoreBody):
        if not body.into and busy(name):
            raise HTTPException(409, "Des jobs ou un playbook tournent sur cette cible : arrête-les avant de "
                                     "restaurer, ou restaure dans une nouvelle cible.")
        try:
            res = sessions.restore(name, save_id, body.into.strip())
        except (KeyError, ValueError, FileExistsError) as e:
            session_error(e)
        dest = res.get("name", name)
        for jid in [k for k, j in list(jobs.jobs.items()) if j.workspace == dest and j.status != "running"]:
            jobs.jobs.pop(jid, None)
        return res

    @app.post("/api/sauvegardes/import", dependencies=[api], status_code=201)
    async def import_save(request: Request, name: str = ""):
        """Corps : le .zip exporté depuis une autre machine (application/zip)."""
        import tempfile
        fd, tmp_name = tempfile.mkstemp(suffix=".zip")
        tmp = Path(tmp_name)
        try:
            size = 0
            with open(fd, "wb") as f:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > sessions.MAX_IMPORT:
                        raise HTTPException(413, "Archive trop lourde (1 Gio maximum)")
                    f.write(chunk)
            if not size:
                raise HTTPException(400, "Aucun fichier reçu")
            try:
                return await asyncio.to_thread(sessions.import_archive, tmp, name.strip())
            except (ValueError, FileExistsError) as e:
                session_error(e)
        finally:
            tmp.unlink(missing_ok=True)
