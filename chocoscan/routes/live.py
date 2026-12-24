"""Liaison avec le navigateur : temps réel, suivi à distance, erreurs JavaScript."""
from __future__ import annotations

import asyncio

from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from pydantic import BaseModel

from chocoscan import clienterrors, remote as remote_mod
from chocoscan.routes.context import Context


class ClientError(BaseModel):
    kind: str = "error"
    message: str = ""
    source: str = ""
    line: int | None = None
    col: int | None = None
    stack: str = ""
    page: str = ""


class RemoteStartBody(BaseModel):
    read_only: bool = False
    port: int | None = None


def register(app: FastAPI, ctx: Context) -> None:
    api, jobs, remote, token, local_only = ctx.api, ctx.jobs, ctx.remote, ctx.token, ctx.local_only

    # ── Erreurs JavaScript de l'interface ─────────────────────────────────────
    @app.post("/api/client-errors", dependencies=[api])
    def client_error(body: ClientError):
        """Erreur JS non rattrapée : affichée dans le terminal, gardée dans ~/.chocoscan/logs/interface.log."""
        return {"recorded": clienterrors.record(body.model_dump()) is not None}

    @app.get("/api/client-errors", dependencies=[api])
    def client_errors():
        return {"errors": clienterrors.recent(), "log": str(clienterrors.log_path())}

    # ── Suivi depuis un autre appareil (réseau local) ─────────────────────────
    @app.get("/api/remote", dependencies=[api])
    def remote_status(ws: str = "", x_token: str = Header(default="")):
        return {**remote.status(ctx.ws_or_404(ws).name if ws else ""), "is_remote_client": remote.is_remote_token(x_token)}

    @app.post("/api/remote/start", dependencies=[Depends(local_only)])
    async def remote_start(body: RemoteStartBody):
        if body.port is not None and not (1024 <= body.port <= 65535):
            raise HTTPException(400, "Port invalide (choisis entre 1024 et 65535)")
        try:
            st = await remote.start(app, port=body.port, read_only=body.read_only)
        except RuntimeError as e:
            raise HTTPException(400, str(e))
        return {**st, "is_remote_client": False}

    @app.post("/api/remote/stop", dependencies=[Depends(local_only)])
    async def remote_stop():
        return {**await remote.stop(), "is_remote_client": False}

    @app.get("/api/remote/share", dependencies=[api])
    def remote_share(origin: str, ws: str = "", x_token: str = Header(default="")):
        """QR code vers une adresse donnée. Le jeton est celui de l'accès réseau : jamais celui de la session locale."""
        shared = x_token if remote.is_remote_token(x_token) else remote.shared_token()
        if not shared:
            raise HTTPException(409, "Active d'abord le suivi sur un autre appareil")
        try:
            return remote_mod.share(origin, shared, ctx.ws_or_404(ws).name if ws else "")
        except ValueError as e:
            raise HTTPException(400, str(e))

    # ── Temps réel ────────────────────────────────────────────────────────────
    @app.websocket("/ws")
    async def stream(websocket: WebSocket, t: str = Query(default="")):
        is_local = remote_mod.same_token(t, token)
        is_remote = not is_local and remote.is_remote_token(t)
        if not (is_local or is_remote):
            await websocket.close(code=4401)
            return
        await websocket.accept()
        q = jobs.subscribe()

        async def sender():
            try:
                while True:
                    await websocket.send_json(await q.get())
            except (WebSocketDisconnect, RuntimeError, ConnectionError):
                pass

        send_task = asyncio.create_task(sender())
        try:
            while True:
                try:
                    msg = await websocket.receive_json()
                except (ValueError, KeyError):          # message illisible ou binaire : on l'ignore sans couper
                    continue
                if not isinstance(msg, dict):
                    continue
                if is_remote and remote.read_only:
                    continue
                mtype = msg.get("type")
                if mtype == "stdin":
                    try:
                        await jobs.write(str(msg["job"]), str(msg.get("data", "")))
                    except (KeyError, BrokenPipeError, ConnectionResetError):
                        pass
                elif mtype == "resize":
                    try:
                        jobs.resize(str(msg["job"]), int(msg.get("rows", 36)), int(msg.get("cols", 120)))
                    except (KeyError, TypeError, ValueError):
                        pass
        except WebSocketDisconnect:
            pass
        finally:
            send_task.cancel()
            jobs.unsubscribe(q)
