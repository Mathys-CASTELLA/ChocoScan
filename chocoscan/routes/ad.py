"""Active Directory : tickets Kerberos et horloge."""
from __future__ import annotations

from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel

from chocoscan import kerberos, kerberos_clock
from chocoscan.routes.context import Context


class KerberosActiveBody(BaseModel):
    file: str = ""


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404 = ctx.api, ctx.ws_or_404

    # ── Active Directory : gestion des tickets Kerberos (.ccache) ─────────────
    @app.get("/api/workspaces/{name}/kerberos", dependencies=[api])
    def kerberos_list(name: str):
        return kerberos.view(ws_or_404(name))

    @app.post("/api/workspaces/{name}/kerberos/upload", dependencies=[api], status_code=201)
    async def kerberos_upload(name: str, request: Request, filename: str = Query(...)):
        ws = ws_or_404(name)
        buf = bytearray()
        async for chunk in request.stream():
            buf.extend(chunk)
            if len(buf) > kerberos.MAX_CCACHE:
                raise HTTPException(413, "Ticket trop lourd (5 Mo max)")
        try:
            p = kerberos.save_ticket(ws, filename, bytes(buf))
        except ValueError as e:
            raise HTTPException(400, str(e))
        return {"name": p.name, "view": kerberos.view(ws)}

    @app.post("/api/workspaces/{name}/kerberos/active", dependencies=[api])
    def kerberos_set_active(name: str, body: KerberosActiveBody):
        ws = ws_or_404(name)
        try:
            return kerberos.set_active(ws, body.file)
        except ValueError as e:
            raise HTTPException(404, str(e))

    @app.delete("/api/workspaces/{name}/kerberos/file", dependencies=[api])
    def kerberos_delete(name: str, file: str):
        ws = ws_or_404(name)
        try:
            return kerberos.delete_ticket(ws, file)
        except ValueError as e:
            raise HTTPException(404, str(e))

    # ── Active Directory : écart d'horloge avec le DC (chocoscan clock-check) ────
    @app.get("/api/workspaces/{name}/clockskew", dependencies=[api])
    def clockskew_view(name: str):
        ws = ws_or_404(name)
        meta = kerberos_clock.load(ws)
        return {**meta, "ok": abs(meta["offset"]) <= kerberos_clock.MAX_SKEW_OK,
                "corrected": bool(kerberos_clock.faketime_env(ws)),
                "faketime_installed": bool(kerberos_clock.libfaketime_path())}

    @app.delete("/api/workspaces/{name}/clockskew", dependencies=[api])
    def clockskew_clear(name: str):
        return kerberos_clock.clear(ws_or_404(name))
