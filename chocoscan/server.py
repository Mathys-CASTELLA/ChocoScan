"""
Serveur web de ChocoScan : API REST + WebSocket + page unique.

Sécurité : ce serveur lance des commandes sur ta machine. Il écoute donc sur
127.0.0.1 par défaut et exige un jeton aléatoire (affiché au lancement), pour
qu'aucun autre site ouvert dans ton navigateur ne puisse l'utiliser.
"""

from __future__ import annotations

import asyncio
import mimetypes
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.routing import APIRoute
from fastapi.staticfiles import StaticFiles

from chocoscan import __version__, routes
from chocoscan import remote as remote_mod
from chocoscan.jobs import JobManager
from chocoscan.registry import load_registry
from chocoscan.remote import RemoteFollower
from chocoscan.routes.context import Context
from chocoscan.workspace import DISK_FULL, Workspace, disk_full, private_home

STATIC = Path(__file__).with_name("static")
# Le navigateur garde les fichiers mais demande s'ils ont changé (réponse 304, vide) : sans cela il
# peut garder un ancien script après une mise à jour de ChocoScan.
REVALIDATE = {"Cache-Control": "no-cache"}
# La page n'exécute que les scripts de /static, et ne s'affiche dans aucune autre. « style » : h() pose des styles
# sur les éléments. « ws: » : les anciens Safari ne comprennent pas le WebSocket dans « 'self' » (Suivre ailleurs).
PAGE_HEADERS = {**REVALIDATE, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "; ".join((
                    "default-src 'self'", "script-src 'self'", "style-src 'self' 'unsafe-inline'",
                    "img-src 'self' data: blob:", "connect-src 'self' ws: wss:", "object-src 'none'",
                    "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'"))}
# Windows et Python < 3.13 ne connaissent pas ce type : les images partiraient en « octet-stream »
mimetypes.add_type("image/webp", ".webp")


def _whole(value):
    """La même valeur, un demi-caractère remplacé par « � »."""
    if isinstance(value, str):
        return value.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    if isinstance(value, list):
        return [_whole(v) for v in value]
    if isinstance(value, dict):
        return {_whole(k): _whole(v) for k, v in value.items()}
    return value


class CleanRequest(Request):
    """Un emoji coupé en deux par l'interface (`slice`) ne s'écrit dans aucun fichier : il donnerait une erreur 500."""

    async def json(self):
        fresh = not hasattr(self, "_json")
        data = await super().json()
        if fresh and b"\\ud" in (await self.body()).lower():       # JSON.stringify n'écrit ainsi que ces demi-caractères
            data = self._json = _whole(data)
        return data


class CleanRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def clean(request: Request):
            try:
                return await handler(CleanRequest(request.scope, request.receive))
            except OSError as exc:
                if not disk_full(exc):
                    raise
                raise HTTPException(507, DISK_FULL) from exc
        return clean


class Static(StaticFiles):
    def file_response(self, *args, **kwargs):
        response = super().file_response(*args, **kwargs)
        response.headers.update(REVALIDATE)
        return response


def create_app(token: str | None = None, *, host: str = "127.0.0.1", port: int = 8000) -> FastAPI:
    token = token or secrets.token_urlsafe(24)
    private_home()
    jobs = JobManager()
    remote = RemoteFollower(main_host=host, main_port=port, main_token=token)
    load_registry()  # échoue au démarrage si tools.yaml est cassé

    @asynccontextmanager
    async def lifespan(app):
        sched = asyncio.create_task(ctx.recon_scheduler())
        yield
        sched.cancel()
        await remote.stop()
        for run in list(app.state.runner.runs.values()):
            await app.state.runner.cancel(run.id)
        await jobs.shutdown()

    app = FastAPI(title="ChocoScan", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.router.route_class = CleanRoute
    app.state.token = token
    app.state.jobs = jobs
    app.state.remote = remote

    def auth(request: Request, x_token: str = Header(default="")):
        if remote_mod.same_token(x_token, token):
            return
        if remote.is_remote_token(x_token):
            if remote.read_only and request.method not in ("GET", "HEAD", "OPTIONS"):
                raise HTTPException(
                    403,
                    "Accès distant en lecture seule : active le contrôle complet sur le PC pour lancer des actions.",
                )
            return
        raise HTTPException(401, "Jeton invalide : ouvre l'URL affichée au lancement")

    def local_only(x_token: str = Header(default="")):
        if not remote_mod.same_token(x_token, token):
            if remote.is_remote_token(x_token):
                raise HTTPException(403, "Le partage réseau ne peut être piloté que depuis la machine hôte.")
            raise HTTPException(401, "Jeton invalide : ouvre l'URL affichée au lancement")

    def ws_or_404(name: str) -> Workspace:
        try:
            ws = Workspace(name)
        except ValueError as e:
            raise HTTPException(400, str(e))
        if not ws.exists():
            raise HTTPException(404, "Workspace introuvable")
        return ws

    ctx = Context(token, jobs, remote)
    ctx.api, ctx.local_only, ctx.ws_or_404 = Depends(auth), local_only, ws_or_404
    for module in routes.ALL:
        module.register(app, ctx)

    # ── Page unique ───────────────────────────────────────────────────────────
    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html", headers=PAGE_HEADERS)

    app.mount("/static", Static(directory=STATIC), name="static")
    return app
