"""
Serveur web de ChocoScan : API REST + WebSocket + page unique.

Sécurité : ce serveur lance des commandes sur ta machine. Il écoute donc sur
127.0.0.1 par défaut et exige un jeton aléatoire (affiché au lancement), pour
qu'aucun autre site ouvert dans ton navigateur ne puisse l'utiliser.
"""

from __future__ import annotations

import asyncio
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from chocoscan import __version__
from chocoscan.jobs import JobManager
from chocoscan.parsers.nmap import service_url, is_http
from chocoscan.registry import build_argv, load_registry
from chocoscan.report import to_markdown
from chocoscan.revshells import build_shells, detect_lhost
from chocoscan.workspace import Workspace, check_scope, validate_host

STATIC = Path(__file__).with_name("static")


class NewWorkspace(BaseModel):
    name: str
    target: str
    domain: str = ""
    scope: list[str] = []


class WorkspacePatch(BaseModel):
    notes: str | None = None
    domain: str | None = None
    scope: list[str] | None = None
    lhost: str | None = None


class RunRequest(BaseModel):
    tool: str
    values: dict[str, str] = {}
    preview: bool = False


def create_app(token: str | None = None) -> FastAPI:
    token = token or secrets.token_urlsafe(24)
    registry = load_registry()
    jobs = JobManager()

    @asynccontextmanager
    async def lifespan(app):
        yield
        await jobs.shutdown()

    app = FastAPI(title="ChocoScan", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.token = token
    app.state.jobs = jobs

    def auth(x_token: str = Header(default="")):
        if not secrets.compare_digest(x_token, token):
            raise HTTPException(401, "Jeton invalide : ouvre l'URL affichée au lancement")

    def ws_or_404(name: str) -> Workspace:
        try:
            ws = Workspace(name)
        except ValueError as e:
            raise HTTPException(400, str(e))
        if not ws.exists():
            raise HTTPException(404, "Workspace introuvable")
        return ws

    api = Depends(auth)

    # ── Outils ────────────────────────────────────────────────────────────────
    @app.get("/api/tools", dependencies=[api])
    def tools():
        return {**registry.to_dict(), "lhost": detect_lhost()}

    # ── Workspaces ────────────────────────────────────────────────────────────
    @app.get("/api/workspaces", dependencies=[api])
    def list_ws():
        return Workspace.list_all()

    @app.post("/api/workspaces", dependencies=[api], status_code=201)
    def create_ws(body: NewWorkspace):
        try:
            ws = Workspace(body.name)
            if ws.exists():
                raise HTTPException(409, "Ce workspace existe déjà")
            return ws.create(body.target, body.domain, body.scope)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.get("/api/workspaces/{name}", dependencies=[api])
    def get_ws(name: str):
        return ws_or_404(name).load()

    @app.patch("/api/workspaces/{name}", dependencies=[api])
    def patch_ws(name: str, body: WorkspacePatch):
        ws = ws_or_404(name)
        try:
            domain = validate_host(body.domain) if body.domain else body.domain
            scope = [validate_host(s) for s in body.scope] if body.scope is not None else None
        except ValueError as e:
            raise HTTPException(400, str(e))

        def apply(st):
            if body.notes is not None:
                st.notes = body.notes
            if scope is not None:
                st.scope = scope or [st.target]
            if domain is not None:
                st.domain = domain
                if domain and domain not in st.scope:
                    st.scope.append(domain)
                # Les URLs suivent le domaine (http://box.htb plutôt que l'IP)
                if domain:
                    st.urls = list(dict.fromkeys(
                        [service_url(s, domain) for s in st.services if is_http(s)] + st.urls))
            if body.lhost is not None:
                st.lhost = body.lhost
        return ws.update(apply)

    # ── Jobs ──────────────────────────────────────────────────────────────────
    def resolve_values(ws: Workspace, req: RunRequest) -> dict[str, str]:
        st = ws.load()
        ctx = {**registry.defaults, "target": st.target, "domain": st.domain,
               "lhost": st.lhost or detect_lhost(),
               "url": st.urls[0] if st.urls else f"http://{st.domain or st.target}"}
        ctx.update({k: v for k, v in req.values.items() if v is not None})
        return ctx

    @app.post("/api/workspaces/{name}/jobs", dependencies=[api])
    async def run(name: str, req: RunRequest):
        ws = ws_or_404(name)
        try:
            tool = registry.get(req.tool)
        except KeyError as e:
            raise HTTPException(404, str(e))
        values = resolve_values(ws, req)
        out_base = jobs.new_out_base(ws, tool)
        values["out"] = "<job>" if req.preview else str(out_base)
        try:
            check_scope({k: values.get(k, "") for k in tool.variables}, ws.load().scope)
            argv = build_argv(tool, values)
        except PermissionError as e:
            raise HTTPException(403, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))
        if req.preview:
            import shlex
            return {"command": shlex.join(argv), "installed": tool.installed}
        if not tool.installed:
            raise HTTPException(400, f"{tool.needs} n'est pas installé")
        try:
            job = await jobs.start(ws, tool, argv, out_base)
        except RuntimeError as e:
            raise HTTPException(400, str(e))
        return job.to_dict()

    @app.post("/api/workspaces/{name}/exploits/auto", dependencies=[api])
    async def searchsploit_all(name: str):
        """Lance searchsploit sur chaque produit + version détecté."""
        ws = ws_or_404(name)
        tool = registry.get("searchsploit")
        if not tool.installed:
            raise HTTPException(400, "searchsploit n'est pas installé")
        queries = []
        for s in ws.load().services:
            q = " ".join(x for x in (s.product, s.version.split()[0] if s.version else "") if x)
            if q and q not in queries:
                queries.append(q)
        started = []
        for q in queries:
            base = jobs.new_out_base(ws, tool)
            argv = build_argv(tool, {"query": q, "out": str(base)})
            started.append((await jobs.start(ws, tool, argv, base)).to_dict())
        return started

    @app.get("/api/workspaces/{name}/jobs", dependencies=[api])
    def list_jobs(name: str):
        return jobs.list_jobs(ws_or_404(name))

    @app.get("/api/workspaces/{name}/jobs/{job_id}/log", dependencies=[api],
             response_class=PlainTextResponse)
    def job_log(name: str, job_id: str):
        try:
            return jobs.read_log(ws_or_404(name), job_id)
        except KeyError:
            raise HTTPException(404, "Log introuvable")

    @app.delete("/api/workspaces/{name}/jobs/{job_id}", dependencies=[api])
    async def cancel_job(name: str, job_id: str):
        await jobs.cancel(job_id)
        return {"ok": True}

    # ── Divers ────────────────────────────────────────────────────────────────
    @app.get("/api/revshells", dependencies=[api])
    def revshells(lhost: str, lport: int = 4444):
        try:
            return build_shells(lhost, lport)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.get("/api/workspaces/{name}/report.md", dependencies=[api],
             response_class=PlainTextResponse)
    def report(name: str):
        ws = ws_or_404(name)
        return to_markdown(ws.load(), jobs.list_jobs(ws))

    # ── Temps réel ────────────────────────────────────────────────────────────
    @app.websocket("/ws")
    async def stream(websocket: WebSocket, t: str = Query(default="")):
        if not secrets.compare_digest(t, token):
            await websocket.close(code=4401)
            return
        await websocket.accept()
        q = jobs.subscribe()

        async def sender():
            while True:
                await websocket.send_json(await q.get())

        send_task = asyncio.create_task(sender())
        try:
            while True:
                msg = await websocket.receive_json()
                if msg.get("type") == "stdin":
                    try:
                        await jobs.write(msg["job"], msg.get("data", ""))
                    except (KeyError, BrokenPipeError, ConnectionResetError):
                        pass
        except WebSocketDisconnect:
            pass
        finally:
            send_task.cancel()
            jobs.unsubscribe(q)

    # ── Page unique ───────────────────────────────────────────────────────────
    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app
