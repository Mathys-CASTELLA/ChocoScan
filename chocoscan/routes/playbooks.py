"""Playbooks, recon planifiée et pilote automatique."""
from __future__ import annotations

import asyncio
import shutil
import time

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse

from chocoscan import autopilot, cloud, dashboard, fuzzext, hostsfile, osint, pivot as pivot_mod, wordlists
from chocoscan.jobs import job_env
from chocoscan.playbooks import PlaybookRunner
from chocoscan.registry import build_argv, load_registry
from chocoscan.report import autopilot_report
from chocoscan.routes.context import Context
from chocoscan.routes.jobs import RunRequest
from chocoscan.workspace import check_scope, Workspace

SCHEDULER_EVERY = 15 * 60          # vérification de la recon planifiée, en secondes


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

    # ── Playbooks ─────────────────────────────────────────────────────────────
    async def launch(ws: Workspace, tool, overrides: dict[str, str], options: list[str] | None = None):
        """Lance un outil pour un playbook (mêmes contrôles de scope qu'un clic)."""
        values = ctx.resolve_values(ws, RunRequest(tool=tool.id, values=wordlists.resolve_defaults(overrides)))
        out_base = jobs.new_out_base(ws, tool)
        ctx.set_out(values, out_base)
        st = ws.load()
        check_scope({k: values.get(k, "") for k in tool.variables}, st.scope, st.exclude)
        if tool.phase == "cloud" or tool.access:
            cloud.check_values(tool, values, st, st.mode)
        if tool.phase == "osint" or tool.nobounty or "mail_to" in tool.variables:
            osint.check_values(tool, values, st, st.mode)
        if not tool.via_wsl:
            wordlists.check_or_refuse({k: values.get(k, "") for k in tool.variables})
        options = fuzzext.auto_options(tool, st, values.get("url", ""), options)
        argv = build_argv(tool, values, options, st.mode, st.header, st.rate_limit)
        if pivot_mod.should_route(tool.id, tool.phase):
            pv = ctx.pivot_view(ws)
            if pv["route_tools"]:
                argv, _notes = pivot_mod.through_tunnel(
                    ws, argv, pv["socks"], kind=pv["kind"], which=shutil.which)
        return await jobs.start(ws, tool, argv, out_base, extra_env=job_env(ws, tool))

    runner = PlaybookRunner(jobs, launch, ctx.rate_turn)
    app.state.runner = runner

    def started(ws: Workspace, run_) -> dict:
        """Le playbook tout juste lancé. Une machine interne sans tunnel ne répondra pas : dit dès le début."""
        if note := pivot_mod.direct_note(ctx.pivot_view(ws)):
            run_.log.append(f"⚠ {note}")
        return run_.to_dict()

    # ── Recon planifiée (bug bounty) : tant que ChocoScan tourne ──────────────
    def scheduled_recons() -> list[str]:
        """Relance la Recon bug bounty des workspaces dont la dernière recon a trop vieilli."""
        reg = load_registry()
        pb = reg.playbooks.get("recon-bugbounty")
        started = []
        for n in Workspace.list_all() if pb else []:
            try:
                ws = Workspace(n)
                st = ws.load()
            except Exception:                           # noqa: BLE001
                continue
            if st.mode != "bounty" or not st.recon_every_days:
                continue
            last = dashboard.last_run(jobs.list_jobs(ws), dashboard.RECON_TOOLS)
            if last and time.time() - last < st.recon_every_days * 86400:
                continue
            try:
                runner.start(ws, pb, reg.tools)
                started.append(n)
            except RuntimeError:
                continue                                # un playbook tourne déjà : au prochain tour
        return started
    app.state.scheduled_recons = scheduled_recons

    async def recon_scheduler():
        await asyncio.sleep(60)
        while True:
            try:
                scheduled_recons()
            except Exception:                           # noqa: BLE001
                pass
            await asyncio.sleep(SCHEDULER_EVERY)

    @app.post("/api/workspaces/{name}/playbooks/{pb_id}", dependencies=[api])
    async def start_playbook(name: str, pb_id: str, cred_id: str = ""):
        """`cred_id` : ne tester que cet identifiant (bouton « Tester partout »)."""
        ws = ws_or_404(name)
        if cred_id and not any(c.id == cred_id for c in ws.load().creds):
            raise HTTPException(404, "Identifiant introuvable")
        reg = load_registry()
        if pb_id not in reg.playbooks:
            raise HTTPException(404, "Playbook inconnu")
        try:
            return started(ws, runner.start(ws, reg.playbooks[pb_id], reg.tools, cred_id))
        except RuntimeError as e:
            raise HTTPException(409, str(e))

    # ── Pilote automatique ───────────────────────────────────────────────────
    async def wait_cves(ws: Workspace) -> None:
        task = ctx.lookups.get(ws.name)
        if task is not None and not task.done():
            await asyncio.shield(task)      # un délai dépassé n'annule pas la recherche

    def build_report(ws: Workspace, run_) -> str:
        st = ws.load()
        job_list = jobs.list_jobs(ws)
        dash = dashboard.build(st, job_list, runner.list(ws.name), load_registry())
        return autopilot_report(st, run_, job_list, dash, hostsfile.check(st) if st.hostnames else None,
                                jobs_dir=ws.jobs_dir)

    @app.post("/api/workspaces/{name}/autopilot", dependencies=[api])
    async def start_autopilot(name: str):
        ws = ws_or_404(name)
        if ws.load().mode != "ctf":
            raise HTTPException(400, "Le pilote automatique ne tourne qu'en mode CTF : en mode réel ou bug bounty, "
                                     "choisis toi-même ce que tu lances.")
        reg = load_registry()
        run_ = autopilot.new_run(ws)
        try:
            return started(ws, runner.start_task(ws, run_, lambda r: autopilot.run(
                runner, ws, reg, r, wait_cves, build_report)))
        except RuntimeError as e:
            raise HTTPException(409, str(e))

    @app.get("/api/workspaces/{name}/rapports", dependencies=[api])
    def list_reports(name: str):
        d = autopilot.report_dir(ws_or_404(name))
        return sorted((p.name for p in d.glob("pilote-*.md")), reverse=True) if d.is_dir() else []

    @app.get("/api/workspaces/{name}/rapports/{filename}", dependencies=[api], response_class=PlainTextResponse)
    def read_report(name: str, filename: str):
        try:
            return autopilot.read_report(ws_or_404(name), filename)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except FileNotFoundError:
            raise HTTPException(404, "Rapport introuvable")

    @app.get("/api/workspaces/{name}/playbooks", dependencies=[api])
    def list_runs(name: str):
        ws_or_404(name)
        return runner.list(name)

    @app.delete("/api/playbooks/runs/{run_id}", dependencies=[api])
    async def cancel_run(run_id: str):
        await runner.cancel(run_id)
        return {"ok": True}

    # Utilisé par d'autres fichiers de routes
    ctx.launch = launch
    ctx.recon_scheduler = recon_scheduler
    ctx.runner = runner
