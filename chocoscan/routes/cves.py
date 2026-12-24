"""CVE : recherche au NVD et vérification."""
from __future__ import annotations

import asyncio
import contextlib
import json
import re
import shutil
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from chocoscan import cves as cves_mod, exploits, journal as journal_mod, pivot as pivot_mod
from chocoscan.cves import load_known, PROBABLE, VERIFY
from chocoscan.parsers.nmap import service_url
from chocoscan.registry import build_argv, PLACEHOLDER, Tool
from chocoscan.routes.context import Context
from chocoscan.workspace import check_scope, Workspace


class VerifyRequest(BaseModel):
    cve: str = ""
    host: str = ""
    port: int = 0
    all: bool = False


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

    # ── CVE ───────────────────────────────────────────────────────────────────
    lookups: dict[str, asyncio.Task] = {}

    async def cve_lookup(ws: Workspace, force: bool = False) -> None:
        """Recherche NVD en tâche de fond. Un scan fini entre-temps a pu trouver d'autres produits :
        on recommence pour eux, sinon leurs CVE manqueraient jusqu'au prochain scan."""
        done: set = set()
        while ws.exists():
            products = cves_mod.products_needed(ws.load())
            if done and done.issuperset(products):
                return
            await lookup_products(ws, products, force and not done)
            if not products:
                return
            done.update(products)

    async def lookup_products(ws: Workspace, products, force: bool) -> None:
        """Une passe : NVD, KEV, puis recalcul des CVE de la cible."""

        def progress(i, n, what):
            ws.update(lambda st: setattr(st, "cve_lookup", {**st.cve_lookup, "status": "running",
                      "message": f"recherche sur le NVD : {what} ({i + 1}/{n})"}))
            loop.call_soon_threadsafe(jobs.publish, {"type": "state", "workspace": ws.name})

        loop = asyncio.get_running_loop()
        try:
            status = await asyncio.to_thread(cves_mod.lookup_online, products, force, progress)
            kev_status = await asyncio.to_thread(cves_mod.lookup_kev, ws.load(), force)
            if kev_status["status"] != "skip":
                merged_status = "offline" if status["status"] == "ok" and kev_status["status"] == "offline" else status["status"]
                status = {**status, "status": merged_status, "kev": kev_status,
                          "message": f"{status['message']} · {kev_status['message']}"}
        except Exception as e:
            status = {"status": "offline", "at": time.time(), "products": len(products), "done": 0,
                      "message": f"échec de la recherche CVE : {e}", "errors": [str(e)]}

        def apply(st):
            probable_before = {(f.cve, f.host, f.port) for f in st.findings
                               if f.source == "cve" and f.confidence == PROBABLE}
            kev_before = {(f.cve, f.host, f.port) for f in st.findings if f.source == "cve" and f.kev_recent}
            cves_mod.refresh(st)
            st.cve_lookup = status
            new = [f for f in st.findings if f.source == "cve" and f.confidence == PROBABLE
                   and (f.cve, f.host, f.port) not in probable_before]
            if new:
                journal_mod.add_entry(st, "vuln", f"{len(new)} CVE avec exploit public (NVD) : "
                                      + ", ".join(sorted({f.cve for f in new}))[:300], phase="exploits")
            new_kev = [f for f in st.findings if f.source == "cve" and f.kev_recent
                       and f.confidence == VERIFY and (f.cve, f.host, f.port) not in kev_before]
            if new_kev:
                journal_mod.add_entry(st, "vuln", f"{len({f.cve for f in new_kev})} CVE exploitée(s) récemment "
                                      "(CISA KEV) sur une techno détectée, à vérifier : "
                                      + ", ".join(sorted({f.cve for f in new_kev}))[:300],
                                      detail="La version visible ne suffit pas : vérifie le build ou le niveau "
                                      "de correctifs avant de tenter l'exploit.", phase="exploits")
        if ws.exists():
            await asyncio.to_thread(ws.update, apply)      # des milliers de CVE à comparer : hors de la boucle
            jobs.publish({"type": "state", "workspace": ws.name})

    def settle_lookup(name: str, st) -> None:
        """« En cours » sans recherche derrière (serveur arrêté pendant, sauvegarde restaurée) : relançable."""
        task = lookups.get(name)
        if st.cve_lookup.get("status") == "running" and (task is None or task.done()):
            st.cve_lookup = {**st.cve_lookup, "status": "offline", "message": "recherche interrompue, à relancer"}

    def schedule_lookup(ws: Workspace, force: bool = False) -> bool:
        task = lookups.get(ws.name)
        if task and not task.done():
            return False
        lookups[ws.name] = asyncio.create_task(cve_lookup(ws, force))      # démarre après cette fonction
        ws.update(lambda st: setattr(st, "cve_lookup", {**st.cve_lookup, "status": "running",
                                                         "message": "recherche sur le NVD…"}))
        return True

    jobs.after_scan = lambda ws: schedule_lookup(ws)
    ctx.schedule_lookup = schedule_lookup   # pour une autre cible ajoutée hors scan (ex. postexploit.py)

    @app.post("/api/workspaces/{name}/cves/lookup", dependencies=[api])
    async def lookup_cves(name: str, force: bool = False):
        ws = ws_or_404(name)
        started = schedule_lookup(ws, force)
        jobs.publish({"type": "state", "workspace": ws.name})
        return {"started": started, "products": len(cves_mod.products_needed(ws.load()))}

    def _finding_url(f) -> str:
        """URL précise à vérifier (ex. le script cgi-bin trouvé), si `target` en contient une
        (nmap_vuln_findings y met « host:port », pas d'URL : rien ne change pour ces CVE-là)."""
        m = re.match(r"^(https?://\S+)", getattr(f, "target", "") or "")
        return m.group(1) if m else ""

    async def start_check(ws: Workspace, st, vuln, f):
        """Lance la commande de vérification d'une CVE comme un job normal."""
        check = vuln.check
        if check is None:
            raise ValueError("Pas de vérification connue pour cette CVE")
        svc = next((s for s in st.services if s.host == f.host and s.port == f.port), None)
        app_target = next((a for a in (getattr(st, "webapps", None) or []) if a.host == f.host and a.port == f.port), None) if svc is None else None
        if svc is None and app_target is None:
            raise ValueError("Service introuvable")
        tool = Tool(id=f"check-{vuln.id.lower()}", name=f"Vérif {vuln.id} ({f.port})",
                    phase="exploits", cmd=check.cmd, needs=check.needs, parser="cvecheck",
                    highlight=[check.confirm])
        tool.variables = list(dict.fromkeys(PLACEHOLDER.findall(check.cmd)))
        if not tool.installed:
            raise ValueError(f"{check.needs} n'est pas installé")
        # IP plutôt que domaine : la preuve ne dépend pas du vhost et marche sans /etc/hosts
        target_url = _finding_url(f) or (service_url(svc, f.host) if svc is not None else app_target.url)
        values = {"host": f.host, "port": str(f.port), "url": target_url}
        out_base = jobs.new_out_base(ws, tool)
        values["out"] = str(out_base)
        check_scope({"target": f.host, "url": values["url"] if "url" in tool.variables else ""}, st.scope, st.exclude)
        argv = build_argv(tool, values)
        # Cible interne atteinte par pivot : la vérification sort par le tunnel elle aussi
        pv = ctx.pivot_view(ws)
        if pv["route_tools"]:
            argv, _notes = pivot_mod.through_tunnel(ws, argv, pv["socks"], kind=pv["kind"], which=shutil.which)
        Path(f"{out_base}.check.json").parent.mkdir(parents=True, exist_ok=True)
        Path(f"{out_base}.check.json").write_text(json.dumps(
            {"cve": vuln.id, "host": f.host, "port": f.port, "confirm": check.confirm}), encoding="utf-8")
        if ctx.max_rate(st) and (busy := ctx.rate_busy(ws, st)):
            raise ValueError(busy)
        async with ctx.rate_lock(ws) if ctx.max_rate(st) else contextlib.nullcontext():
            return await jobs.start(ws, tool, argv, out_base)

    @app.post("/api/workspaces/{name}/cves/verify", dependencies=[api])
    async def verify_cves(name: str, body: VerifyRequest):
        ws = ws_or_404(name)
        st = ws.load()
        vulns = load_known()
        targets = [f for f in st.findings if f.source == "cve" and f.checkable and (
            (body.all and f.confidence in (PROBABLE, VERIFY)) or
            (not body.all and f.cve == body.cve and f.host == body.host and f.port == body.port))]
        if not targets:
            raise HTTPException(404, "Aucune CVE vérifiable")
        started, errors = [], []
        for f in targets:
            try:
                started.append((await start_check(ws, st, vulns[f.cve], f)).to_dict())
            except (ValueError, PermissionError, KeyError, RuntimeError) as e:
                errors.append(f"{f.cve} : {e}")
        if not started:
            raise HTTPException(400, " ; ".join(errors))
        return {"jobs": started, "errors": errors}

    @app.get("/api/workspaces/{name}/cves/check.sh", dependencies=[api], response_class=PlainTextResponse)
    def check_script(name: str, cve: str, host: str, port: int):
        """La vérification d'une CVE en script bash, pour la relancer hors de ChocoScan."""
        ws = ws_or_404(name)
        st = ws.load()
        f = next((f for f in st.findings if f.source == "cve" and f.cve == cve and f.host == host
                  and f.port == port), None)
        vuln = load_known().get(cve)
        if f is None or vuln is None or vuln.check is None:
            raise HTTPException(404, "Pas de vérification connue pour cette CVE")
        svc = next((s for s in st.services if s.host == host and s.port == port), None)
        app_target = next((a for a in (getattr(st, "webapps", None) or []) if a.host == host and a.port == port), None) if svc is None else None
        if svc is None and app_target is None:
            raise HTTPException(404, "Service introuvable")
        tool = Tool(id=f"check-{cve.lower()}", name=f"Vérif {cve}", phase="exploits", cmd=vuln.check.cmd)
        tool.variables = list(dict.fromkeys(PLACEHOLDER.findall(vuln.check.cmd)))
        target_url = _finding_url(f) or (service_url(svc, host) if svc is not None else app_target.url)
        values = {"host": host, "port": str(port), "url": target_url, "out": f"chocoscan-{cve}"}
        try:
            check_scope({"target": host, "url": values["url"] if "url" in tool.variables else ""}, st.scope, st.exclude)
            argv = build_argv(tool, values)
        except (ValueError, PermissionError) as e:
            raise HTTPException(400, str(e))
        return exploits.check_script(cve, vuln.title or f.title, argv, vuln.check.confirm, host, port)

    # Utilisé par d'autres fichiers de routes
    ctx.lookups = lookups
    ctx.settle_lookup = settle_lookup
