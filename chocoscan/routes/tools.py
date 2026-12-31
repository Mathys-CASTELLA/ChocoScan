"""Outils : liste, installation, wordlists, ajout d'un outil."""
from __future__ import annotations

import asyncio
import shlex
import shutil
import sys

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from chocoscan import guides, installer, toolinstall, version, winsupport, wordlists
from chocoscan.jobs import clean_log
from chocoscan.postexploit import shell_buttons
from chocoscan.registry import delete_user_tool, load_registry, parse_definitions, save_user_tool, Tool, validate_tool
from chocoscan.revshells import detect_lhost
from chocoscan.routes.context import Context
from chocoscan.workspace import Workspace


class ImportRequest(BaseModel):
    url: str = ""
    text: str = ""


class InstallRequest(BaseModel):
    url: str
    kind: str = ""


class ToolInstallRequest(BaseModel):
    kind: str


class AptInstallRequest(BaseModel):
    what: str = "all"            # all | pipx | gem | git | go


class WordlistDownload(BaseModel):
    ids: list[str]


def register(app: FastAPI, ctx: Context) -> None:
    api, jobs = ctx.api, ctx.jobs

    # ── Outils ────────────────────────────────────────────────────────────────
    @app.get("/api/tools", dependencies=[api])
    def tools(fresh: bool = False):
        reg = load_registry()
        if winsupport.WINDOWS:
            if fresh:
                winsupport.forget()      # « J'ai installé, revérifier » : on redemande à Kali
            winsupport.prefetch(t.needs for t in reg.tools.values())
        if fresh:
            toolinstall.forget()
        data = reg.to_dict()
        data["defaults"] = wordlists.resolve_defaults(data["defaults"])   # liste téléchargée si celle du système manque
        specs = toolinstall.load_specs()
        absent = [reg.tools[t["id"]] for t in data["tools"] if not t["installed"]]
        batch = toolinstall.missing_batch(absent, specs)      # d'abord : une seule question à apt pour tous
        methods = []
        for t in data["tools"]:
            if not t["installed"]:
                t["install_methods"] = toolinstall.methods_for(reg.tools[t["id"]], specs)
                methods += t["install_methods"]
        return JSONResponse({**data, "apt_batch": batch, "prereq": toolinstall.prereq_batches(absent, specs, methods),
                             "lhost": detect_lhost(), "apt": shutil.which("apt-get") is not None,
                             "platform": winsupport.info(), "shell_extra": shell_buttons(), "version": version.installed()})

    @app.post("/api/tools/{tool_id}/install", dependencies=[api])
    async def install_tool(tool_id: str, body: ToolInstallRequest):
        """Installe le binaire d'un outil absent. Jamais sudo : pour apt, c'est le système qui demande l'autorisation."""
        try:
            tool = load_registry().get(tool_id)
        except KeyError as e:
            raise HTTPException(404, str(e))
        if tool.installed:
            raise HTTPException(400, f"{tool.needs} est déjà installé")
        method = next((m for m in toolinstall.methods_for(tool) if m["kind"] == body.kind), None)
        if method is None:
            raise HTTPException(400, "Méthode d'installation inconnue pour cet outil")
        if not method["available"]:
            raise HTTPException(400, method["reason"])
        if not method["run"]:
            raise HTTPException(400, "Cette commande demande sudo, que ChocoScan ne lance jamais : copie-la dans ton terminal")
        ws = Workspace("_install")
        job_tool = Tool(id=f"install-{tool.id}", name=f"Installation de {tool.needs}", phase="post",
                        cmd=method["command"])
        job = await jobs.start(ws, job_tool, method["argv"], jobs.new_out_base(ws, job_tool))
        return job.to_dict()

    @app.post("/api/install/apt", dependencies=[api])
    async def install_apt(body: AptInstallRequest):
        """Installe d'un coup les paquets apt des outils absents, ou un installateur qui manque (pipx, gem…)."""
        absent = [t for t in load_registry().tools.values() if not t.installed]
        if body.what == "all":
            batch = await asyncio.to_thread(toolinstall.missing_batch, absent)
        else:
            batch = (await asyncio.to_thread(toolinstall.prereq_batches, absent)).get(body.what)
        if batch is None:
            raise HTTPException(400, "Aucun paquet à installer")
        if not batch["run"]:
            raise HTTPException(400, "Cette commande demande sudo, que ChocoScan ne lance jamais : copie-la dans ton terminal")
        ws = Workspace("_install")
        job_tool = Tool(id="install-apt", name=f"Installation de {len(batch['packages'])} paquet(s)", phase="post",
                        cmd=batch["command"])
        job = await jobs.start(ws, job_tool, batch["argv"], jobs.new_out_base(ws, job_tool))
        return job.to_dict()

    # ── Wordlists ─────────────────────────────────────────────────────────────
    @app.get("/api/wordlists", dependencies=[api])
    def wordlists_status():
        """Listes connues, où elles sont sur la machine, et celles utilisées par défaut."""
        return wordlists.status(load_registry().defaults)

    @app.post("/api/wordlists/download", dependencies=[api])
    async def wordlists_download(body: WordlistDownload):
        """Télécharge des listes connues dans ~/.chocoscan/wordlists (job, sans sudo)."""
        ids = list(dict.fromkeys(body.ids))
        if not ids or len(ids) > len(wordlists.CATALOG) or any(i not in wordlists.BY_ID for i in ids):
            raise HTTPException(400, "Wordlist inconnue")
        ws = Workspace("_install")
        names = ", ".join(wordlists.BY_ID[i]["label"] for i in ids)
        argv = [sys.executable, "-m", "chocoscan.wordlists", "download", *ids]
        tool = Tool(id="wordlists", name=f"Wordlists : {names}"[:120], phase="post", cmd=shlex.join(argv))
        job = await jobs.start(ws, tool, argv, jobs.new_out_base(ws, tool))
        return job.to_dict()

    def save_tools(raws: list[dict]) -> list[dict]:
        reg = load_registry()
        parsed = []
        for raw in raws:
            try:
                tool = validate_tool(raw, reg.phases, custom=True)
            except ValueError as e:
                raise HTTPException(400, f"{raw.get('id', '?') if isinstance(raw, dict) else '?'} : {e}")
            existing = reg.tools.get(tool.id)
            if existing is not None and not existing.custom:
                raise HTTPException(409, f"L'id « {tool.id} » est déjà pris par un outil fourni")
            parsed.append(tool)
        for tool in parsed:
            save_user_tool(tool)
        return [t.to_dict() for t in parsed]

    @app.get("/api/guides", dependencies=[api])
    def tool_guides():
        return guides.table()

    @app.post("/api/tools", dependencies=[api], status_code=201)
    def add_tool(body: dict):
        return save_tools([body])[0]

    @app.delete("/api/tools/{tool_id}", dependencies=[api])
    def remove_tool(tool_id: str):
        try:
            delete_user_tool(tool_id)
        except KeyError:
            raise HTTPException(404, "Seuls tes outils perso peuvent être supprimés")
        return {"ok": True}

    @app.post("/api/tools/import", dependencies=[api], status_code=201)
    def import_tools(body: ImportRequest):
        try:
            text = installer.fetch_definition(body.url) if body.url else body.text
            raws = parse_definitions(text)
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(400, f"Import impossible : {e}")
        return save_tools(raws)

    # ── Installation depuis GitHub ────────────────────────────────────────────
    @app.post("/api/install/plan", dependencies=[api])
    async def install_plan(body: InstallRequest):
        try:
            return await asyncio.to_thread(installer.plan, body.url)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except Exception as e:
            raise HTTPException(502, f"GitHub injoignable ou dépôt introuvable : {e}")

    @app.post("/api/install/run", dependencies=[api])
    async def install_run(body: InstallRequest):
        # Le plan est recalculé ici : on ne fait jamais confiance à une commande
        # envoyée par le navigateur.
        try:
            p = await asyncio.to_thread(installer.plan, body.url)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except Exception as e:
            raise HTTPException(502, f"GitHub injoignable : {e}")
        method = next((m for m in p["methods"] if m["kind"] == body.kind), None)
        if method is None:
            raise HTTPException(400, "Méthode d'installation indisponible pour ce dépôt")
        if not method["available"]:
            raise HTTPException(400, f"{method['argv'][0]} n'est pas installé sur ta machine")
        ws = Workspace("_install")
        tool = Tool(id="install", name=f"Installation {p['repo']}", phase="post", cmd=method["command"])
        job = await jobs.start(ws, tool, method["argv"], jobs.new_out_base(ws, tool))
        return job.to_dict()

    @app.get("/api/install/jobs/{job_id}", dependencies=[api])
    def install_job(job_id: str):
        """Où en est une installation : l'interface a pu manquer sa fin (connexion coupée, fin immédiate)."""
        ws = Workspace("_install")
        job = next((j for j in jobs.list_jobs(ws) if j["id"] == job_id), None)
        if job is None:
            raise HTTPException(404, "Installation introuvable")
        try:
            log = clean_log(jobs.read_log(ws, job_id))
        except KeyError:
            log = ""
        return {"job": job, "log": log}
