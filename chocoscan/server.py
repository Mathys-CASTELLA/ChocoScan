"""
Serveur web de ChocoScan : API REST + WebSocket + page unique.

Sécurité : ce serveur lance des commandes sur ta machine. Il écoute donc sur
127.0.0.1 par défaut et exige un jeton aléatoire (affiché au lancement), pour
qu'aucun autre site ouvert dans ton navigateur ne puisse l'utiliser.
"""

from __future__ import annotations

import asyncio
import contextlib
import math
import mimetypes
import os
import shutil
import shlex
import sys
import subprocess
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, SecretStr

from chocoscan import __version__
from chocoscan.jobs import JobManager, StopRefused, clean_log, job_env
from chocoscan.parsers.nmap import service_url
from chocoscan.playbooks import PlaybookRunner
import json
import re

import time
import uuid
from urllib.parse import urlsplit

from chocoscan import ai as ai_mod
from chocoscan import overview as overview_mod
from chocoscan import mission as mission_mod
from chocoscan import ratelimit
from chocoscan import access, adpaths, autopilot, codec, dashboard, exploits, filehub, hostsfile, installer, kerberos, kerberos_clock, placard, scopeimport, toolinstall, webtools, wifi, wordlists
from chocoscan import clienterrors, cloud, defaultcreds, fuzzext, loot as loot_mod, osint, postexploit, repeater, sessions, winsupport
from chocoscan import pivot as pivot_mod
from chocoscan import shells as shells_mod
from chocoscan import docs as docs_mod
from chocoscan import journal as journal_mod
from chocoscan import proofs as proofs_mod
from chocoscan import quests as quests_mod
from chocoscan import hashes as hashes_mod
from chocoscan import cves as cves_mod
from chocoscan.cves import PROBABLE, VERIFY, load_known
from chocoscan.registry import (AUTO_VARS, MODES, PLACEHOLDER, Tool, build_argv, delete_user_tool, extra_path, load_registry, mode_args, selected_options,
                                parse_definitions, quiet, resolve_binary, save_user_tool, validate_tool)
from chocoscan import remote as remote_mod
from chocoscan.remote import RemoteFollower
from chocoscan.report import SEVERITY_FR, autopilot_report, bounty_report, to_markdown, writeup
from chocoscan.revshells import build_shells, build_war, detect_lhost, staging as revshell_staging
from chocoscan.workspace import (Cred, DomUser, Finding, Workspace, all_users, apply_domain, check_scope,
                                 check_target_not_excluded, merge_users, parse_ab_request,
                                 validate_session_headers, validate_header, validate_host,
                                 host_in_scope, only_new_findings, validate_scope_entry)

STATIC = Path(__file__).with_name("static")
# Le navigateur garde les fichiers mais demande s'ils ont changé (réponse 304, vide) : sans cela il
# peut garder un ancien app.js après une mise à jour de ChocoScan.
REVALIDATE = {"Cache-Control": "no-cache"}
# Windows et Python < 3.13 ne connaissent pas ce type : les images partiraient en « octet-stream »
mimetypes.add_type("image/webp", ".webp")


class Static(StaticFiles):
    def file_response(self, *args, **kwargs):
        response = super().file_response(*args, **kwargs)
        response.headers.update(REVALIDATE)
        return response


SCHEDULER_EVERY = 15 * 60          # vérification de la recon planifiée, en secondes


class ClientError(BaseModel):
    kind: str = "error"
    message: str = ""
    source: str = ""
    line: int | None = None
    col: int | None = None
    stack: str = ""
    page: str = ""


class NewWorkspace(BaseModel):
    name: str
    target: str
    domain: str = ""
    scope: list[str] = []
    mode: str = "ctf"
    exclude: list[str] = []
    header: str = ""
    mission: str = ""
    via: str = ""                         # cible par laquelle on atteint celle-ci


class MissionBody(BaseModel):
    mission: str | None = None            # None = inchangé, "" = retirer
    via: str | None = None


class MissionCreds(BaseModel):
    refs: list[tuple[str, str]]           # (cible, id de l'identifiant)


class SaveBody(BaseModel):
    label: str = ""


class RestoreBody(BaseModel):
    into: str = ""                        # vide : remplace la cible ; sinon nouvelle cible (copie)


class HostsScope(BaseModel):
    names: list[str] | None = None      # None = tous les noms proposés


class HostsApply(BaseModel):
    password: SecretStr | None = None   # mot de passe sudo : utilisé une fois, jamais enregistré


class WorkspacePatch(BaseModel):
    notes: str | None = None
    domain: str | None = None
    scope: list[str] | None = None
    lhost: str | None = None
    mode: str | None = None
    exclude: list[str] | None = None
    header: str | None = None
    rate_limit: float | None = None
    recon_every_days: int | None = None
    ai_mode: bool | None = None
    quests_on: bool | None = None
    ai_objective: str | None = None
    wifi_scope: list[str] | None = None
    wifi_target: dict | None = None
    cloud_scope: list[str] | None = None
    osint_scope: list[str] | None = None


class AiSettings(BaseModel):
    provider: str
    model: str = ""
    base_url: str = ""
    key: str | None = None          # None ou "" = garder la clé enregistrée
    clear_key: bool = False
    skip_preview: bool | None = None


class AiAsk(BaseModel):
    kind: str = "next"              # finding | report | next | question | job
    source: str = ""
    title: str = ""
    url: str = ""
    host: str | None = None         # le même résultat peut toucher deux machines
    port: int | None = None
    job: str = ""
    question: str = ""
    text: str = ""                  # sortie collée à trier (linpeas…)
    outcome: str = ""               # pas à pas : ce qu'a donné l'étape précédente
    image: str = ""                 # capture d'écran en base64 (sans le préfixe data:), envoyée telle quelle
    media_type: str = ""            # image/png, image/jpeg…
    send: bool = False              # False = montrer ce qui serait envoyé, sans rien envoyer


AI_NOTES_MAX = 30
AI_TITLES = {"finding": "Analyse", "report": "Rapport amélioré", "next": "Que faire ensuite ?",
             "question": "Question", "job": "Explication", "step": "Pas à pas", "triage": "Pistes",
             "image": "Capture"}
AI_STEPS_MAX = 40


class ScopeText(BaseModel):
    text: str


class AbBody(BaseModel):
    a_headers: str = ""
    a_marker: str = ""
    b_headers: str = ""
    b_marker: str = ""
    requests: list[str] = []


class RepeaterBody(BaseModel):
    method: str = "GET"
    url: str
    headers: str = ""
    body: str = ""
    follow: bool = False
    insecure: bool = True
    raw: bool = False          # envoi par socket brute : le chemin part octet pour octet


class RepeaterRaw(BaseModel):
    raw: str
    scheme: str = ""


class RepeaterExecHeader(BaseModel):
    url: str
    header: str = "X-C"
    payload: str = ""
    method: str = "GET"
    path: str = ""


class RepeaterNote(BaseModel):
    note: str = ""


class RepeaterPin(BaseModel):
    kind: str = "pin"
    text: str = ""


SUB_STATUSES = ("brouillon", "envoyé", "trié", "doublon", "informatif", "non applicable", "résolu", "payé")


class SubmissionBody(BaseModel):
    title: str = ""
    platform: str = ""
    link: str = ""
    severity: str = ""
    status: str = "envoyé"
    bounty: float = 0
    note: str = ""
    finding: str = ""


class FindingRef(BaseModel):
    source: str
    title: str
    url: str = ""
    host: str | None = None      # une même CVE peut toucher deux hôtes
    port: int | None = None


class NewFinding(BaseModel):
    title: str
    severity: str = ""
    url: str = ""


class ProofBody(BaseModel):
    repeater: str = ""           # l'un ou l'autre : requête du Repeater…
    job: str = ""                # … ou job, avec les lignes choisies dans sa console
    text: str = ""
    finding: FindingRef | None = None
    new: NewFinding | None = None


class ImportRequest(BaseModel):
    url: str = ""
    text: str = ""


class InstallRequest(BaseModel):
    url: str
    kind: str = ""


class ToolInstallRequest(BaseModel):
    kind: str


class JobsHiddenBody(BaseModel):
    ids: list[str]
    hidden: bool = True


class AptInstallRequest(BaseModel):
    what: str = "all"            # all | pipx | gem | git | go


class WordlistDownload(BaseModel):
    ids: list[str]


class ExploitRequest(BaseModel):
    edb: str


class PlacardAdd(BaseModel):
    url: str
    cve: str = ""
    note: str = ""


class PlacardCopy(BaseModel):
    id: str
    path: str


class VerifyRequest(BaseModel):
    cve: str = ""
    host: str = ""
    port: int = 0
    all: bool = False


class CredBody(BaseModel):
    id: str = ""
    user: str = ""
    secret: str = ""
    kind: str = "mot de passe"
    service: str = ""
    source: str = ""
    valid: bool | None = None
    note: str = ""


class UsersBody(BaseModel):
    names: list[str]


class HashfileBody(BaseModel):
    all: bool = False


class EntryBody(BaseModel):
    kind: str = "note"
    text: str = ""
    detail: str = ""
    phase: str = ""
    job: str = ""


class EntryPatch(BaseModel):
    text: str | None = None
    detail: str | None = None
    phase: str | None = None


class CheckBody(BaseModel):
    checked: bool


class RunRequest(BaseModel):
    tool: str
    values: dict[str, str] = {}
    preview: bool = False
    options: list[str] | None = None    # None = options cochées par défaut
    mode: str | None = None             # None = mode du workspace
    force: bool = False                 # lancer un outil bruyant en mode réel


class RemoteStartBody(BaseModel):
    read_only: bool = False
    port: int | None = None


class OsintUsers(BaseModel):
    names: list[str] | None = None        # « Prénom Nom », une personne par ligne (LinkedIn, site, organigramme)
    format: str = "prenom.nom"
    from_emails: bool = False             # ou : les adresses trouvées (partie avant @)


class OsintPasswords(BaseModel):
    keywords: list[str] | None = None     # mots-clés (nom de la box/société, projet…), un par ligne
    names: list[str] | None = None        # « Prénom Nom » : prénom et nom en tirent des bases


class PostExploitScan(BaseModel):
    text: str = ""                        # sortie collée (env, fichier de config, dump SQLite…)


class LootGrab(BaseModel):
    text: str = ""                        # sortie de console contenant le(s) bloc(s) base64


class PivotSelect(BaseModel):
    job: str = ""                         # tunnel par lequel sortent les outils (vide = aucun)


class PivotRoute(BaseModel):
    on: bool = True                       # router les autres outils à travers le tunnel


class PivotPort(BaseModel):
    job: str
    port: int = 1080                      # port SOCKS local quand la commande ne le dit pas


class PivotSubnets(BaseModel):
    subnets: list[str] = []               # sous-réseaux internes routés par le tunnel


class PivotMap(BaseModel):
    text: str = ""                        # sortie des commandes réseau collée depuis le shell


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


class QuestProbe(BaseModel):
    text: str
    os: str = "linux"


class QuestToggle(BaseModel):
    done: bool = True


class CredTestBody(BaseModel):
    job_id: str = ""


class QuickTunnelBody(BaseModel):
    cred_id: str


class PocFetch(BaseModel):
    edb_id: str


class ExploitRun(BaseModel):
    path: str
    args: str = ""


class RevShell(BaseModel):
    lhost: str = ""                       # IP d'écoute (vide = détection auto : tun0 en priorité)
    lport: int = 4444                     # port du listener
    os: str = "linux"                     # linux | windows : forme du payload servi et du trigger


class RepeaterFuzzBody(BaseModel):
    method: str = "GET"
    url: str
    headers: str = ""
    body: str = ""
    values: str = ""
    follow: bool = False
    insecure: bool = True
    raw: bool = False


class ScriptSaveBody(BaseModel):
    content: str = ""


class ScriptRunBody(BaseModel):
    args: str = ""
    interpreter: str = "auto"


class MsfLaunchBody(BaseModel):
    module: str
    rhost: str = ""
    rport: int | None = None


class AccessAttemptBody(BaseModel):
    cve: str = ""
    host: str = ""
    port: int = 0


class FileHubServeBody(BaseModel):
    kind: str = "http"                    # http | smb
    port: int = 8000
    share: str = "share"


class CodecBody(BaseModel):
    op: str
    text: str = ""
    secret: str = ""
    payload: str = ""
    alg: str = ""


class KerberosActiveBody(BaseModel):
    file: str = ""


_POC_EXT = {".py": "python3", ".rb": "ruby", ".pl": "perl", ".php": "php", ".sh": "bash"}


def _poc_interpreter(path: Path, content: str) -> str:
    """Interpréteur à utiliser pour un PoC, d'après son shebang puis son extension (vide si à compiler)."""
    first = next((ln for ln in content.lstrip().splitlines()[:1]), "")
    if first.startswith("#!"):
        for needle, interp in (("python", "python3"), ("ruby", "ruby"), ("perl", "perl"),
                               ("php", "php"), ("bash", "bash"), ("zsh", "bash"), ("/sh", "sh")):
            if needle in first:
                return interp
    return _POC_EXT.get(path.suffix.lower(), "")


def _poc_run_command(state, path: Path, interp: str) -> str:
    """Commande de lancement suggérée, cible pré-remplie — à ajuster selon l'en-tête du PoC."""
    if not interp:
        return ""
    target = (getattr(state, "target", "") or "<cible>")
    return f"{interp} {shlex.quote(str(path))} {target}   # ajuste les arguments d'après l'en-tête du PoC"


def create_app(token: str | None = None, *, host: str = "127.0.0.1", port: int = 8000) -> FastAPI:
    token = token or secrets.token_urlsafe(24)
    jobs = JobManager()
    remote = RemoteFollower(main_host=host, main_port=port, main_token=token)
    load_registry()  # échoue au démarrage si tools.yaml est cassé

    @asynccontextmanager
    async def lifespan(app):
        sched = asyncio.create_task(recon_scheduler())
        yield
        sched.cancel()
        await remote.stop()
        for run in list(app.state.runner.runs.values()):
            await app.state.runner.cancel(run.id)
        await jobs.shutdown()

    app = FastAPI(title="ChocoScan", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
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

    api = Depends(auth)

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
    def remote_status(x_token: str = Header(default="")):
        return {**remote.status(), "is_remote_client": remote.is_remote_token(x_token)}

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
        for t in data["tools"]:
            if not t["installed"]:
                t["install_methods"] = toolinstall.methods_for(reg.tools[t["id"]], specs)
        return {**data, "apt_batch": batch, "prereq": toolinstall.prereq_batches(absent, specs), "lhost": detect_lhost(), "apt": shutil.which("apt-get") is not None,
                "platform": winsupport.info()}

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

    # ── Workspaces ────────────────────────────────────────────────────────────
    @app.get("/api/workspaces", dependencies=[api])
    def list_ws():
        return Workspace.list_all()

    @app.get("/api/overview", dependencies=[api])
    def get_overview():
        """Toutes les cibles sur une carte : avancement, flags, résultats, rapports, jobs en cours."""
        reg, items = load_registry(), []
        for name in Workspace.list_all():
            ws = Workspace(name)
            try:
                st = ws.load()
                wjobs = jobs.list_jobs(ws)
                dash = dashboard.build(st, wjobs, runner.list(name), reg)
                items.append(overview_mod.summary(name, st, wjobs, dash))
            except Exception as e:          # un workspace abîmé ne doit pas cacher les autres
                items.append({"name": name, "error": f"Illisible : {type(e).__name__}"})
        return {"items": items, "totals": overview_mod.totals(items),
                "missions": mission_mod.all_chains(mission_mod.load_all())}

    @app.post("/api/workspaces", dependencies=[api], status_code=201)
    def create_ws(body: NewWorkspace):
        try:
            ws = Workspace(body.name)
            if ws.exists():
                raise HTTPException(409, "Ce workspace existe déjà")
            if body.via and not Workspace(body.via).exists():
                raise ValueError(f"Cible inconnue : {body.via}")
            mission = mission_mod.clean_name(body.mission)
            st = ws.create(body.target, body.domain, body.scope, body.mode, body.exclude, body.header)
            return mission_mod.join(ws, mission, body.via or None) if mission or body.via else st
        except ValueError as e:
            raise HTTPException(400, str(e))

    # ── Mission : coffre d'identifiants commun et chemin d'attaque ────────────
    @app.get("/api/workspaces/{name}/mission", dependencies=[api])
    def get_mission(name: str):
        ws_or_404(name)
        states = mission_mod.load_all()
        st = states.get(name)
        if st is None:
            raise HTTPException(404, "Workspace illisible")
        group = mission_mod.members(states, st.mission)
        return {"mission": st.mission, "via": st.via, "targets": sorted(n for n in states if n != name),
                "missions": sorted({s.mission for s in states.values() if s.mission}),
                "vault": mission_mod.vault(group, name), **mission_mod.chain(group)}

    @app.put("/api/workspaces/{name}/mission", dependencies=[api])
    def set_mission(name: str, body: MissionBody):
        ws = ws_or_404(name)
        try:
            st = mission_mod.join(ws, body.mission, body.via)
        except ValueError as e:
            raise HTTPException(400, str(e))
        return {"mission": st.mission, "via": st.via}

    @app.post("/api/workspaces/{name}/mission/creds", dependencies=[api])
    def import_mission_creds(name: str, body: MissionCreds):
        """Copie des identifiants du coffre dans cette cible, à tester."""
        ws = ws_or_404(name)
        try:
            return {"added": mission_mod.import_creds(ws, body.refs[:2000])}
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.get("/api/workspaces/{name}", dependencies=[api])
    def get_ws(name: str, connus: str = ""):
        """La fiche. `connus` : étiquette des résultats que l'interface a déjà, pour n'envoyer que la suite."""
        ws = ws_or_404(name)
        st = ws.load()
        settle_lookup(name, st)
        data = st.to_dict()
        for f in data["findings"]:
            f["proofs"] = [proofs_mod.brief(p) for p in f["proofs"]]
        data.update(only_new_findings(data["findings"], connus))
        # Déjà du JSON simple : FastAPI n'a pas à reparcourir toute la fiche (relue à chaque résultat)
        pwd_count = (len(ws.osint_passwords_file.read_text(encoding="utf-8").splitlines())
                     if ws.osint_passwords_file.exists() else 0)
        return JSONResponse({**data, "users_file": str(ws.users_file), "user_count": len(all_users(st)),
                             "osint_passwords_file": str(ws.osint_passwords_file), "osint_password_count": pwd_count,
                             "endpoint_count": ws.endpoint_count(), **hosts_summary(st)})

    def hosts_summary(st) -> dict:
        if not st.hostnames:
            return {"hosts_missing": 0, "domain_hint": "", "scope_missing": 0}
        etc = hostsfile.check(st)
        return {"hosts_missing": etc["missing"], "domain_hint": etc["domain"] if etc["domain"] != st.domain else "",
                "scope_missing": len(etc["scope_missing"])}

    @app.get("/api/workspaces/{name}/endpoints", dependencies=[api])
    def list_endpoints(name: str, q: str = "", limit: int = Query(300, ge=1, le=5000)):
        """URLs collectées par gau et katana (endpoints.txt), filtrables."""
        items = ws_or_404(name).endpoints()
        if q:
            items = [u for u in items if q.lower() in u.lower()]
        return {"total": len(items), "items": items[:limit]}

    @app.get("/api/workspaces/{name}/files/{kind}", dependencies=[api], response_class=PlainTextResponse)
    def workspace_list_file(name: str, kind: str):
        """subdomains.txt, urls.txt ou endpoints.txt, pour les reprendre dans d'autres outils."""
        ws = ws_or_404(name)
        files = {"subdomains": ws.subdomains_file, "urls": ws.urls_file, "endpoints": ws.endpoints_file}
        if kind not in files:
            raise HTTPException(404, "Liste inconnue")
        return files[kind].read_text(encoding="utf-8") if files[kind].exists() else ""

    @app.post("/api/workspaces/{name}/findings/report", dependencies=[api], response_class=PlainTextResponse)
    def finding_report(name: str, ref: FindingRef):
        """Brouillon de rapport bug bounty (HackerOne, YesWeHack, Intigriti) pour un résultat."""
        ws = ws_or_404(name)
        st = ws.load()
        return draft_report(ws, st, finding_or_404(st, ref))

    def finding_or_404(st, ref: FindingRef):
        f = proofs_mod.find(st, ref.source, ref.title, ref.url, ref.host, ref.port)
        if f is None:
            raise HTTPException(404, "Résultat introuvable")
        return f

    def job_proof(ws, job_id: str, text: str = "", f=None) -> dict:
        meta = next((j for j in jobs.list_jobs(ws) if j["id"] == job_id), None)
        if meta is None:
            raise HTTPException(404, "Job introuvable")
        if not text.strip():
            try:
                console = clean_log(jobs.read_log(ws, job_id))
            except KeyError:
                raise HTTPException(404, "Log du job introuvable")
            text = proofs_mod.excerpt(console, f)
        return proofs_mod.from_job(meta, text)

    def draft_report(ws, st, f) -> str:
        """Brouillon bug bounty ; sans preuve liée, la commande qui a trouvé le résultat en tient lieu."""
        origin = None
        if f.job and not f.proofs:
            with contextlib.suppress(HTTPException):         # job effacé depuis
                origin = job_proof(ws, f.job, f=f)
        return bounty_report(st, f, origin)

    @app.post("/api/workspaces/{name}/proofs", dependencies=[api], status_code=201)
    def proof_add(name: str, body: ProofBody):
        """Lie une requête du Repeater ou un extrait de console à un résultat, existant ou nouveau."""
        ws = ws_or_404(name)
        if bool(body.repeater) == bool(body.job):
            raise HTTPException(400, "Donne une requête du Repeater ou un job")
        if bool(body.finding) == bool(body.new):
            raise HTTPException(400, "Choisis un résultat existant ou donne un titre")
        if len(body.text) > 50000:
            raise HTTPException(400, "Trop long")
        if body.new:
            if not body.new.title.strip() or len(body.new.title) > 300:
                raise HTTPException(400, "Donne un titre (300 caractères au plus)")
            if body.new.severity and body.new.severity not in SEVERITY_FR:
                raise HTTPException(400, "Sévérité : " + ", ".join(SEVERITY_FR))
            if body.new.url and not body.new.url.startswith(("http://", "https://")):
                raise HTTPException(400, "L'URL doit commencer par http:// ou https://")
            if len(body.new.url) > 2000:
                raise HTTPException(400, "URL trop longue")
        target = None if body.new else finding_or_404(ws.load(), body.finding)
        if body.repeater:
            entry = repeater_entry_or_404(ws, body.repeater)
            proof = proofs_mod.from_repeater(entry)
        else:
            entry, proof = None, job_proof(ws, body.job, body.text, target or Finding("", body.new.title))
        out = {}

        def apply(st):
            if body.new:
                url = body.new.url or proof["url"]
                title = body.new.title.strip()
                f = proofs_mod.find(st, proofs_mod.MANUAL, title, url)
                if f is None:
                    f = Finding(proofs_mod.MANUAL, title, url=url, severity=body.new.severity, job=body.job)
                    st.findings.append(f)
                    detail = repeater.as_text(entry) if entry else proof["text"]
                    journal_mod.add_entry(st, "vuln", title, detail=detail, ref=proof["ref"], job=body.job,
                                          phase=journal_mod.phase_for_pin(st, "exploits", time.time()))
            else:
                f = finding_or_404(st, body.finding)
            try:
                proofs_mod.attach(f, proof)
            except ValueError as e:
                raise HTTPException(400, str(e))
            out["proof"] = proofs_mod.brief(proof)
        ws.update(apply)
        return out["proof"]

    @app.get("/api/workspaces/{name}/proofs/{proof_id}", dependencies=[api])
    def proof_get(name: str, proof_id: str):
        st = ws_or_404(name).load()
        p = next((p for f in st.findings for p in f.proofs if p.get("id") == proof_id), None)
        if p is None:
            raise HTTPException(404, "Preuve introuvable")
        return p

    @app.delete("/api/workspaces/{name}/proofs/{proof_id}", dependencies=[api])
    def proof_delete(name: str, proof_id: str):
        out = {}
        ws_or_404(name).update(lambda st: out.update(ok=proofs_mod.remove(st, proof_id)))
        if not out["ok"]:
            raise HTTPException(404, "Preuve introuvable")
        return out

    @app.post("/api/workspaces/{name}/findings/remove", dependencies=[api])
    def finding_remove(name: str, ref: FindingRef):
        """Retire un résultat noté à la main (ceux des outils reviendraient au prochain scan)."""
        if ref.source != proofs_mod.MANUAL:
            raise HTTPException(400, "Seul un résultat noté à la main se retire")

        def apply(st):
            f = finding_or_404(st, ref)
            st.findings = [x for x in st.findings if x is not f]
            # Son entrée du journal part avec lui, sinon le rapport le reprendrait
            st.journal = [e for e in st.journal if not (e.kind == "vuln" and e.text == f.title and e.ref)]
        ws_or_404(name).update(apply)
        return {"ok": True}

    # ── Bug bounty : import du scope, nouveautés, captures, Burp ──────────────
    @app.post("/api/scope/parse", dependencies=[api])
    def parse_scope(body: ScopeText):
        """Lit le scope copié depuis HackerOne / YesWeHack / Intigriti (texte ou CSV). N'applique rien."""
        if len(body.text) > 500_000:
            raise HTTPException(413, "Texte trop long (500 Ko max)")
        return scopeimport.parse(body.text)

    @app.get("/api/workspaces/{name}/nouveautes", dependencies=[api])
    def get_news(name: str, limit: int = Query(200, ge=1, le=5000)):
        """Sous-domaines, sites et URLs apparus depuis la dernière visite (toujours filtrés par le scope)."""
        ws = ws_or_404(name)
        return ws.news_in_scope(ws.load(), limit)

    @app.post("/api/workspaces/{name}/nouveautes/vu", dependencies=[api])
    def mark_news_seen(name: str):
        ws = ws_or_404(name)
        now = time.time()

        def apply(st):
            st.seen_ts = now
        ws.update(apply)
        return {"seen_ts": now}

    @app.get("/api/workspaces/{name}/captures", dependencies=[api])
    def list_captures(name: str):
        ws = ws_or_404(name)
        st = ws.load()
        caps = [c for c in st.captures if (ws.dir / c.get("file", "")).is_file()
                and host_in_scope(urlsplit(c.get("url", "")).hostname or "", st.scope, st.exclude)]
        return sorted(caps, key=lambda c: c.get("url", ""))

    @app.get("/api/workspaces/{name}/captures/file", dependencies=[api])
    def capture_file(name: str, path: str):
        ws = ws_or_404(name)
        base = ws.dir.resolve()
        try:
            f = (base / path).resolve()
        except (ValueError, OSError):
            raise HTTPException(404, "Capture introuvable")
        if not f.is_relative_to(base) or f.suffix.lower() not in (".png", ".jpg", ".jpeg") or not f.is_file():
            raise HTTPException(404, "Capture introuvable")
        return FileResponse(f, media_type="image/png" if f.suffix.lower() == ".png" else "image/jpeg")

    @app.get("/api/workspaces/{name}/burp-scope.json", dependencies=[api])
    def burp_scope(name: str):
        """Scope à charger dans Burp : Settings > Project > Scope (ou Target > Scope) > Load."""
        return webtools.burp_scope(ws_or_404(name).load())

    # ── Bug bounty : comparateur A/B et suivi des rapports ────────────────────
    @app.put("/api/workspaces/{name}/ab", dependencies=[api])
    def save_ab(name: str, body: AbBody):
        """Sessions des comptes A et B, et requêtes du compte A à rejouer (dans le scope)."""
        ws = ws_or_404(name)
        st = ws.load()
        try:
            ha, hb = validate_session_headers(body.a_headers), validate_session_headers(body.b_headers)
            reqs = [l.strip() for l in body.requests if l.strip()][:500]
            for line in reqs:
                _m, url, _b = parse_ab_request(line)
                host = urlsplit(url).hostname or ""
                if not host_in_scope(host, st.scope, st.exclude):
                    raise ValueError(f"Hors scope ou exclu : {url}")
        except ValueError as e:
            raise HTTPException(400, str(e))
        if ha and ha == hb:
            raise HTTPException(400, "Les sessions A et B sont identiques : il faut deux comptes différents")

        def apply(st):
            st.accounts = {"a_headers": ha, "a_marker": body.a_marker.strip()[:200],
                           "b_headers": hb, "b_marker": body.b_marker.strip()[:200]}
            st.ab_requests = reqs
        ws.update(apply)
        return {"ok": True, "requests": len(reqs)}

    # ── Repeater HTTP : une requête à la main, dans le scope ─────────────────
    @app.post("/api/workspaces/{name}/repeater/send", dependencies=[api])
    def repeater_send(name: str, body: RepeaterBody):
        """Envoie la requête (refus 403 hors scope), la range dans l'historique et renvoie la réponse."""
        ws = ws_or_404(name)
        socks = pivot_mod.active_socks(ws, jobs.list_jobs(ws))
        try:
            # Pivot actif : la requête sort par le tunnel, donc une appli interne
            # (172.17.0.1, 10.0.0.x) est atteignable depuis le Repeater.
            if body.raw:
                # Mode brut : octets exacts du chemin (exploits path-based IIS/ASP.NET…).
                entry = repeater.send_raw(ws.load(), body.method, body.url, body.headers, body.body,
                                          insecure=body.insecure, socks=socks)
            else:
                entry = repeater.send(ws.load(), body.method, body.url, body.headers, body.body,
                                      follow=body.follow, insecure=body.insecure, socks=socks)
        except PermissionError as e:
            raise HTTPException(403, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))
        repeater.add_history(ws, entry)
        return entry

    @app.post("/api/workspaces/{name}/repeater/exec-via-header", dependencies=[api])
    def repeater_exec_via_header(name: str, body: RepeaterExecHeader):
        """Prépare une requête RAW « exec via header » (charge utile longue dans un en-tête). N'envoie rien."""
        ws_or_404(name)
        try:
            return repeater.exec_via_header(body.url, body.header, body.payload, body.method, body.path or None)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/workspaces/{name}/repeater/fuzz", dependencies=[api])
    def repeater_fuzz(name: str, body: RepeaterFuzzBody):
        """Série bornée (§FUZZ§) dans le scope du workspace (mini-Intruder)."""
        ws = ws_or_404(name)
        socks = pivot_mod.active_socks(ws, jobs.list_jobs(ws))
        st = ws.load()
        if max_rate(st):
            if busy := rate_busy(ws, st):
                raise HTTPException(409, busy)
            fuzzing.add(ws.name)
        try:
            return repeater.fuzz(st, body.method, body.url, body.headers, body.body,
                                 body.values, follow=body.follow, insecure=body.insecure,
                                 raw=body.raw, socks=socks, rate=max_rate(st))
        except PermissionError as e:
            raise HTTPException(403, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))
        finally:
            fuzzing.discard(ws.name)

    @app.post("/api/workspaces/{name}/repeater/parse", dependencies=[api])
    def repeater_parse(name: str, body: RepeaterRaw):
        """Requête brute collée (Burp, navigateur) vers méthode, URL, en-têtes et corps. N'envoie rien."""
        ws_or_404(name)
        try:
            return repeater.parse_raw(body.raw, body.scheme)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.get("/api/workspaces/{name}/repeater", dependencies=[api])
    def repeater_history(name: str):
        return {"items": [repeater.summary(e) for e in repeater.load_history(ws_or_404(name))]}

    def repeater_entry_or_404(ws, entry_id: str) -> dict:
        e = repeater.get_entry(ws, entry_id)
        if e is None:
            raise HTTPException(404, "Requête introuvable dans l'historique")
        return e

    @app.get("/api/workspaces/{name}/repeater/{entry_id}", dependencies=[api])
    def repeater_get(name: str, entry_id: str):
        return repeater_entry_or_404(ws_or_404(name), entry_id)

    @app.patch("/api/workspaces/{name}/repeater/{entry_id}", dependencies=[api])
    def repeater_note(name: str, entry_id: str, body: RepeaterNote):
        ws = ws_or_404(name)
        if not repeater.set_note(ws, entry_id, body.note):
            raise HTTPException(404, "Requête introuvable dans l'historique")
        return {"ok": True}

    @app.delete("/api/workspaces/{name}/repeater/{entry_id}", dependencies=[api])
    def repeater_delete(name: str, entry_id: str):
        ws = ws_or_404(name)
        if not repeater.delete_entry(ws, entry_id):
            raise HTTPException(404, "Requête introuvable dans l'historique")
        return {"ok": True}

    @app.delete("/api/workspaces/{name}/repeater", dependencies=[api])
    def repeater_clear(name: str):
        return {"removed": repeater.delete_entry(ws_or_404(name))}

    @app.post("/api/workspaces/{name}/repeater/{entry_id}/pin", dependencies=[api], status_code=201)
    def repeater_pin(name: str, entry_id: str, body: RepeaterPin):
        """Épingle la requête et sa réponse dans le journal de bord (et donc le writeup)."""
        ws = ws_or_404(name)
        e = repeater_entry_or_404(ws, entry_id)
        if body.kind not in ("pin", "vuln", "foothold"):
            raise HTTPException(400, "Type : pin, vuln ou foothold")
        q, r = e["request"], e["response"]
        text = (body.text.strip() or f"Repeater : {q['method']} {q['url']} → {r['status'] or 'erreur'}")[:500]
        out = {}

        def apply(st):
            phase = "access" if body.kind == "foothold" else journal_mod.phase_for_pin(st, "exploits", time.time())
            out["e"] = journal_mod.add_entry(st, body.kind, text, detail=repeater.as_text(e), phase=phase,
                                              ref=f"repeater:{e['id']}")
        ws.update(apply)
        return out["e"]

    def clean_submission(body: SubmissionBody) -> dict:
        if body.status not in SUB_STATUSES:
            raise HTTPException(400, "Statut : " + ", ".join(SUB_STATUSES))
        if body.link and not body.link.startswith(("https://", "http://")):
            raise HTTPException(400, "Le lien doit commencer par https://")
        if not body.title.strip():
            raise HTTPException(400, "Donne un titre au rapport")
        bounty = float(body.bounty)
        if not math.isfinite(bounty):
            raise HTTPException(400, "Montant de prime invalide")
        return {"title": body.title.strip()[:200], "platform": body.platform.strip()[:60],
                "link": body.link.strip()[:500], "severity": body.severity.strip()[:20], "status": body.status,
                "bounty": max(0.0, round(bounty, 2)), "note": body.note.strip()[:2000],
                "finding": body.finding.strip()[:300]}

    @app.post("/api/workspaces/{name}/submissions", dependencies=[api], status_code=201)
    def add_submission(name: str, body: SubmissionBody):
        ws = ws_or_404(name)
        sub = {"id": uuid.uuid4().hex[:8], "created": time.time(), "updated": time.time(), **clean_submission(body)}
        ws.update(lambda st: st.submissions.append(sub))
        return sub

    @app.patch("/api/workspaces/{name}/submissions/{sub_id}", dependencies=[api])
    def edit_submission(name: str, sub_id: str, body: SubmissionBody):
        ws = ws_or_404(name)
        data = clean_submission(body)
        found: dict[str, dict | None] = {"item": None}

        def apply(st):
            for x in st.submissions:
                if x["id"] == sub_id:
                    x.update(data, updated=time.time())
                    found["item"] = dict(x)
                    return

        ws.update(apply)
        if found["item"] is None:
            raise HTTPException(404, "Rapport introuvable")
        return found["item"]

    @app.delete("/api/workspaces/{name}/submissions/{sub_id}", dependencies=[api])
    def delete_submission(name: str, sub_id: str):
        ws = ws_or_404(name)
        ws.update(lambda st: setattr(st, "submissions", [x for x in st.submissions if x["id"] != sub_id]))
        return {"ok": True}

    @app.get("/api/submissions", dependencies=[api])
    def all_submissions():
        """Tous tes rapports, tous programmes confondus, avec les chiffres qui comptent."""
        items = []
        for n in Workspace.list_all():
            try:
                st = Workspace(n).load()
            except Exception:                           # noqa: BLE001
                continue
            items += [{**x, "workspace": n} for x in st.submissions]
        sent = [x for x in items if x["status"] != "brouillon"]
        closed = [x for x in sent if x["status"] not in ("envoyé", "trié")]
        dupes = [x for x in sent if x["status"] == "doublon"]
        return {"items": sorted(items, key=lambda x: -x.get("updated", 0)),
                "stats": {"sent": len(sent), "paid": len([x for x in sent if x["status"] == "payé"]),
                          "duplicates": len(dupes), "pending": len(sent) - len(closed),
                          "duplicate_rate": round(len(dupes) / len(closed), 2) if closed else 0,
                          # reçu = rapports payés ; annoncé = montant noté sur un rapport pas encore payé
                          "total_bounty": round(sum(x.get("bounty") or 0 for x in sent if x["status"] == "payé"), 2),
                          "expected_bounty": round(sum(x.get("bounty") or 0 for x in sent
                                                       if x["status"] in ("envoyé", "trié", "résolu")), 2)}}

    @app.get("/api/workspaces/{name}/hosts", dependencies=[api])
    def etc_hosts(name: str):
        """Noms trouvés (domaine, DC, vhosts) et ce qui manque dans /etc/hosts."""
        return hostsfile.check(ws_or_404(name).load())

    @app.post("/api/workspaces/{name}/hosts/apply", dependencies=[api])
    def hosts_apply(name: str, body: HostsApply, request: Request, x_token: str = Header(default="")):
        """Écrit les noms manquants dans /etc/hosts. need_password : sudo veut un mot de passe."""
        ws = ws_or_404(name)
        if remote.is_remote_token(x_token):
            raise HTTPException(403, "/etc/hosts ne se modifie que depuis la machine qui fait tourner ChocoScan")
        password = body.password.get_secret_value() if body.password else None
        if password is not None:
            # Le serveur parle en HTTP : le mot de passe ne doit pas traverser le réseau
            if not request.client or request.client.host not in ("127.0.0.1", "::1"):
                raise HTTPException(403, "Mot de passe sudo refusé hors de cette machine : copie la commande")
            if not password or len(password) > 512 or any(c in password for c in "\r\n\0"):
                raise HTTPException(400, "Mot de passe invalide")
        try:
            added = hostsfile.apply(ws.load(), password)
        except hostsfile.NeedPassword as e:
            return {"added": [], "need_password": True, "message": str(e)}
        except hostsfile.HostsError as e:
            raise HTTPException(400, str(e))
        if added:
            ws.update(lambda st: journal_mod.add_entry(
                st, "note", f"{hostsfile.HOSTS_PATH} : {', '.join(added)}", phase="recon"))
        return {"added": added, "need_password": False, "message": ""}

    @app.post("/api/workspaces/{name}/hosts/scope", dependencies=[api])
    def hosts_to_scope(name: str, body: HostsScope):
        """Met dans le scope les noms trouvés sur une IP du scope (DarkTrust vu par rdp-ntlm-info…)."""
        ws = ws_or_404(name)
        added: list[str] = []

        def apply(st):
            added.extend(hostsfile.add_to_scope(st, body.names))
            if added:
                journal_mod.add_entry(st, "note", f"Scope : {', '.join(added)} ajouté(s) (noms trouvés par les scans)",
                                      phase="recon")
        ws.update(apply)
        return {"added": added, "scope": ws.load().scope}

    @app.patch("/api/workspaces/{name}", dependencies=[api])
    def patch_ws(name: str, body: WorkspacePatch):
        ws = ws_or_404(name)
        try:
            domain = validate_host(body.domain) if body.domain else body.domain
            scope = [validate_scope_entry(s) for s in body.scope] if body.scope is not None else None
            exclude = [validate_scope_entry(s) for s in body.exclude] if body.exclude is not None else None
            header = validate_header(body.header) if body.header is not None else None
            if exclude:
                check_target_not_excluded(ws.load().target, exclude)
        except ValueError as e:
            raise HTTPException(400, str(e))

        if body.rate_limit is not None and not 0 <= body.rate_limit <= 1000:
            raise HTTPException(400, "Débit : entre 0 (aucune limite) et 1000 requêtes/s")
        if body.ai_objective is not None and len(body.ai_objective) > 300:
            raise HTTPException(400, "Objectif : 300 caractères au plus")
        if body.recon_every_days is not None and body.recon_every_days not in (0, 1, 3, 7, 14, 30):
            raise HTTPException(400, "Recon planifiée : 0, 1, 3, 7, 14 ou 30 jours")
        try:
            wifi_scope = wifi.validate_scope(body.wifi_scope) if body.wifi_scope is not None else None
            cloud_scope = cloud.validate_scope(body.cloud_scope) if body.cloud_scope is not None else None
            osint_scope = osint.validate_scope(body.osint_scope) if body.osint_scope is not None else None
        except ValueError as e:
            raise HTTPException(400, str(e))
        wifi_target = None
        if body.wifi_target is not None:
            b = wifi.norm_mac(str(body.wifi_target.get("bssid", "")))
            if body.wifi_target and not wifi.is_mac(b):
                raise HTTPException(400, "Réseau visé : choisis un BSSID valide dans le tableau")
            wifi_target = {"bssid": b, "channel": str(body.wifi_target.get("channel", "")),
                           "essid": str(body.wifi_target.get("essid", ""))[:32]} if body.wifi_target else {}

        def apply(st):
            if body.quests_on is not None:
                st.quests_on = body.quests_on
            if body.ai_mode is not None:
                st.ai_mode = body.ai_mode
            if body.ai_objective is not None and body.ai_objective.strip() != st.ai_objective:
                st.ai_objective = body.ai_objective.strip()
                st.ai_steps = []          # nouvel objectif : le pas à pas repart de zéro
            if body.rate_limit is not None:
                st.rate_limit = round(body.rate_limit, 3)
            if body.recon_every_days is not None:
                st.recon_every_days = body.recon_every_days
            if body.notes is not None:
                st.notes = body.notes
            if scope is not None:
                st.scope = scope or [st.target]
            if domain is not None:
                apply_domain(st, domain)      # scope + URLs sur le nom (http://box.htb)
            if body.lhost is not None:
                st.lhost = body.lhost
            if body.mode is not None:
                st.mode = body.mode
            if exclude is not None:
                st.exclude = exclude
            if header is not None:
                st.header = header
            if wifi_scope is not None:
                st.wifi_scope = wifi_scope
            if wifi_target is not None:
                st.wifi_target = wifi_target
            if cloud_scope is not None:
                st.cloud_scope = cloud_scope
            if osint_scope is not None:
                st.osint_scope = osint_scope
        if body.mode is not None and body.mode not in MODES:
            raise HTTPException(400, "Mode : ctf, reel ou bounty")
        return ws.update(apply)

    # ── Jobs ──────────────────────────────────────────────────────────────────
    def resolve_values(ws: Workspace, req: RunRequest) -> dict[str, str]:
        st = ws.load()
        ctx = {**wordlists.resolve_defaults(load_registry().defaults), "target": st.target, "domain": st.domain,
               "subdomains_file": str(ws.subdomains_file), "urls_file": str(ws.urls_file), "ws_dir": str(ws.dir),
               "lhost": st.lhost or detect_lhost(),
               "url": st.urls[0] if st.urls else f"http://{st.domain or st.target}"}
        # Liste d'utilisateurs : celle de la cible dès qu'elle existe (sauf pour kerbrute,
        # qui sert justement à la remplir à partir d'une grosse wordlist)
        if req.tool != "kerbrute-users" and all_users(st):
            ctx["wordlist_users"] = str(ws.users_file)
        if ws.osint_passwords_file.exists():
            ctx["wordlist_passwords"] = str(ws.osint_passwords_file)
        # Wi-Fi : interfaces par défaut, et le réseau visé (choisi dans le tableau des réseaux)
        tgt = st.wifi_target or {}
        ctx.update({"bssid": tgt.get("bssid", ""), "channel": tgt.get("channel", ""), "essid": tgt.get("essid", "")})
        if st.wifi_captures:
            ctx["capture"] = st.wifi_captures[-1]
        ctx.update(cloud_defaults(ws, st))
        ctx.update(osint_defaults(st))
        ctx["docs_dir"] = docs_dir(ws)
        if req.tool.startswith("defaultcreds-"):
            kind = req.tool.removeprefix("defaultcreds-")
            if kind in defaultcreds.HYDRA_CREDS:
                ctx[f"defaultcreds_{kind}"] = str(defaultcreds.ensure_combo_file(ws.dir, kind))
        ctx.update({k: v for k, v in req.values.items() if v is not None and k not in AUTO_VARS})
        # Un spray sur la wordlist géante par défaut verrouillerait des comptes au hasard
        generic = wordlists.entry_for_path(ctx.get("wordlist_users", ""))
        if req.tool == "nxc-spray" and (ctx.get("wordlist_users") == load_registry().defaults.get("wordlist_users")
                                        or (generic and generic["kind"] == "users")):
            raise HTTPException(400, "Spraying : trouve d'abord des utilisateurs (kerbrute, rpcclient, NetExec) "
                                     "ou indique ta propre liste, pas une wordlist géante")
        if not ws.subdomains_file.exists():
            ws.update(lambda _st: None)          # workspace d'avant le mode bug bounty : crée les listes
        return ctx

    def cloud_defaults(ws: Workspace, st) -> dict[str, str]:
        """Valeurs par défaut de l'onglet Cloud : tirées du scope et de ce qui a déjà été trouvé."""
        kinds = {e: cloud.kind_of(e) for e in st.cloud_scope}
        domains = [e for e, k in kinds.items() if k == "domain"]
        tenants = [t for t in st.cloud_tenants if t.get("tenant_id") and cloud.tenant_allowed(st, t["tenant_id"])]
        buckets = [a["name"] for a in st.cloud_assets
                   if a.get("platform") == "aws" and a.get("name") and cloud.bucket_allowed(st, a["name"])]
        return {"cloud_domain": domains[0] if domains else st.domain,
                "cloud_keyword": sorted(cloud.keywords(st))[0] if cloud.keywords(st) else "",
                "cloud_tenant": tenants[0]["tenant_id"] if tenants else next(
                    (e for e, k in kinds.items() if k in ("tenant", "domain")), ""),
                "bucket": buckets[0] if buckets else "",
                "pacu_session": re.sub(r"[^A-Za-z0-9_.-]", "-", f"chocoscan-{ws.name}")[:40]}

    def docs_dir(ws: Workspace) -> str:
        """Dossier où déposer les documents publiés du client (affiché avec ~ pour rester lisible)."""
        d = ws.dir / "documents"
        d.mkdir(exist_ok=True)
        home = str(Path.home())
        return "~" + str(d)[len(home):] if str(d).startswith(home + os.sep) else str(d)

    def osint_defaults(st) -> dict[str, str]:
        domains = [e for e in st.osint_scope if osint.kind_of(e) == "domain"]
        orgs = [e.split("/", 1)[1] for e in st.osint_scope if osint.kind_of(e) == "github"]
        return {"osint_domain": domains[0] if domains else st.domain, "github_org": orgs[0] if orgs else "",
                "email": next((e["email"] for e in st.osint_emails if osint.email_allowed(st, e["email"])), ""),
                "osint_hosts": osint.default_hosts(st),
                "company": (domains[0] if domains else st.domain or "").split(".")[0].capitalize()}

    def peas_warnings(tool: Tool, values: dict) -> list[str]:
        """Servir linpeas : le dossier configuré n'existe pas ou est vide -> la cible recevrait des 404."""
        if "peas_dir" not in tool.variables:
            return []
        raw = str(values.get("peas_dir", ""))
        d = Path(os.path.expanduser(raw))
        if not d.is_dir():
            return [f"Le dossier {raw} n'existe pas : crée-le et mets-y linpeas.sh / winPEAS.exe "
                    "(github.com/peass-ng/PEASS-ng/releases), sinon la cible n'aura que des erreurs 404."]
        if not any(f.name.lower().startswith(("linpeas", "winpeas")) for f in d.iterdir() if f.is_file()):
            return [f"Aucun linpeas.sh ni winPEAS dans {raw} : télécharge-les depuis "
                    "github.com/peass-ng/PEASS-ng/releases avant de les servir."]
        return []

    def set_out(values: dict, out_base: Path, preview: bool = False) -> None:
        """{out} et, pour les outils qui veulent un dossier + un nom (Prowler), {out_dir} / {out_name}."""
        values["out"] = "<job>" if preview else str(out_base)
        values["out_dir"] = "<dossier du job>" if preview else str(out_base.parent)
        values["out_name"] = "<job>" if preview else out_base.name

    # ── Débit max du programme (bug bounty) : un seul outil à la fois touche la cible ──
    # Chaque outil est réglé sur tout le débit : deux en parallèle le doubleraient.
    rate_locks: dict[str, asyncio.Lock] = {}
    fuzzing: set[str] = set()                 # workspaces où une série du Repeater est en cours

    def max_rate(st, mode: str = "") -> float:
        """Débit à tenir (0 = aucun) : celui du programme, même si ce lancement choisit un autre mode."""
        return st.rate_limit if "bounty" in (st.mode, mode) else 0

    def rate_lock(ws: Workspace) -> asyncio.Lock:
        return rate_locks.setdefault(ws.name, asyncio.Lock())

    def rate_user(ws: Workspace) -> str:
        """Nom de l'outil en cours qui utilise déjà le débit du programme ("" si libre)."""
        if ws.name in fuzzing:
            return "la série du Repeater"
        tools = load_registry().tools
        return next((j.tool_name for j in list(jobs.jobs.values())
                     if j.workspace == ws.name and jobs.active(j)
                     and (j.tool.startswith("check-") or (j.tool in tools and ratelimit.counts(tools[j.tool])))), "")

    def rate_busy(ws: Workspace, st) -> str:
        """Message si le débit est déjà pris, sinon ""."""
        who = rate_user(ws) or ("un playbook" if rate_lock(ws).locked() else "")
        return who and (f"Débit max du programme ({st.rate_limit:g} req/s) déjà utilisé par {who} : "
                        "attends sa fin ou arrête-le, sinon le total dépasserait la limite.")

    @asynccontextmanager
    async def rate_turn(ws: Workspace, tool: Tool, run_):
        """Playbooks : attend que le débit soit libre, et le garde le temps de lancer l'outil."""
        if not max_rate(ws.load()) or not ratelimit.counts(tool):
            yield
            return
        async with rate_lock(ws):
            while run_.status == "running" and rate_user(ws):
                await asyncio.sleep(0.2)
            yield

    @app.post("/api/workspaces/{name}/jobs", dependencies=[api])
    async def run(name: str, req: RunRequest):
        ws = ws_or_404(name)
        try:
            tool = load_registry().get(req.tool)
        except KeyError as e:
            raise HTTPException(404, str(e))
        values = resolve_values(ws, req)
        if "http_port" in tool.variables:
            # Le port voulu (défaut ou saisi) peut déjà être pris, souvent par l'interface
            # elle-même (chocoscan gui) ou un autre serveur déjà lancé : on bascule sur le
            # premier port libre plutôt que de laisser l'outil planter (« Address already in use »).
            try:
                wanted = int(values.get("http_port") or 0)
            except ValueError:
                wanted = 0
            if 0 < wanted < 65536 and not shells_mod.port_is_free(wanted):
                values["http_port"] = str(shells_mod.next_port([], preferred=wanted))
        out_base = jobs.new_out_base(ws, tool)
        set_out(values, out_base, req.preview)
        st = ws.load()
        mode = req.mode or st.mode
        if tool.noisy and quiet(mode) and not (req.force or req.preview):
            raise HTTPException(409, f"{tool.name} est bruyant : dans ce mode, confirme pour le lancer")
        try:
            check_scope({k: values.get(k, "") for k in tool.variables}, st.scope, st.exclude)
            if tool.phase == "wifi":
                wifi.check_values(set(tool.variables), values, st)
            if tool.phase == "cloud" or tool.access:
                cloud.check_values(tool, values, st, mode)
            if tool.phase == "osint" or tool.nobounty:
                osint.check_values(tool, values, st, mode)
            options = fuzzext.auto_options(tool, st, values.get("url", ""), req.options)
            rate = max_rate(st, mode)
            argv = build_argv(tool, values, options, mode, st.header, rate, force_rate=bool(rate))
            picked = selected_options(tool, options)
            too_fast = ratelimit.problem(tool, picked, shlex.split(mode_args(tool, mode)), rate)
        except PermissionError as e:
            raise HTTPException(403, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))
        # Pivot : quand un tunnel est debout et le routage actif, l'outil sort par le
        # tunnel (proxychains sur la conf du workspace) au lieu de partir en direct.
        pivot_notes: list[str] = []
        if pivot_mod.should_route(tool.id, tool.phase):
            pv = pivot_view(ws)
            if pv["route_tools"]:
                argv, pivot_notes = pivot_mod.through_tunnel(
                    ws, argv, pv["socks"], kind=pv["kind"], which=shutil.which)
        if req.preview:
            return {"command": shlex.join(argv), "installed": tool.installed,
                    # outil lancé dans Kali (WSL) : ses listes sont dans Kali, on ne peut pas les vérifier d'ici
                    "warnings": ([] if tool.via_wsl else wordlists.check_values(
                        {k: values.get(k, "") for k in tool.variables}) + peas_warnings(tool, values))
                    + pivot_notes + ratelimit.notes(tool, picked, rate),
                    "too_fast": too_fast,          # la fenêtre demande confirmation
                    # Fuzzing : extensions qui collent à la techno du site (la fenêtre coche la case)
                    "suggest": fuzzext.suggest(tool, st, values.get("url", "")) if "url" in tool.variables else None}
        if too_fast and not req.force:
            raise HTTPException(409, f"{too_fast} Confirme pour le lancer quand même.")
        if not tool.via_wsl:              # Kali (WSL) : ses listes sont dans Kali, invisibles d'ici
            try:
                wordlists.check_or_refuse({k: values.get(k, "") for k in tool.variables})
            except ValueError as e:
                raise HTTPException(400, str(e))
        if not tool.installed:
            raise HTTPException(400, f"{tool.needs} n'est pas installé")
        shared = bool(rate) and ratelimit.counts(tool)
        if shared and (busy := rate_busy(ws, st)):
            raise HTTPException(409, busy)
        try:
            async with rate_lock(ws) if shared else contextlib.nullcontext():
                job = await jobs.start(ws, tool, argv, out_base, extra_env=job_env(ws, tool))
        except RuntimeError as e:
            raise HTTPException(400, str(e))
        return job.to_dict()

    # ── Wi-Fi ─────────────────────────────────────────────────────────────────
    @app.get("/api/workspaces/{name}/wifi", dependencies=[api])
    def wifi_view(name: str):
        """Réseaux connus + ceux du scan en cours (CSV d'airodump-ng relu à chaque appel)."""
        ws = ws_or_404(name)
        st = ws.load()
        live = []
        csv_file = wifi.latest_csv(ws.jobs_dir) if ws.jobs_dir.exists() else None
        if csv_file is not None:
            try:
                live = wifi.parse_airodump_csv(csv_file.read_text(errors="replace", encoding="utf-8"))
            except OSError:
                live = []
        if live:                       # scan en cours : le tableau (et le scope par ESSID) suit en direct
            st = ws.update(lambda s: wifi.merge_networks(s, live))
        networks = [dict(n) for n in st.wifi_networks]
        for n in networks:
            n["in_scope"] = wifi.bssid_allowed(st, n["bssid"]) or (n.get("essid", "") in st.wifi_scope and bool(n.get("essid")))
        return {"networks": networks[:wifi.MAX_NETWORKS], "scope": st.wifi_scope, "target": st.wifi_target,
                "captures": [{"path": c, "name": Path(c).name, "exists": Path(c).exists()} for c in st.wifi_captures]}

    @app.get("/api/wifi/subnet", dependencies=[api])
    def wifi_subnet(iface: str = "wlan0"):
        """Réseau de la carte une fois connectée (ex : 192.168.1.0/24), pour en faire une cible."""
        if not wifi.IFACE_RE.match(iface):
            raise HTTPException(400, "Interface invalide")
        import ipaddress
        import subprocess
        try:
            out = subprocess.run(["ip", "-o", "-4", "addr", "show", "dev", iface],
                                 capture_output=True, text=True, timeout=5, encoding="utf-8", errors="replace").stdout
        except (OSError, subprocess.TimeoutExpired):
            out = ""
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", out)
        if not m:
            raise HTTPException(404, f"{iface} n'a pas d'adresse IPv4 : connecte-toi d'abord au réseau")
        net = ipaddress.ip_interface(m.group(1)).network
        if net.prefixlen < 22:                       # trop grand pour un premier scan : on garde le /24
            net = ipaddress.ip_interface(f"{m.group(1).split('/')[0]}/24").network
        return {"iface": iface, "address": m.group(1), "subnet": str(net)}

    # ── Cloud ─────────────────────────────────────────────────────────────────
    @app.get("/api/workspaces/{name}/cloud", dependencies=[api])
    def cloud_view(name: str):
        """Scope, identités vérifiées, tenants, buckets et rapports de l'onglet Cloud."""
        ws = ws_or_404(name)
        st = ws.load()
        now = time.time()
        idents = []
        for profile, ident in (st.cloud_identity.get("aws") or {}).items():
            ok, why = cloud.identity_status(st, "aws", profile, now)
            idents.append({"provider": "aws", "profile": profile, **ident, "ok": ok, "why": why})
        if st.cloud_identity.get("azure"):
            ok, why = cloud.identity_status(st, "azure", now=now)
            idents.append({"provider": "azure", **st.cloud_identity["azure"], "ok": ok, "why": why})
        tenants = [{**t, "in_scope": cloud.tenant_allowed(st, t.get("tenant_id") or t.get("domain", ""))}
                   for t in st.cloud_tenants]
        assets = [{**a, "in_scope": cloud.bucket_allowed(st, a.get("name", ""))} for a in st.cloud_assets]
        sev = [f.severity for f in st.findings if f.source == "prowler"]
        reports = [{"file": p.name, "ts": p.stat().st_mtime} for p in cloud.latest(ws.jobs_dir, "*-prowler-*.html")[:10]]
        exports = [{"file": p.name, "ts": p.stat().st_mtime} for p in cloud.latest(ws.jobs_dir, "*-azurehound-*.json")[:10]]
        return {"scope": st.cloud_scope, "kinds": {e: cloud.kind_of(e) for e in st.cloud_scope},
                "keywords": sorted(cloud.keywords(st)), "identities": idents, "tenants": tenants, "assets": assets,
                "prowler": {s: sev.count(s) for s in cloud.SEVERITIES if s in sev}, "reports": reports,
                "exports": exports, "roadrecon_db": (ws.jobs_dir / "roadrecon.db").exists(),
                "roadrecon_token": (ws.jobs_dir / ".roadtools_auth").exists()}

    @app.get("/api/workspaces/{name}/cloud/file", dependencies=[api])
    def cloud_file(name: str, file: str):
        """Télécharge un rapport Prowler (HTML) ou un export AzureHound (JSON) du workspace."""
        ws = ws_or_404(name)
        if not re.match(r"^[A-Za-z0-9_.-]{1,200}\.(html|json)\Z", file) or not (
                "-prowler-" in file or "-azurehound-" in file):
            raise HTTPException(400, "Fichier invalide")
        f = ws.jobs_dir / file
        if not f.is_file():
            raise HTTPException(404, "Fichier introuvable")
        # Téléchargé (jamais affiché ici) : le rapport contient des noms de ressources du client
        return FileResponse(f, filename=file, media_type="application/octet-stream",
                            headers={"Content-Security-Policy": "sandbox"})

    # ── OSINT ─────────────────────────────────────────────────────────────────
    @app.get("/api/workspaces/{name}/osint", dependencies=[api])
    def osint_view(name: str):
        """Scope, adresses, format des identifiants, messagerie, infrastructure, noms et métadonnées."""
        ws = ws_or_404(name)
        st = ws.load()
        emails = [{**e, "in_scope": osint.email_allowed(st, e["email"]),
                   "person": e["email"].split("@")[0] not in osint.GENERIC} for e in st.osint_emails]
        known = {u.name.lower() for u in st.users}
        people = osint.person_locals(st)
        return {"scope": st.osint_scope, "kinds": {e: osint.kind_of(e) for e in st.osint_scope},
                "domains": sorted({e for e in st.osint_scope if osint.kind_of(e) == "domain"} | ({st.domain} if st.domain else set())),
                "emails": emails, "format": osint.detect_format([e["email"] for e in emails if e["in_scope"]]),
                "people": len(people), "people_new": len([p for p in people if p not in known]),
                "mail": list(st.osint_mail.values()), "formats": osint.FORMATS,
                "infra": sorted(st.osint_infra.values(), key=lambda h: (h.get("private", False), h.get("country", ""), h.get("ip", ""))),
                "countries": osint.country_summary({k: v for k, v in st.osint_infra.items() if not v.get("private")}),
                "names": st.osint_names, "meta": st.osint_meta, "docs_dir": docs_dir(ws),
                "defaults": {**osint_defaults(st), "docs_dir": docs_dir(ws)}}

    @app.post("/api/workspaces/{name}/osint/users", dependencies=[api])
    def osint_users(name: str, body: OsintUsers):
        """Ajoute des identifiants probables à la liste d'utilisateurs (kerbrute, spraying, AS-REP…)."""
        ws = ws_or_404(name)
        if body.names is not None and len(body.names) > osint.MAX_NAMES:
            raise HTTPException(400, f"{osint.MAX_NAMES} noms au plus")
        try:
            names = osint.generate(body.names or [], body.format) if body.names else []
        except ValueError as e:
            raise HTTPException(400, str(e))
        from chocoscan.workspace import DomUser, merge_users
        added = {}

        def apply(st):
            users = list(names) + (osint.person_locals(st) if body.from_emails else [])
            added["n"] = merge_users(st, [DomUser(name=u, source="osint") for u in users])
            added["total"] = len(users)
        ws.update(apply)
        return {"added": added["n"], "total": added["total"], "sample": names[:5]}

    @app.post("/api/workspaces/{name}/osint/passwords", dependencies=[api])
    def osint_passwords(name: str, body: OsintPasswords):
        """Mots de passe candidats (nom de la box/société, employés trouvés) : proposition, pas
        des identifiants confirmés ; prêts pour un spray (nxc, hydra)."""
        if body.keywords and len(body.keywords) > osint.MAX_PASSWORD_WORDS:
            raise HTTPException(400, f"{osint.MAX_PASSWORD_WORDS} mots-clés au plus")
        if body.names and len(body.names) > osint.MAX_NAMES:
            raise HTTPException(400, f"{osint.MAX_NAMES} noms au plus")
        pwds = osint.passwords(body.keywords or [], body.names or [])
        ws = ws_or_404(name)
        ws.osint_passwords_file.write_text("\n".join(pwds) + ("\n" if pwds else ""), encoding="utf-8")
        return {"added": len(pwds), "sample": pwds[:8]}

    # ── Playbooks ─────────────────────────────────────────────────────────────
    async def launch(ws: Workspace, tool, overrides: dict[str, str], options: list[str] | None = None):
        """Lance un outil pour un playbook (mêmes contrôles de scope qu'un clic)."""
        values = resolve_values(ws, RunRequest(tool=tool.id, values=overrides))
        out_base = jobs.new_out_base(ws, tool)
        set_out(values, out_base)
        st = ws.load()
        check_scope({k: values.get(k, "") for k in tool.variables}, st.scope, st.exclude)
        if tool.phase == "cloud" or tool.access:
            cloud.check_values(tool, values, st, st.mode)
        if tool.phase == "osint" or tool.nobounty:
            osint.check_values(tool, values, st, st.mode)
        if not tool.via_wsl:
            wordlists.check_or_refuse({k: values.get(k, "") for k in tool.variables})
        options = fuzzext.auto_options(tool, st, values.get("url", ""), options)
        argv = build_argv(tool, values, options, st.mode, st.header, st.rate_limit)
        if pivot_mod.should_route(tool.id, tool.phase):
            pv = pivot_view(ws)
            if pv["route_tools"]:
                argv, _notes = pivot_mod.through_tunnel(
                    ws, argv, pv["socks"], kind=pv["kind"], which=shutil.which)
        return await jobs.start(ws, tool, argv, out_base, extra_env=job_env(ws, tool))

    runner = PlaybookRunner(jobs, launch, rate_turn)
    app.state.runner = runner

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
            return runner.start(ws, reg.playbooks[pb_id], reg.tools, cred_id).to_dict()
        except RuntimeError as e:
            raise HTTPException(409, str(e))

    # ── Pilote automatique ───────────────────────────────────────────────────
    async def wait_cves(ws: Workspace) -> None:
        task = lookups.get(ws.name)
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
            return runner.start_task(ws, run_, lambda r: autopilot.run(runner, ws, reg, r, wait_cves,
                                                                       build_report)).to_dict()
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
        pv = pivot_view(ws)
        if pv["route_tools"]:
            argv, _notes = pivot_mod.through_tunnel(ws, argv, pv["socks"], kind=pv["kind"], which=shutil.which)
        Path(f"{out_base}.check.json").parent.mkdir(parents=True, exist_ok=True)
        Path(f"{out_base}.check.json").write_text(json.dumps(
            {"cve": vuln.id, "host": f.host, "port": f.port, "confirm": check.confirm}), encoding="utf-8")
        if max_rate(st) and (busy := rate_busy(ws, st)):
            raise ValueError(busy)
        async with rate_lock(ws) if max_rate(st) else contextlib.nullcontext():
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

    # ── Exploits publics (copie locale d'Exploit-DB) ─────────────────────────
    @app.get("/api/workspaces/{name}/exploits", dependencies=[api])
    def list_exploits(name: str):
        return exploits.list_files(ws_or_404(name))

    @app.post("/api/workspaces/{name}/exploits", dependencies=[api])
    def fetch_exploit(name: str, body: ExploitRequest):
        ws = ws_or_404(name)
        try:
            info = exploits.fetch(ws, body.edb.strip().upper().removeprefix("EDB-"))
        except FileNotFoundError as e:
            raise HTTPException(404, str(e))
        except (ValueError, OSError, subprocess.SubprocessError) as e:
            raise HTTPException(400, str(e))
        if info.get("kept"):
            return info
        ws.update(lambda st: journal_mod.add_entry(
            st, "note", f"Exploit EDB-{info['edb']} copié : {info['name']}", detail=info["path"], phase="exploits"))
        jobs.publish({"type": "state", "workspace": ws.name})
        return info

    @app.get("/api/workspaces/{name}/exploits/{filename}", dependencies=[api], response_class=PlainTextResponse)
    def read_exploit(name: str, filename: str):
        try:
            return exploits.read(ws_or_404(name), filename)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except FileNotFoundError:
            raise HTTPException(404, "Fichier introuvable")

    @app.put("/api/workspaces/{name}/exploits/{filename}", dependencies=[api])
    def save_exploit_script(name: str, filename: str, body: ScriptSaveBody):
        """Crée ou enregistre un script / PoC dans `exploits/` du workspace."""
        ws = ws_or_404(name)
        try:
            return exploits.save_script(ws, filename, body.content)
        except (ValueError, OSError) as e:
            raise HTTPException(400, str(e))

    @app.delete("/api/workspaces/{name}/exploits/{filename}", dependencies=[api])
    def delete_exploit_script(name: str, filename: str):
        ws = ws_or_404(name)
        try:
            exploits.delete_script(ws, filename)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except FileNotFoundError:
            raise HTTPException(404, "Fichier introuvable")
        return {"ok": True}

    # ── Placard à CVE (PoC GitHub, commun à toutes les cibles) ───────────────
    @app.get("/api/placard", dependencies=[api])
    def placard_list(cve: str = ""):
        try:
            return placard.entries(cve)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.get("/api/placard/search", dependencies=[api])
    def placard_search(q: str):
        """Cherche des dépôts GitHub pour une CVE ou un produit. Ne télécharge aucun code."""
        try:
            return placard.search(q)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except OSError as e:
            raise HTTPException(502, f"GitHub injoignable : {e}")

    @app.post("/api/placard", dependencies=[api])
    def placard_add(body: PlacardAdd):
        """Télécharge un dépôt, un dossier, un fichier ou un gist et le range. N'exécute rien."""
        try:
            return placard.add(body.url, body.cve, body.note)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except OSError as e:
            raise HTTPException(502, f"Téléchargement impossible : {e}")

    @app.get("/api/placard/{entry_id}/file", dependencies=[api], response_class=PlainTextResponse)
    def placard_file(entry_id: str, path: str):
        try:
            return placard.read(entry_id, path)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except FileNotFoundError:
            raise HTTPException(404, "Fichier introuvable")

    @app.delete("/api/placard/{entry_id}", dependencies=[api])
    def placard_remove(entry_id: str):
        try:
            placard.remove(entry_id)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except FileNotFoundError:
            raise HTTPException(404, "PoC introuvable dans le placard")
        return {"ok": True}

    @app.post("/api/workspaces/{name}/placard", dependencies=[api])
    def placard_copy(name: str, body: PlacardCopy):
        """Copie un fichier du placard dans `exploits/` de la cible, sans droit d'exécution."""
        ws = ws_or_404(name)
        try:
            info = placard.copy_to(ws, body.id, body.path)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except FileNotFoundError:
            raise HTTPException(404, "Fichier introuvable")
        if info.get("kept"):
            return info
        ws.update(lambda st: journal_mod.add_entry(
            st, "note", f"PoC GitHub copié : {info['name']} ({info['source']})",
            detail=f"{info['path']}\n{info['url']}", phase="exploits"))
        jobs.publish({"type": "state", "workspace": ws.name})
        return info

    async def _run_script_job(ws, st, filename: str, args: str, interpreter: str) -> dict:
        """Lance un script du workspace comme un job (sans shell, routé par le pivot si actif) —
        partagé par l'Atelier Scripts et « Tenter l'accès » (même geste, exploit EDB ou non)."""
        vars_map = {
            "target": st.target,
            "domain": st.domain,
            "url": st.urls[0] if st.urls else f"http://{st.domain or st.target}",
            "lhost": st.lhost or detect_lhost(),
            "lport": load_registry().defaults.get("lport", "4444"),
            "ws_dir": str(ws.dir),
        }
        try:
            argv = exploits.build_run_argv(ws, filename, args, interpreter, vars_map)
        except FileNotFoundError:
            raise HTTPException(404, "Fichier introuvable")
        except ValueError as e:
            raise HTTPException(400, str(e))
        pv = pivot_view(ws)
        if pv["route_tools"]:
            argv, _notes = pivot_mod.through_tunnel(ws, argv, pv["socks"], kind=pv["kind"], which=shutil.which)
        tool = Tool(id=f"script-{re.sub(r'[^a-z0-9_.-]', '-', filename.lower())[:36]}",
                    name=f"Script : {filename}", phase="exploits", cmd=shlex.join(argv))
        out_base = jobs.new_out_base(ws, tool)
        try:
            job = await jobs.start(ws, tool, argv, out_base, extra_env=job_env(ws, tool))
        except RuntimeError as e:
            raise HTTPException(400, str(e))
        return job.to_dict()

    @app.post("/api/workspaces/{name}/exploits/{filename}/run", dependencies=[api])
    async def run_exploit_script(name: str, filename: str, body: ScriptRunBody):
        """Lance un script du workspace comme un job (sans shell, routé par le pivot si actif)."""
        ws = ws_or_404(name)
        return await _run_script_job(ws, ws.load(), filename, body.args, body.interpreter)

    # ── Accès initial : choisir et adapter l'exploit ─────────────────────────
    def _access_lhost_lport(st) -> tuple[str, str]:
        return (st.lhost or detect_lhost(), str(load_registry().defaults.get("lport", "4444")))

    @app.get("/api/workspaces/{name}/access/plan", dependencies=[api])
    def access_plan(name: str):
        """Les failles à exploiter, classées, avec pour chacune ses exploits candidats et le bloc Metasploit prêt à coller."""
        ws = ws_or_404(name)
        st = ws.load()
        lhost, lport = _access_lhost_lport(st)
        ctx = access.MsfContext(lhost=lhost, lport=lport)
        return {"targets": access.plan(st, load_known(), ctx), "lhost": lhost, "lport": lport}

    @app.get("/api/workspaces/{name}/access/advice", dependencies=[api])
    def access_advice(name: str, cve: str, host: str, port: int):
        """Le détail « accès » d'une seule faille : exploits candidats et bloc Metasploit prêt à coller."""
        ws = ws_or_404(name)
        st = ws.load()
        f = next((f for f in st.findings if f.source == "cve" and f.cve == cve and f.host == host
                  and f.port == port), None)
        if f is None:
            raise HTTPException(404, "Faille introuvable")
        lhost, lport = _access_lhost_lport(st)
        ctx = access.MsfContext(rhost=f.host or "", rport=f.port, lhost=lhost, lport=lport)
        return access.advise(f, load_known().get(cve), ctx)

    async def _msf_launch_job(ws, st, module: str, rhost: str, rport: int | None) -> dict:
        """Ouvre msfconsole sur le module proposé, options déjà posées (job interactif, pty) :
        évite de retaper le bloc à la main. Rien n'est lancé tout seul — l'exploit (`run`) reste
        à taper dans la console qui s'ouvre. Partagé par le bouton dédié et « Tenter l'accès »."""
        if not shutil.which("msfconsole"):
            raise HTTPException(400, "msfconsole n'est pas installé (paquet metasploit-framework)")
        rhost = rhost or st.target
        try:
            check_scope({"target": rhost}, st.scope, st.exclude)
        except (ValueError, PermissionError) as e:
            raise HTTPException(400, str(e))
        lhost, lport = _access_lhost_lport(st)
        ctx = access.MsfContext(rhost=rhost, rport=rport, lhost=lhost, lport=lport)
        try:
            argv = access.msf_launch_argv(module, ctx)
        except ValueError as e:
            raise HTTPException(400, str(e))
        tool = Tool(id="msf-launch", name=f"Metasploit : {module}", phase="access", cmd=shlex.join(argv))
        out_base = jobs.new_out_base(ws, tool)
        try:
            job = await jobs.start(ws, tool, argv, out_base, extra_env=job_env(ws, tool), use_pty=True)
        except RuntimeError as e:
            raise HTTPException(400, str(e))
        return job.to_dict()

    @app.post("/api/workspaces/{name}/access/msf/launch", dependencies=[api])
    async def access_msf_launch(name: str, body: MsfLaunchBody):
        ws = ws_or_404(name)
        return await _msf_launch_job(ws, ws.load(), body.module, body.rhost, body.rport)

    def _access_target(st, cve: str, host: str, port: int):
        """La faille visée par CVE+host+port, ou, à défaut, la meilleure cible du plan."""
        if cve:
            f = next((f for f in st.findings if f.source == "cve" and f.cve == cve and f.host == host
                      and f.port == port), None)
            if f is None:
                raise HTTPException(404, "Faille introuvable")
            return f
        lhost, lport = _access_lhost_lport(st)
        targets = access.plan(st, load_known(), access.MsfContext(lhost=lhost, lport=lport))
        if not targets:
            raise HTTPException(400, "Aucune cible à tenter automatiquement : cherche à la main (onglet Vulnérabilités)")
        top = targets[0]
        f = next((f for f in st.findings if f.source == "cve" and f.cve == top["cve"] and f.host == top["host"]
                  and f.port == top["port"]), None)
        if f is None:
            raise HTTPException(404, "Faille introuvable")
        return f

    @app.post("/api/workspaces/{name}/access/attempt", dependencies=[api])
    async def access_attempt(name: str, body: AccessAttemptBody):
        """Tente l'accès initial en un clic : prend le meilleur exploit candidat de la faille
        donnée (ou, à défaut, la meilleure cible du plan) et le lance directement — module
        Metasploit (msfconsole ouvert, « run » reste à taper) ou exploit Exploit-DB (récupéré
        puis lancé comme un script, même geste que l'Atelier). Une faille sans exploit local
        (seulement un lien externe) est refusée : à faire à la main (« Adapter l'exploit »)."""
        ws = ws_or_404(name)
        st = ws.load()
        f = _access_target(st, body.cve, body.host, body.port)
        cands = access.candidates(f, load_known().get(f.cve))
        if not cands:
            raise HTTPException(400, "Aucun exploit candidat repéré pour cette faille")
        best = cands[0]
        if best.kind == "metasploit":
            job = await _msf_launch_job(ws, st, best.ref, f.host or st.target, f.port)
            return {"kind": "metasploit", "module": best.ref, **job}
        if best.kind == "edb":
            try:
                info = exploits.fetch(ws, best.ref)
            except FileNotFoundError as e:
                raise HTTPException(404, str(e))
            except (ValueError, OSError, subprocess.SubprocessError) as e:
                raise HTTPException(400, str(e))
            job = await _run_script_job(ws, st, info["name"], f.host or st.target, "auto")
            return {"kind": "edb", "edb": best.ref, "file": info["name"], **job}
        raise HTTPException(400, "Cette faille n'a qu'un lien externe (pas un exploit local) : "
                                  "ouvre-le à la main (bouton « Adapter l'exploit »)")

    @app.get("/api/workspaces/{name}/exploits/{filename}/adapt", dependencies=[api])
    def adapt_exploit(name: str, filename: str, host: str = "", port: int = 0, url: str = ""):
        """Lit un exploit déjà copié et repère ce qu'il faut régler (RHOST, LPORT, URL…), valeurs suggérées depuis le workspace."""
        ws = ws_or_404(name)
        st = ws.load()
        try:
            content = exploits.read(ws, filename)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except FileNotFoundError:
            raise HTTPException(404, "Fichier introuvable")
        lhost, lport = _access_lhost_lport(st)
        if not port:                    # l'interface ne le donne pas : celui de la faille qui cite cet EDB
            edb = exploits.describe(exploits.exploit_dir(ws) / filename)["edb"]
            cves = (exploits.origins(ws).get(filename) or {}).get("cves", [])      # ou la CVE du PoC GitHub
            f = next((f for f in access.rank(st.findings)
                      if f.cve in cves or (edb and edb in exploits.edb_ids(f.exploit, f.detail))), None)
            if f:
                host, port = host or f.host, f.port or 0
        ctx = access.AdaptContext(
            rhost=host or st.target, rport=port or None, lhost=lhost, lport=lport,
            url=url or (st.urls[0] if st.urls else ""))
        return access.analyze_script(content, ctx)

    # ── Identifiants ─────────────────────────────────────────────────────────
    @app.post("/api/workspaces/{name}/creds", dependencies=[api])
    def save_cred(name: str, body: CredBody):
        ws = ws_or_404(name)
        if not (body.user.strip() or body.secret.strip()):
            raise HTTPException(400, "Indique au moins un utilisateur ou un secret")
        if body.id and not re.fullmatch(r"[0-9a-f]{8}", body.id):
            raise HTTPException(400, "Identifiant invalide")
        if len(body.secret) > 20000 or len(body.note) > 5000:
            raise HTTPException(400, "Trop long")
        cred = Cred(**{**body.model_dump(), "id": body.id or uuid.uuid4().hex[:8]})

        who = (cred.user or "?") + (f" ({cred.service})" if cred.service else "")

        def apply(st):
            for i, c in enumerate(st.creds):
                if c.id == cred.id:
                    if (c.user, c.secret, c.kind) == (cred.user, cred.secret, cred.kind):
                        cred.access = c.access          # le formulaire ne les renvoie pas
                    st.creds[i] = cred
                    if cred.valid and not c.valid:
                        journal_mod.add_entry(st, "cred", f"Identifiant valide : {who}", phase="access")
                    return
            st.creds.append(cred)
            journal_mod.add_entry(st, "cred", f"Identifiant {'valide ' if cred.valid else ''}noté : {who}",
                                  detail=cred.source)
        ws.update(apply)
        return cred

    @app.delete("/api/workspaces/{name}/creds/{cred_id}", dependencies=[api])
    def delete_cred(name: str, cred_id: str):
        ws = ws_or_404(name)
        ws.update(lambda st: setattr(st, "creds", [c for c in st.creds if c.id != cred_id]))
        return {"ok": True}

    @app.get("/api/workspaces/{name}/creds/{what}.txt", dependencies=[api],
             response_class=PlainTextResponse)
    def export_creds(name: str, what: str):
        """users.txt / passwords.txt alignés ligne à ligne (pour nxc --no-bruteforce)."""
        st = ws_or_404(name).load()
        rows = [c for c in st.creds if c.kind == "mot de passe" and c.valid is not False]
        if what == "users":
            return "\n".join(c.user for c in rows) + "\n"
        if what == "passwords":
            return "\n".join(c.secret for c in rows) + "\n"
        if what == "userlist":
            return "\n".join(all_users(st)) + "\n"
        if what == "hashes":
            return "\n".join(f"{c.user}:{c.secret}" for c in st.creds if "hash" in c.kind) + "\n"
        raise HTTPException(404, "users, passwords ou hashes")

    @app.post("/api/workspaces/{name}/creds/{cred_id}/hashfile", dependencies=[api])
    def cred_hashfile(name: str, cred_id: str, body: HashfileBody):
        """Écrit le hash (ou tous les hashes du même type) dans un fichier.

        S'il n'y a pas de mode hashcat pour ce hash (ex. yescrypt), le fichier est
        quand même produit : l'interface bascule alors sur john (outil john-hash),
        qui reconnaît le format tout seul.
        """
        ws = ws_or_404(name)
        st = ws.load()
        cred = next((c for c in st.creds if c.id == cred_id), None)
        if cred is None:
            raise HTTPException(404, "Identifiant introuvable")
        if "hash" not in cred.kind:
            raise HTTPException(400, "Ce n'est pas un hash")
        mode, label = hashes_mod.detect(cred.secret, cred.kind)
        group = [cred]
        if body.all and mode is not None:
            group = [c for c in st.creds if "hash" in c.kind and hashes_mod.detect(c.secret, c.kind)[0] == mode]
        lines = list(dict.fromkeys(hashes_mod.normalize(c.secret, c.kind) for c in group))
        folder = ws.jobs_dir.parent / "hashes"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / (f"mode-{mode}.hash" if (body.all and mode is not None) else f"{cred.id}.hash")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return {"path": str(path), "mode": str(mode) if mode is not None else "", "label": label, "count": len(lines)}

    @app.post("/api/workspaces/{name}/creds/{cred_id}/keyfile", dependencies=[api])
    def cred_keyfile(name: str, cred_id: str):
        """Écrit une clé privée SSH du workspace avec droits 600 pour l'utiliser avec ssh -i."""
        ws = ws_or_404(name)
        st = ws.load()
        cred = next((c for c in st.creds if c.id == cred_id), None)
        if cred is None:
            raise HTTPException(404, "Identifiant introuvable")
        if not cred.secret.strip():
            raise HTTPException(400, "Clé privée vide")
        folder = ws.dir / "keys"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{cred.id}.key"
        content = cred.secret.replace("\r\n", "\n").rstrip("\n") + "\n"
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_bytes(content.encode("utf-8"))
        tmp.replace(path)
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return {"path": str(path), "user": cred.user}

    @app.post("/api/workspaces/{name}/users", dependencies=[api])
    def add_users(name: str, body: UsersBody):
        ws = ws_or_404(name)
        names = [n.strip() for n in body.names if n.strip()][:5000]
        added = {}
        ws.update(lambda st: added.setdefault("n", merge_users(st, [DomUser(name=n, source="manuel") for n in names])))
        return {"added": added["n"]}

    @app.delete("/api/workspaces/{name}/users/{user}", dependencies=[api])
    def delete_user(name: str, user: str):
        ws = ws_or_404(name)
        ws.update(lambda st: setattr(st, "users", [u for u in st.users if u.name.lower() != user.lower()]))
        return {"ok": True}

    # ── Journal de bord ─────────────────────────────────────────────────────
    @app.post("/api/workspaces/{name}/journal", dependencies=[api], status_code=201)
    def add_entry(name: str, body: EntryBody):
        ws = ws_or_404(name)
        if body.kind not in journal_mod.MANUAL_KINDS:
            raise HTTPException(400, "Type : " + ", ".join(sorted(journal_mod.MANUAL_KINDS)))
        if body.phase and body.phase not in journal_mod.PHASES:
            raise HTTPException(400, "Phase inconnue")
        if len(body.text) > 500 or len(body.detail) > 50000:
            raise HTTPException(400, "Trop long")
        if not (body.text.strip() or body.detail.strip()):
            raise HTTPException(400, "Entrée vide")
        phase, command, job_id = body.phase, "", ""
        if body.job:      # ligne épinglée : on retrouve la commande et la phase du job
            meta = next((j for j in jobs.list_jobs(ws) if j["id"] == body.job), None)
            if meta is None:
                raise HTTPException(404, "Job introuvable")
            job_id, command = meta["id"], meta.get("command", "")
            if not phase:
                try:
                    phase = load_registry().get(meta["tool"]).phase
                except KeyError:
                    phase = ""
        default_phase = {"foothold": "access", "privesc": "post"}.get(body.kind, "")
        text = body.text.strip() or (f"Extrait de {meta['tool_name']}" if body.job else body.detail.strip().splitlines()[0][:120])
        out = {}

        def apply(st):
            p = phase or default_phase
            if body.kind == "pin":
                import time as _t
                p = journal_mod.phase_for_pin(st, p, _t.time())
            out["e"] = journal_mod.add_entry(st, body.kind, text, detail=body.detail.rstrip(),
                                             phase=p, job=job_id, command=command)
        ws.update(apply)
        return out["e"]

    @app.patch("/api/workspaces/{name}/journal/{entry_id}", dependencies=[api])
    def edit_entry(name: str, entry_id: str, body: EntryPatch):
        ws = ws_or_404(name)
        if body.phase and body.phase not in journal_mod.PHASES:
            raise HTTPException(400, "Phase inconnue")
        found = {}

        def apply(st):
            for e in st.journal:
                if e.id == entry_id:
                    if body.text is not None:
                        e.text = body.text[:500]
                    if body.detail is not None:
                        e.detail = body.detail[:50000]
                    if body.phase is not None:
                        e.phase = body.phase
                    found["e"] = e
        ws.update(apply)
        if "e" not in found:
            raise HTTPException(404, "Entrée introuvable")
        return found["e"]

    @app.delete("/api/workspaces/{name}/journal/{entry_id}", dependencies=[api])
    def delete_entry(name: str, entry_id: str):
        ws = ws_or_404(name)
        ws.update(lambda st: setattr(st, "journal", [e for e in st.journal if e.id != entry_id]))
        return {"ok": True}

    @app.get("/api/workspaces/{name}/writeup.md", dependencies=[api], response_class=PlainTextResponse)
    def get_writeup(name: str, style: str = "htb", flags: bool = False):
        ws = ws_or_404(name)
        if style not in ("htb", "pentest"):
            raise HTTPException(400, "style : htb ou pentest")
        reg = load_registry()
        return writeup(ws.load(), jobs.list_jobs(ws), reg.phases, style=style, show_flags=flags,
                       jobs_dir=ws.jobs_dir)

    # ── Pense-bêtes ──────────────────────────────────────────────────────────
    @app.get("/api/docs", dependencies=[api])
    def list_docs():
        out = []
        for doc_id in docs_mod.list_docs():
            d = docs_mod.load(doc_id)
            out.append({"id": doc_id, "title": d["title"], "count": d["count"], "custom": d["custom"]})
        return out

    @app.get("/api/workspaces/{name}/docs/{doc_id}", dependencies=[api])
    def get_doc(name: str, doc_id: str):
        ws = ws_or_404(name)
        try:
            doc = docs_mod.load(doc_id)
        except KeyError:
            raise HTTPException(404, "Document introuvable")
        done_tools = {j["tool"] for j in jobs.list_jobs(ws) if j["status"] == "done"}
        return docs_mod.for_workspace(doc, ws.load(), done_tools)

    @app.put("/api/workspaces/{name}/docs/{doc_id}/items/{item_id}", dependencies=[api])
    def check_item(name: str, doc_id: str, item_id: str, body: CheckBody):
        ws = ws_or_404(name)
        try:
            doc = docs_mod.load(doc_id)
        except KeyError:
            raise HTTPException(404, "Document introuvable")
        if item_id not in {it["id"] for s in doc["sections"] for it in s["items"]}:
            raise HTTPException(404, "Case introuvable")

        def apply(st):
            items = set(st.checklist.get(doc_id, []))
            (items.add if body.checked else items.discard)(item_id)
            st.checklist[doc_id] = sorted(items)
        ws.update(apply)
        return {"ok": True}

    @app.get("/api/workspaces/{name}/dashboard", dependencies=[api])
    def get_dashboard(name: str):
        ws = ws_or_404(name)
        st = ws.load()
        settle_lookup(name, st)
        news = ws.news_in_scope(st, limit=1) if st.mode == "bounty" else None
        js_count = len(webtools.js_targets(ws, st, 100_000)) if st.mode == "bounty" else 0
        return dashboard.build(st, jobs.list_jobs(ws), runner.list(name), load_registry(), news, js_count)

    @app.get("/api/workspaces/{name}/jobs", dependencies=[api])
    def list_jobs(name: str):
        return jobs.list_jobs(ws_or_404(name))

    @app.post("/api/workspaces/{name}/jobs/hidden", dependencies=[api])
    async def hide_jobs(name: str, body: JobsHiddenBody):
        """Masque des jobs dans la liste (ou les réaffiche). Un job en cours continue."""
        ws = ws_or_404(name)
        count = jobs.set_hidden(ws, body.ids, body.hidden)
        jobs.publish({"type": "jobs", "workspace": ws.name})
        return {"count": count}

    @app.get("/api/workspaces/{name}/jobs/{job_id}/log", dependencies=[api],
             response_class=PlainTextResponse)
    def job_log(name: str, job_id: str, raw: bool = False):
        """Console du job. Par défaut nettoyée (sans couleurs ni barres de progression) ; raw=1 : brute."""
        try:
            data = jobs.read_log_bytes(ws_or_404(name), job_id)
            text = data.decode("utf-8", errors="replace")
            return PlainTextResponse(text if raw else clean_log(text), headers={"X-Log-Size": str(len(data))})
        except KeyError:
            raise HTTPException(404, "Log introuvable")

    @app.delete("/api/workspaces/{name}/jobs/{job_id}", dependencies=[api])
    async def cancel_job(name: str, job_id: str):
        if name != "_install":
            ws_or_404(name)
        job = jobs.jobs.get(job_id)
        if job is not None and job.workspace != name:
            raise HTTPException(404, "Job introuvable dans ce workspace")
        try:
            await jobs.cancel(job_id)
        except StopRefused as e:
            raise HTTPException(409, str(e))
        return {"ok": True}

    # ── Mode IA ───────────────────────────────────────────────────────────────
    @app.get("/api/ai", dependencies=[api])
    def ai_settings():
        return ai_mod.public_config()

    @app.put("/api/ai", dependencies=[api])
    def ai_save(body: AiSettings):
        try:
            return ai_mod.save_config(body.provider, body.model, body.base_url, body.key or None,
                                      body.clear_key, body.skip_preview)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/ai/test", dependencies=[api])
    async def ai_test():
        cfg = ai_mod.load_config()
        if not ai_mod.public_config(cfg)["ready"]:   # réglage manquant : erreur de l'utilisateur, pas du fournisseur
            raise HTTPException(400, ai_mod.not_ready(cfg))
        try:
            out = await asyncio.to_thread(ai_mod.ask, cfg, "Réponds seulement : OK, ChocoScan est connecté.",
                                          "Tu réponds en une phrase courte.", 200)
        except ai_mod.AIError as e:
            raise HTTPException(502, str(e))
        return out

    def check_image(data: str, media_type: str) -> tuple[str, str]:
        """Capture d'écran valide : type accepté, base64 correct, 5 Mo au plus."""
        import base64
        import binascii
        if media_type not in ai_mod.IMAGE_TYPES:
            raise HTTPException(400, "Image : PNG, JPEG, WebP ou GIF")
        if not data:
            raise HTTPException(400, "Choisis une capture d'écran")
        try:
            raw = base64.b64decode(data, validate=True)
        except (binascii.Error, ValueError):
            raise HTTPException(400, "Image illisible")
        if len(raw) > ai_mod.MAX_IMAGE_BYTES:
            raise HTTPException(400, "Image trop lourde (5 Mo au plus)")
        return media_type, data

    def ai_prompt(ws: Workspace, body: AiAsk) -> tuple[str, str, int]:
        """(demande masquée, titre) pour une demande du mode IA."""
        st = ws.load()
        title = AI_TITLES[body.kind]
        kw = {}
        if body.kind in ("finding", "report"):
            f = proofs_mod.find(st, body.source, body.title, body.url, body.host, body.port)
            if f is None:
                raise HTTPException(404, "Résultat introuvable")
            kw["finding"] = f
            if body.kind == "report":
                kw["draft"] = draft_report(ws, st, f)
            title += f" : {f.title[:80]}"
        elif body.kind == "job":
            meta = next((j for j in jobs.list_jobs(ws) if j["id"] == body.job), None)
            if meta is None:
                raise HTTPException(404, "Job introuvable")
            try:
                raw_log = jobs.read_log(ws, body.job)
            except KeyError:
                raise HTTPException(404, "Log du job introuvable")
            kw["job"], kw["log"] = meta, ai_mod.log_tail(raw_log)
            title += f" : {meta.get('tool_name', meta.get('tool', ''))}"
        elif body.kind == "triage":
            if body.job:
                meta = next((j for j in jobs.list_jobs(ws) if j["id"] == body.job), None)
                if meta is None:
                    raise HTTPException(404, "Job introuvable")
                try:
                    raw_log = jobs.read_log(ws, body.job)
                except KeyError:
                    raise HTTPException(404, "Log du job introuvable")
                kw["job"], kw["log"] = meta, ai_mod.log_tail(raw_log, 15_000)
                title += f" : {meta.get('tool_name', meta.get('tool', ''))}"
            elif body.text.strip():
                if len(body.text) > 200_000:
                    raise HTTPException(400, "Sortie trop longue (200 000 caractères au plus)")
                kw["text"] = ai_mod.log_tail(body.text, 15_000)
                title += " : sortie collée"
            else:
                raise HTTPException(400, "Colle une sortie ou choisis un job")
        elif body.kind == "step":
            if len(body.outcome) > 5000:
                raise HTTPException(400, "Résultat : 5000 caractères au plus")
            steps = [dict(x) for x in st.ai_steps]
            if body.outcome.strip() and steps:
                steps[-1]["outcome"] = body.outcome.strip()
            kw["steps"] = steps
            since = steps[-1]["ts"] if steps else 0
            last = next((j for j in jobs.list_jobs(ws) if j.get("status") != "running"
                         and (j.get("started") or 0) >= since), None)
            if last:
                try:
                    kw["job"], kw["log"] = last, ai_mod.log_tail(jobs.read_log(ws, last["id"]), 6000)
                except KeyError:
                    pass
            title += f" : étape {len(steps) + 1}" + (f" ({st.ai_objective[:60]})" if st.ai_objective else "")
        elif body.kind == "image":
            if len(body.question) > 2000:
                raise HTTPException(400, "Question trop longue (2000 caractères au plus)")
            kw["question"] = body.question
            title += f" : {body.question.strip()[:80]}" if body.question.strip() else ""
        elif body.kind == "question":
            if not body.question.strip() or len(body.question) > 2000:
                raise HTTPException(400, "Question vide ou trop longue (2000 caractères au plus)")
            kw["question"] = body.question
            title += f" : {body.question.strip()[:80]}"
        dash = dashboard.build(st, jobs.list_jobs(ws), runner.list(ws.name), load_registry()) \
            if body.kind in ("next", "question", "step", "image") else None
        prompt = ai_mod.build_prompt(body.kind, st, dash=dash, **kw)
        prompt, masked = ai_mod.redact(prompt, ai_mod.workspace_secrets(st))
        return prompt, title, masked

    @app.post("/api/workspaces/{name}/ai", dependencies=[api])
    async def ai_ask(name: str, body: AiAsk):
        ws = ws_or_404(name)
        if body.kind not in ai_mod.KINDS:
            raise HTTPException(400, "Demande : " + ", ".join(ai_mod.KINDS))
        if not ws.load().ai_mode:
            raise HTTPException(400, "Active d'abord le mode IA pour cette cible")
        prompt, title, masked = ai_prompt(ws, body)
        cfg = ai_mod.load_config()
        pub = ai_mod.public_config(cfg)
        if not body.send:
            return {"prompt": prompt, "chars": len(prompt), "masked": masked, "title": title,
                    "provider": cfg["provider"], "model": pub["model"], "ready": pub["ready"]}
        if not pub["ready"]:
            raise HTTPException(400, ai_mod.not_ready(cfg))
        image = None
        if body.kind == "image":
            image = check_image(body.image, body.media_type)
        try:
            out = await asyncio.to_thread(ai_mod.ask, cfg, prompt, image=image)
        except ai_mod.AIError as e:
            raise HTTPException(502, str(e))
        note = {"id": uuid.uuid4().hex[:10], "ts": time.time(), "kind": body.kind, "title": title,
                "text": out["text"], "provider": out["provider"], "model": out["model"], "note": out["note"],
                "masked": masked, "ref": {"source": body.source, "title": body.title, "url": body.url, "job": body.job}}

        def apply(st):
            st.ai_notes = ([note] + st.ai_notes)[:AI_NOTES_MAX]
            if body.kind == "step":
                if body.outcome.strip() and st.ai_steps:
                    st.ai_steps[-1]["outcome"] = body.outcome.strip()
                st.ai_steps = (st.ai_steps + [{"n": len(st.ai_steps) + 1, "id": note["id"], "ts": note["ts"],
                                               "text": note["text"], "outcome": ""}])[-AI_STEPS_MAX:]
        ws.update(apply)
        return note

    @app.patch("/api/workspaces/{name}/ai/steps/last", dependencies=[api])
    def ai_step_outcome(name: str, body: AiAsk):
        """Noter ce qu'a donné la dernière étape, sans demander la suivante."""
        ws = ws_or_404(name)
        if len(body.outcome) > 5000:
            raise HTTPException(400, "Résultat : 5000 caractères au plus")

        def apply(st):
            if not st.ai_steps:
                raise HTTPException(404, "Aucune étape en cours")
            st.ai_steps[-1]["outcome"] = body.outcome.strip()
        return ws.update(apply).ai_steps

    @app.delete("/api/workspaces/{name}/ai/steps", dependencies=[api])
    def ai_steps_reset(name: str):
        ws = ws_or_404(name)
        ws.update(lambda st: setattr(st, "ai_steps", []))
        return {"ok": True}

    @app.delete("/api/workspaces/{name}/ai/notes/{note_id}", dependencies=[api])
    def ai_delete_note(name: str, note_id: str):
        ws = ws_or_404(name)
        ws.update(lambda st: setattr(st, "ai_notes", [n for n in st.ai_notes if n.get("id") != note_id]))
        return {"ok": True}

    # ── Divers ────────────────────────────────────────────────────────────────
    @app.get("/api/revshells", dependencies=[api])
    def revshells(lhost: str, lport: int = 4444):
        try:
            return build_shells(lhost, lport)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.get("/api/revshells/war", dependencies=[api])
    def revshell_war(lhost: str, lport: int = 4444, jsp_name: str = "shell"):
        """.war prêt à téléverser dans le Tomcat Manager (/manager/text/deploy) : un seul JSP qui
        ouvre un shell vers lhost:lport en visitant /<app>/<jsp_name>.jsp (Jerry). Rien n'est
        envoyé à une cible ici — juste le fichier, à déployer soi-même avec ses identifiants."""
        try:
            jsp_name, war = build_war(lhost, lport, jsp_name)
        except ValueError as e:
            raise HTTPException(400, str(e))
        return Response(war, media_type="application/java-archive",
                        headers={"Content-Disposition": f'attachment; filename="{jsp_name}.war"'})

    @app.post("/api/workspaces/{name}/revshell", dependencies=[api])
    async def revshell_setup(name: str, body: RevShell):
        """Monte la chaîne reverse shell en une fois : payload servi, listener, trigger.

        Dépose le payload (rev.sh / rev.ps1) dans un dossier servi du workspace, lance le
        serveur HTTP qui le sert et le listener qui attend la connexion, puis renvoie
        l'URL de staging et le one-liner à exécuter sur la cible.
        """
        ws = ws_or_404(name)
        lhost = body.lhost or ws.load().lhost or detect_lhost()
        serve_dir = ws.dir / "revshell"
        job_list = jobs.list_jobs(ws)
        sess = shells_mod.sessions(ws, job_list)["sessions"]
        # Deuxième clic : on garde le serveur du payload et le listener qui attend encore,
        # au lieu d'empiler des serveurs HTTP et des nc sur un port déjà pris.
        serve_id, http_port = shells_mod.payload_server(job_list, serve_dir, avoid=body.lport)
        listener_id = next((s["id"] for s in sess if s["tool"] == "listener" and s["alive"]
                            and not s["connected"] and s["port"] == body.lport), None)
        if not serve_id:
            http_port = shells_mod.next_port(sess, preferred=8000)
            if http_port == body.lport:
                http_port = shells_mod.next_port([*sess, {"alive": True, "port": body.lport}], preferred=8001)
        try:
            plan = revshell_staging(lhost, body.lport, body.os, http_port)
        except ValueError as e:
            raise HTTPException(400, str(e))
        taken = any(x["alive"] and x["port"] == body.lport for x in sess)     # un shell déjà reçu l'occupe
        if not listener_id and (taken or not shells_mod.port_is_free(body.lport)):
            free = shells_mod.next_port(sess)
            raise HTTPException(400, f"Port {body.lport} déjà utilisé (ou réservé à root) : essaie {free}")
        serve_dir.mkdir(parents=True, exist_ok=True)
        # LF même sous Windows : un \r dans rev.sh ferait échouer bash sur la cible
        (serve_dir / plan["filename"]).write_text(plan["content"], encoding="utf-8", newline="\n")
        reg = load_registry()
        notes: list[str] = []

        async def launch_tool(tool_id: str, values: dict):
            try:
                return await launch(ws, reg.get(tool_id), values)
            except (KeyError, RuntimeError, ValueError, PermissionError) as e:
                notes.append(f"{tool_id} non lancé : {e}")
                return None

        reused = [name for name, jid in (("serveur", serve_id), ("listener", listener_id)) if jid]
        if not serve_id:
            job = await launch_tool("serve-peas", {"http_port": str(http_port), "peas_dir": str(serve_dir)})
            serve_id = job.id if job else None
        if not listener_id:
            job = await launch_tool("listener", {"lport": str(body.lport)})
            listener_id = job.id if job else None
        if listener_id:                       # les boutons sous la console suivent l'OS de la cible
            with contextlib.suppress(ValueError):
                shells_mod.set_os(ws, jobs.list_jobs(ws), listener_id, plan["os"])
        return {**plan, "lhost": lhost, "lport": body.lport, "http_port": http_port,
                "serve_dir": str(serve_dir), "serve_job": serve_id, "listener_job": listener_id,
                "reused": reused,
                "notes": notes}

    # ── Pivot réseau : tunnel, routage des outils, carte de l'interne ─────────
    def pivot_view(ws) -> dict:
        return pivot_mod.tunnels(ws, jobs.list_jobs(ws))

    @app.get("/api/workspaces/{name}/pivot", dependencies=[api])
    def pivot_state(name: str):
        """Tunnels de pivot, leur état réel (poignée de main SOCKS) et la carte interne."""
        ws = ws_or_404(name)
        view = pivot_view(ws)
        return {**view, "map": pivot_mod.load_map(ws),
                "proxychains": pivot_mod.proxychains_binary(shutil.which)}

    @app.post("/api/workspaces/{name}/pivot/active", dependencies=[api])
    def pivot_select(name: str, body: PivotSelect):
        ws = ws_or_404(name)
        try:
            return pivot_mod.set_active(ws, jobs.list_jobs(ws), body.job)
        except ValueError as e:
            raise HTTPException(404, str(e))

    @app.post("/api/workspaces/{name}/pivot/route", dependencies=[api])
    def pivot_route(name: str, body: PivotRoute):
        """Fait sortir scan, Repeater et vérification des CVE par le tunnel (ou coupe ça)."""
        ws = ws_or_404(name)
        return pivot_mod.set_route_tools(ws, jobs.list_jobs(ws), body.on)

    @app.post("/api/workspaces/{name}/pivot/port", dependencies=[api])
    def pivot_port(name: str, body: PivotPort):
        ws = ws_or_404(name)
        try:
            return pivot_mod.set_socks_port(ws, jobs.list_jobs(ws), body.job, body.port)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/workspaces/{name}/pivot/subnets", dependencies=[api])
    def pivot_subnets(name: str, body: PivotSubnets):
        ws = ws_or_404(name)
        return pivot_mod.set_subnets(ws, jobs.list_jobs(ws), body.subnets)

    @app.get("/api/pivot/commands", dependencies=[api])
    def pivot_commands(os: str = "linux"):
        """Commandes de lecture à envoyer dans le shell pour cartographier le réseau interne."""
        return {"commands": pivot_mod.network_commands(os)}

    @app.post("/api/workspaces/{name}/pivot/map", dependencies=[api])
    def pivot_map(name: str, body: PivotMap):
        """Relit la sortie des commandes réseau et en tire la carte vue du point compromis."""
        ws = ws_or_404(name)
        reachable = [f"{item['ip']}/24" for item in remote_mod.detect_lan_ips()]
        data = pivot_mod.parse_network(body.text, reachable)
        pivot_mod.save_map(ws, data)
        return data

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
        try:
            res = await jobs.exec_shell(job_id, body.cmd, timeout=body.timeout)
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

    # ── Post-exploitation : secrets de l'environnement ───────────────────────────
    @app.get("/api/postexploit/commands", dependencies=[api])
    def postexploit_commands(os: str = "linux"):
        """Commandes de lecture à coller dans le shell reçu pour ramasser les secrets."""
        return {"commands": postexploit.harvest_commands(os)}

    @app.post("/api/postexploit/scan", dependencies=[api])
    def postexploit_scan(body: PostExploitScan):
        """Extrait les secrets probables d'une sortie collée (env, config, dump SQLite)."""
        findings = postexploit.scan_secrets(body.text)
        return {"findings": findings, "creds": postexploit.findings_to_creds(findings)}

    @app.post("/api/postexploit/winpriv", dependencies=[api])
    def postexploit_winpriv(body: PostExploitScan):
        """Analyse une sortie whoami /all, whoami /priv ou winPEAS et priorise les pistes Windows."""
        return postexploit.analyze_windows_priv(body.text)

    @app.post("/api/postexploit/linpriv", dependencies=[api])
    def postexploit_linpriv(body: PostExploitScan):
        """Analyse une sortie id / sudo -l / SUID / getcap / linpeas et priorise les pistes Linux."""
        return postexploit.analyze_linux_priv(body.text)

    @app.get("/api/postexploit/privesc-probe", dependencies=[api])
    def postexploit_privesc_probe(os: str = "linux"):
        """Commande d'audit lecture seule à exécuter dans le shell actif pour le triage PrivEsc."""
        return {"cmd": postexploit.privesc_probe_command(os)}

    # ── Quêtes : missions à valider après l'accès initial ────────────────────────
    def quests_view(ws) -> dict:
        st = ws.load()
        sessions = shells_mod.sessions(ws, jobs.list_jobs(ws))["sessions"]
        return quests_mod.build(st, sessions, adpaths.load(ws.dir))

    @app.get("/api/workspaces/{name}/quests", dependencies=[api])
    def get_quests(name: str):
        return quests_view(ws_or_404(name))

    @app.post("/api/workspaces/{name}/quests/probe", dependencies=[api])
    def quests_probe(name: str, body: QuestProbe):
        """Enregistre une sonde PrivEsc (sortie collée ou issue du shell) et renvoie les quêtes."""
        if len(body.text) > 500_000:
            raise HTTPException(400, "Sortie trop longue")
        os_name = "windows" if str(body.os).lower().startswith("win") else "linux"
        analyzed = (postexploit.analyze_windows_priv(body.text) if os_name == "windows"
                    else postexploit.analyze_linux_priv(body.text))
        # analyze_windows_priv() range ses pistes dans "privileges" / "checks", pas "findings" :
        # sans cette conversion, une sonde Windows ne fait jamais apparaître de quête secondaire.
        findings = (postexploit.windows_findings(analyzed) if os_name == "windows"
                    else analyzed.get("findings", []))
        ws = ws_or_404(name)
        ws.update(lambda st: setattr(st, "privesc", {
            "ts": time.time(), "os": os_name, "raw": body.text[:60_000],
            "findings": findings, "summary": analyzed.get("summary", "")}))
        return quests_view(ws)

    @app.post("/api/workspaces/{name}/quests/creds/{cred_id}/test", dependencies=[api])
    async def quest_test_cred(name: str, cred_id: str, body: CredTestBody):
        """Rejoue un mot de passe trouvé sur les comptes locaux (su), dans le shell actif."""
        ws = ws_or_404(name)
        st = ws.load()
        cred = next((c for c in st.creds if c.id == cred_id), None)
        if cred is None or cred.kind != "mot de passe" or not cred.secret:
            raise HTTPException(404, "Identifiant introuvable ou pas un mot de passe")
        sess = shells_mod.active_session(ws, jobs.list_jobs(ws))
        job_id = body.job_id or (sess["id"] if sess else "")
        if not job_id:
            raise HTTPException(409, "Aucun shell actif : ouvre d'abord un shell")
        users = postexploit.section((st.privesc or {}).get("raw", ""), "USERS")
        candidates = list(dict.fromkeys(
            [u.split(":", 1)[0] for u in users if u.split(":", 1)[0]] + ([cred.user] if cred.user else [])))
        candidates = [u for u in candidates if re.fullmatch(r"[\w.-]{1,32}", u)][:12] or [cred.user or "root"]
        cmd = "; ".join(
            # L'invite « Password: » part sur stderr, sans retour à la ligne : mélangée à la réponse, elle la cachait
            f"echo {shlex.quote(cred.secret)} | su {shlex.quote(u)} -c id 2>/dev/null | grep -q '^uid=' "
            f"&& echo OK:{u} || echo NO:{u}" for u in candidates)
        # root passe su sans mot de passe : tous les comptes sembleraient valides
        cmd = f'if [ "$(id -u)" = 0 ]; then echo IS:ROOT; else {cmd}; fi'
        try:
            res = await jobs.exec_shell(job_id, cmd, timeout=60)     # su attend 2 à 3 s après chaque refus
        except KeyError as e:
            raise HTTPException(409, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))
        if any(ln.strip() == "IS:ROOT" for ln in res.get("stdout", "").splitlines()):
            raise HTTPException(409, "Ce shell est déjà root : su n'y demande aucun mot de passe, "
                                     "le test ne prouverait rien")
        ok = sorted({ln.split(":", 1)[1] for ln in res.get("stdout", "").splitlines() if ln.startswith("OK:")})
        out: dict = {}

        def apply(stt):
            found = []
            for u in ok:
                if u == cred.user:
                    ref = next((c for c in stt.creds if c.id == cred_id), None)
                    if ref and not ref.valid:
                        ref.valid = True
                        ref.service = ref.service or "su (local)"
                        journal_mod.add_entry(stt, "cred", f"Identifiant valide : {u} (su, local)", phase="access")
                    found.append(u)
                    continue
                dup = next((c for c in stt.creds if c.user == u and c.secret == cred.secret), None)
                if dup is None:
                    stt.creds.append(Cred(id=uuid.uuid4().hex[:8], user=u, secret=cred.secret, kind="mot de passe",
                                          service="su (local)", valid=True,
                                          source=f"réutilisé (mot de passe de {cred.user or '?'})"))
                    journal_mod.add_entry(stt, "cred", f"Identifiant valide : {u} (réutilisé, su)", phase="access")
                elif not dup.valid:
                    dup.valid = True
                found.append(u)
            out["found"] = found
        ws.update(apply)
        return {"tested": candidates, "ok": out.get("found", [])}

    @app.post("/api/workspaces/{name}/quests/tunnel", dependencies=[api])
    async def quest_tunnel(name: str, body: QuickTunnelBody):
        """Monte un tunnel SSH -D avec un identifiant déjà valide, et route les autres outils dessus."""
        ws = ws_or_404(name)
        st = ws.load()
        cred = next((c for c in st.creds if c.id == body.cred_id), None)
        if cred is None or not cred.valid or cred.kind != "mot de passe" or not cred.user:
            raise HTTPException(400, "Choisis un mot de passe déjà valide, avec un utilisateur")
        existing = pivot_view(ws)
        if existing["socks"] and existing["route_tools"]:
            return {"ok": True, "already": True, **existing["socks"]}
        tool = load_registry().get("ssh-socks")
        if not tool.installed:
            raise HTTPException(400, f"{tool.needs} n'est pas installé")
        port = shells_mod.next_port([], preferred=1080)
        try:
            job = await launch(ws, tool, {"user": cred.user, "socks_port": str(port)})
        except (KeyError, RuntimeError, ValueError, PermissionError) as e:
            raise HTTPException(400, f"Tunnel non lancé : {e}")
        q = jobs.subscribe()
        sent, deadline = False, time.monotonic() + 10
        try:
            while time.monotonic() < deadline:
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=deadline - time.monotonic())
                except asyncio.TimeoutError:
                    break
                if ev.get("type") == "output" and ev.get("job") == job.id:
                    if not sent and re.search(r"(?i)password", str(ev.get("data") or "")):
                        await jobs.write(job.id, cred.secret + "\n")
                        sent = True
                elif (ev.get("type") == "job" and isinstance(ev.get("job"), dict)
                      and ev["job"].get("id") == job.id and ev["job"].get("status") != "running"):
                    break
        finally:
            jobs.unsubscribe(q)
        if not sent:
            await jobs.cancel(job.id)
            raise HTTPException(400, "Pas d'invite de mot de passe reçue : regarde la console du job")
        up = False
        for _ in range(20):
            await asyncio.sleep(0.5)
            if pivot_mod.socks_alive(port):
                up = True
                break
        if not up:
            await jobs.cancel(job.id)
            raise HTTPException(400, "Le tunnel ne répond pas : mot de passe refusé ou SSH injoignable")
        def mark_service(stt):
            ref = next((c for c in stt.creds if c.id == cred.id), None)
            if ref and not ref.service:
                ref.service = "ssh"
        ws.update(mark_service)
        pivot_mod.set_active(ws, jobs.list_jobs(ws), job.id)
        pivot_mod.set_route_tools(ws, jobs.list_jobs(ws), True)
        return {"ok": True, "job": job.id, "host": "127.0.0.1", "port": port}

    @app.post("/api/workspaces/{name}/quests/poc", dependencies=[api])
    async def quest_poc(name: str, body: PocFetch):
        """Récupère un PoC depuis Exploit-DB (searchsploit -m) dans le workspace, et le renvoie à lire."""
        ws = ws_or_404(name)
        if not re.fullmatch(r"\d{1,8}", body.edb_id or ""):
            raise HTTPException(400, "Identifiant Exploit-DB invalide")
        if shutil.which("searchsploit", path=extra_path()) is None:
            raise HTTPException(400, "searchsploit n'est pas installé")
        poc_dir = ws.dir / "pocs"
        poc_dir.mkdir(parents=True, exist_ok=True)
        before = {p.name for p in poc_dir.glob("*")}
        try:
            proc = await asyncio.create_subprocess_exec(
                "searchsploit", "-m", body.edb_id, cwd=str(poc_dir),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
        except (OSError, asyncio.TimeoutError) as e:
            raise HTTPException(400, f"searchsploit a échoué : {e}")
        text = out.decode(errors="replace")
        m = re.search(r"(?mi)^\s*Copied to:\s*(.+?)\s*$", text)
        path = Path(m.group(1).strip('"')) if m else None
        if path is None or not path.is_file():
            fresh = [p for p in poc_dir.glob("*") if p.name not in before and p.is_file()]
            path = max(fresh, key=lambda p: p.stat().st_mtime) if fresh else None
        if path is None or not path.is_file():
            raise HTTPException(404, f"PoC introuvable : {text[:200]}")
        content = path.read_text(errors="replace")[:40_000]
        interp = _poc_interpreter(path, content)
        return {"path": str(path.resolve()), "name": path.name, "interpreter": interp,
                "content": content, "run_command": _poc_run_command(ws.load(), path, interp)}

    @app.post("/api/workspaces/{name}/quests/exploit", dependencies=[api])
    async def quest_exploit(name: str, body: ExploitRun):
        """Lance un PoC déjà récupéré (interpréteur connu, fichier du workspace, sans shell)."""
        ws = ws_or_404(name)
        st = ws.load()
        poc_dir = (ws.dir / "pocs").resolve()
        try:
            poc = Path(body.path).resolve()
        except (OSError, ValueError, RuntimeError):
            raise HTTPException(400, "Chemin de PoC invalide")
        if poc_dir not in poc.parents or not poc.is_file():
            raise HTTPException(400, "Le PoC doit être un fichier récupéré dans ce workspace")
        interp = _poc_interpreter(poc, poc.read_text(errors="replace")[:4_000])
        if not interp:
            raise HTTPException(400, "PoC non lançable automatiquement (à compiler ou éditer à la main)")
        if shutil.which(interp) is None:
            raise HTTPException(400, f"{interp} n'est pas installé")
        try:
            extra = shlex.split(body.args or "")
        except ValueError as e:
            raise HTTPException(400, f"Arguments illisibles : {e}")
        # Tout argument qui ressemble à un hôte/URL doit rester dans le scope de la mission.
        for a in extra:
            host = urlsplit(a).hostname if "://" in a else a
            if host and re.fullmatch(r"[\w.-]+", host) and "." in host:
                try:
                    check_scope({"target": host}, st.scope, st.exclude)
                except (ValueError, PermissionError) as e:
                    raise HTTPException(400, str(e))
        tool = Tool(id="exploit-run", name=f"PoC {poc.name}"[:60], phase="exploits",
                    cmd=f"{interp} {poc.name}", pty=True)
        out_base = jobs.new_out_base(ws, tool)
        try:
            job = await jobs.start(ws, tool, [interp, str(poc), *extra], out_base, extra_env=job_env(ws, tool))
        except (RuntimeError, OSError) as e:
            raise HTTPException(400, str(e))
        ws.update(lambda s: journal_mod.add_entry(s, "note", f"PoC lancé : {poc.name}", phase="access"))
        return job.to_dict()

    @app.post("/api/workspaces/{name}/quests/{quest_id:path}", dependencies=[api])
    def set_quest(name: str, quest_id: str, body: QuestToggle):
        ws = ws_or_404(name)
        try:
            ws.update(lambda st: quests_mod.toggle(st, quest_id, body.done))
        except ValueError as e:
            raise HTTPException(400, str(e))
        return quests_view(ws)

    @app.delete("/api/workspaces/{name}/quests/{quest_id:path}", dependencies=[api])
    def hide_quest(name: str, quest_id: str):
        ws = ws_or_404(name)
        try:
            ws.update(lambda st: quests_mod.hide(st, quest_id))
        except ValueError as e:
            raise HTTPException(400, str(e))
        return quests_view(ws)

    # ── Décodeur / Encodeur rapide (mini-CyberChef) ───────────────────────────
    @app.post("/api/codec", dependencies=[api])
    def codec_transform(body: CodecBody):
        """Base64, PowerShell UTF-16LE, URL, Hex, JWT, ViewState, hash et timestamps."""
        try:
            return codec.transform(body.op, body.text, body.secret, body.payload, body.alg)
        except ValueError as e:
            raise HTTPException(400, str(e))

    # ── Hub de transfert de fichiers (`files/` + serveur HTTP/SMB) ────────────
    @app.get("/api/workspaces/{name}/filehub", dependencies=[api])
    def filehub_list(name: str, port: int = 8000, share: str = "share"):
        ws = ws_or_404(name)
        st = ws.load()
        lhost = st.lhost or detect_lhost()
        return filehub.listing(ws, lhost=lhost, http_port=port, smb_share=share, jobs=jobs.list_jobs(ws))

    @app.post("/api/workspaces/{name}/filehub/upload", dependencies=[api], status_code=201)
    async def filehub_upload(name: str, request: Request, filename: str = Query(...)):
        ws = ws_or_404(name)
        buf = bytearray()
        async for chunk in request.stream():
            buf.extend(chunk)
            if len(buf) > filehub.MAX_UPLOAD:
                raise HTTPException(413, f"Fichier trop lourd ({filehub.MAX_UPLOAD // (1024 * 1024)} Mo max)")
        if not buf:
            raise HTTPException(400, "Fichier vide")
        try:
            p = filehub.save_bytes(ws, filename, bytes(buf))
        except ValueError as e:
            raise HTTPException(400, str(e))
        return {"name": p.name, "size": len(buf)}

    @app.get("/api/workspaces/{name}/filehub/download", dependencies=[api])
    def filehub_download(name: str, file: str):
        f = filehub.path_in_hub(ws_or_404(name), file)
        if f is None:
            raise HTTPException(404, "Fichier introuvable")
        return FileResponse(f, filename=f.name, media_type="application/octet-stream",
                            headers={"Content-Security-Policy": "sandbox"})

    @app.delete("/api/workspaces/{name}/filehub/file", dependencies=[api])
    def filehub_delete(name: str, file: str):
        f = filehub.path_in_hub(ws_or_404(name), file)
        if f is None:
            raise HTTPException(404, "Fichier introuvable")
        try:
            f.unlink()
        except FileNotFoundError:
            raise HTTPException(404, "Fichier introuvable")
        except OSError as e:
            raise HTTPException(400, f"Suppression impossible : {e}")
        return {"ok": True}

    @app.post("/api/workspaces/{name}/filehub/serve", dependencies=[api])
    async def filehub_serve(name: str, body: FileHubServeBody):
        """Démarre un serveur HTTP (Python) ou SMB (impacket-smbserver) sur le dossier `files/` du workspace."""
        ws = ws_or_404(name)
        folder = filehub.files_dir(ws)
        kind = (body.kind or "http").strip().lower()
        if kind == "http":
            if not (1024 <= int(body.port) <= 65535):
                raise HTTPException(400, "Port invalide (1024 à 65535)")
            port = int(body.port)
            if not shells_mod.port_is_free(port):     # déjà pris (souvent par l'interface elle-même)
                port = shells_mod.next_port([], preferred=port)
            argv = [sys.executable, "-m", "http.server", str(port), "-d", str(folder)]
            tool = Tool(id="filehub-http", name=f"Serveur HTTP (:{port})", phase="post", cmd=shlex.join(argv))
        elif kind == "smb":
            share = re.sub(r"[^A-Za-z0-9_-]", "", body.share or "share") or "share"
            smb_bin = resolve_binary("impacket-smbserver")
            if smb_bin:
                argv = [smb_bin, share, str(folder), "-smb2support"]
            elif winsupport.WINDOWS and winsupport.has("impacket-smbserver"):
                argv = winsupport.wrap(["impacket-smbserver", share, str(folder), "-smb2support"])
            else:
                raise HTTPException(400, "impacket-smbserver n'est pas installé (paquet impacket-scripts)")
            tool = Tool(id="filehub-smb", name=f"Serveur SMB (\\\\{share})", phase="post", cmd=shlex.join(argv))
        else:
            raise HTTPException(400, "Type de serveur : http ou smb")
        out_base = jobs.new_out_base(ws, tool)
        try:
            job = await jobs.start(ws, tool, argv, out_base)
        except RuntimeError as e:
            raise HTTPException(400, str(e))
        return job.to_dict()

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

    # ── Butin : rapatrier un fichier de la cible par la console du shell ──────────
    @app.get("/api/postexploit/grab-command", dependencies=[api])
    def loot_grab_command(path: str, os: str = "linux"):
        """Commande à lancer dans le shell reçu pour faire revenir un fichier par la console."""
        try:
            return loot_mod.grab_command(path, os)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/workspaces/{name}/loot/grab", dependencies=[api])
    def loot_grab(name: str, body: LootGrab):
        """Décode les fichiers encodés dans une sortie de console et les range dans loot/."""
        ws = ws_or_404(name)
        files = loot_mod.extract(body.text)
        if not files:
            raise HTTPException(404, "Aucun bloc de fichier trouvé : vérifie que tu as bien collé "
                                     "la sortie complète, marqueurs compris.")
        saved, errors = [], []
        for f in files:
            if "error" in f:
                errors.append({"name": f["name"], "error": f["error"]})
                continue
            p = loot_mod.save(ws, f["name"], f["data"])
            saved.append({"name": p.name, "size": f["size"]})
        return {"saved": saved, "errors": errors}

    @app.get("/api/workspaces/{name}/loot", dependencies=[api])
    def loot_list(name: str):
        return {"files": loot_mod.listing(ws_or_404(name))}

    @app.get("/api/workspaces/{name}/loot/file", dependencies=[api])
    def loot_file(name: str, file: str):
        f = loot_mod.path_in_loot(ws_or_404(name), file)
        if f is None:
            raise HTTPException(404, "Fichier introuvable")
        return FileResponse(f, filename=f.name, media_type="application/octet-stream",
                            headers={"Content-Security-Policy": "sandbox"})

    @app.delete("/api/workspaces/{name}/loot/file", dependencies=[api])
    def loot_delete(name: str, file: str):
        f = loot_mod.path_in_loot(ws_or_404(name), file)
        if f is None:
            raise HTTPException(404, "Fichier introuvable")
        f.unlink()
        return {"ok": True}

    @app.get("/api/workspaces/{name}/report.md", dependencies=[api],
             response_class=PlainTextResponse)
    def report(name: str):
        ws = ws_or_404(name)
        return to_markdown(ws.load(), jobs.list_jobs(ws))

    # ── Sauvegardes de session ────────────────────────────────────────────────
    def busy(name: str) -> bool:
        return (jobs.busy(name)
                or any(r.workspace == name and r.status == "running" for r in runner.runs.values()))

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

    # ── Page unique ───────────────────────────────────────────────────────────
    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html", headers=REVALIDATE)

    app.mount("/static", Static(directory=STATIC), name="static")
    return app
