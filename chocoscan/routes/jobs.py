"""Jobs : lancement d'un outil, débit max du programme, console."""
from __future__ import annotations

import asyncio
import contextlib
import os
import re
import shlex
import shutil
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from chocoscan import (cloud, defaultcreds, explain, fuzzext, importer, osint, pivot as pivot_mod, ratelimit, shells as shells_mod, wifi,
                       wordlists)
from chocoscan.jobs import clean_log, job_env, StopRefused, strip_ansi
from chocoscan.registry import AUTO_VARS, build_argv, empty_fields, load_registry, mode_args, quiet, selected_options, Tool
from chocoscan.revshells import detect_lhost
from chocoscan.routes.context import Context
from chocoscan.workspace import all_users, check_scope, Workspace


class JobsHiddenBody(BaseModel):
    ids: list[str]
    hidden: bool = True


class RunRequest(BaseModel):
    tool: str
    values: dict[str, str] = {}
    preview: bool = False
    options: list[str] | None = None    # None = options cochées par défaut
    mode: str | None = None             # None = mode du workspace
    force: bool = False                 # lancer un outil bruyant en mode réel


# Variables « fichier rapatrié de la cible » : noms cherchés dans loot/
LOOT_FILES = {"sam_file": ("sam.save", "SAM", "sam"), "system_file": ("system.save", "SYSTEM", "system"),
              "shadow_file": ("shadow", "shadow.txt"), "systeminfo_file": ("systeminfo.txt",)}
# Champs qu'une fenêtre ouverte sans passer par l'onglet OSINT envoie vides : la valeur de ChocoScan reste
FILLED = {*LOOT_FILES, "docs_dir", "osint_hosts", "company"}


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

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
        for var, names in LOOT_FILES.items():          # fichiers rapatriés de la cible : déjà remplis
            ctx[var] = next((str(ws.dir / "loot" / n) for n in names if (ws.dir / "loot" / n).is_file()), "")
        ctx.update({k: v for k, v in req.values.items()
                    if v is not None and k not in AUTO_VARS and (v or k not in FILLED)})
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
        empty = empty_fields(tool, values)
        if empty and not req.preview:
            files = [LOOT_FILES[v][0] for v in empty if v in LOOT_FILES]
            raise HTTPException(400, f"Indique le chemin du fichier : {', '.join(files)} (rapatrié de la cible)" if files
                                else f"À remplir : {', '.join(empty)}")
        no_urls = (["Aucune URL connue pour l'instant : lance d'abord un scan de ports (Nmap)"]
                   if "urls_file" in tool.variables and not ws.urls_file.read_text(encoding="utf-8").strip() else [])
        if no_urls and not req.preview:
            raise HTTPException(400, no_urls[0])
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
            if tool.phase == "osint" or tool.nobounty or "mail_to" in tool.variables:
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
            pv = ctx.pivot_view(ws)
            if pv["route_tools"]:
                argv, pivot_notes = pivot_mod.through_tunnel(
                    ws, argv, pv["socks"], kind=pv["kind"], which=shutil.which)
            elif note := pivot_mod.direct_note(pv):
                pivot_notes = [note]
        if req.preview:
            parts = explain.explain(tool, values, options, mode, st.header, rate)
            if argv and "proxychains" in argv[0]:
                parts.insert(0, {"part": argv[0], "text": "fait passer l'outil par ton pivot"})
            return {"command": shlex.join(argv), "installed": tool.installed, "explain": parts, "empty": empty,
                    # outil lancé dans Kali (WSL) : ses listes sont dans Kali, on ne peut pas les vérifier d'ici
                    "warnings": no_urls + ([] if tool.via_wsl else wordlists.check_values(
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

    @app.post("/api/workspaces/{name}/import", dependencies=[api])
    async def import_result(name: str, request: Request, preview: bool = False, filename: str = ""):
        """Résultat obtenu hors de ChocoScan : fichier d'un outil ou sortie de terminal. `preview` : dit ce qui
        est reconnu, sans rien ranger."""
        ws = ws_or_404(name)
        data = bytearray()
        async for chunk in request.stream():
            data += chunk
            if len(data) > importer.MAX_IMPORT:
                raise HTTPException(413, f"Trop gros ({importer.MAX_IMPORT // 1024 ** 2} Mo au plus)")
        utf16 = data[:2] in (b"\xff\xfe", b"\xfe\xff")                 # « > fichier.txt » dans PowerShell
        text = strip_ansi(bytes(data).decode("utf-16" if utf16 else "utf-8-sig", errors="replace"))
        text = text.replace("\r\n", "\n").replace("\r", "\n")             # barre de progression réécrite sur place
        if not text.strip() or "\x00" in text:
            raise HTTPException(400, "Fichier vide ou binaire : il faut un fichier texte, XML ou JSON")
        found = await asyncio.to_thread(importer.preview, text, ws.load())
        if preview:
            return found
        if not found["found"]:
            raise HTTPException(400, "Rien à ranger dans ce texte")
        job = await jobs.import_result(ws, text, re.sub(r"[^\w. -]", "_", filename)[:80])
        return {**found, "job": job.to_dict()}

    # Utilisé par d'autres fichiers de routes
    ctx.docs_dir = docs_dir
    ctx.fuzzing = fuzzing
    ctx.max_rate = max_rate
    ctx.osint_defaults = osint_defaults
    ctx.rate_busy = rate_busy
    ctx.rate_lock = rate_lock
    ctx.rate_turn = rate_turn
    ctx.resolve_values = resolve_values
    ctx.set_out = set_out
