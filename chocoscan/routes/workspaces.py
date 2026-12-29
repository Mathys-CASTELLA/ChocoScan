"""Cibles : création, réglages, mission, noms d'hôte, rapport."""
from __future__ import annotations

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, SecretStr

from chocoscan import (cloud, dashboard, hostsfile, journal as journal_mod, machines, mission as mission_mod, osint,
                       overview as overview_mod, pivot as pivot_mod, proofs as proofs_mod, sessions, shells as shells_mod,
                       wifi)
from chocoscan.jobs import strip_ansi
from chocoscan.registry import load_registry, MODES
from chocoscan.report import to_markdown
from chocoscan.routes.context import Context
from chocoscan.workspace import (all_users, apply_domain, check_target_not_excluded, only_new_findings,
                                 retarget, validate_header, validate_host, validate_scope_entry, Workspace)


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


class Machines(BaseModel):
    ips: list[str]


class HostsScope(BaseModel):
    names: list[str] | None = None      # None = tous les noms proposés


class HostsApply(BaseModel):
    password: SecretStr | None = None   # mot de passe sudo : utilisé une fois, jamais enregistré


class WorkspacePatch(BaseModel):
    target: str | None = None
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


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs, remote = ctx.api, ctx.ws_or_404, ctx.jobs, ctx.remote

    # ── Workspaces ────────────────────────────────────────────────────────────
    @app.get("/api/workspaces", dependencies=[api])
    def list_ws():
        return Workspace.list_all()

    @app.get("/api/overview", dependencies=[api])
    def get_overview():
        """Toutes les cibles sur une carte : avancement, flags, résultats, rapports, jobs en cours."""
        reg, items, states = load_registry(), [], mission_mod.load_all()
        for name in Workspace.list_all():
            ws = Workspace(name)
            try:
                st = states.get(name) or ws.load()          # illisible : ws.load() redonne l'erreur à afficher
                wjobs = jobs.list_jobs(ws)
                dash = dashboard.build(st, wjobs, ctx.runner.list(name), reg)
                items.append(overview_mod.summary(name, st, wjobs, dash))
            except Exception as e:          # un workspace abîmé ne doit pas cacher les autres
                items.append({"name": name, "error": f"Illisible : {type(e).__name__}"})
        return {"items": items, "totals": overview_mod.totals(items),
                "missions": mission_mod.all_chains(states)}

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
    @app.get("/api/workspaces/{name}/path", dependencies=[api])
    def get_path(name: str):
        """Toi, la cible, puis son réseau : de quoi dessiner le petit encart de la colonne de droite."""
        ws = ws_or_404(name)
        states = mission_mod.load_all()
        if name not in states:
            raise HTTPException(404, "Workspace illisible")
        data = mission_mod.attack_path(states, name, pivot_mod.load_map(ws))
        for node in data["nodes"]:
            other = Workspace(node["name"])
            listing = ctx.jobs.list_jobs(other)
            node["shell"] = shells_mod.live_shell(other, listing, strip_ansi)
            node["tunnel"] = pivot_mod.tunnels(other, listing)["up"] > 0
        return data

    @app.get("/api/workspaces/{name}/machines", dependencies=[api])
    def get_machines(name: str):
        """Machines trouvées par un scan de réseau, ou vues depuis celle-ci : de quoi en faire des cibles."""
        return {"items": machines.found(ws_or_404(name))}

    @app.post("/api/workspaces/{name}/machines", dependencies=[api], status_code=201)
    def create_machines(name: str, body: Machines):
        ws = ws_or_404(name)
        try:
            return {"created": machines.create(ws, body.ips[:2000])}
        except ValueError as e:
            raise HTTPException(400, str(e))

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
        ctx.settle_lookup(name, st)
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

    def change_target(ws: Workspace, value: str, exclude: list[str] | None) -> None:
        """La box a redémarré avec une autre IP : tout suit, après une sauvegarde."""
        try:
            new = validate_host(value)
            st = ws.load()
            check_target_not_excluded(new, st.exclude if exclude is None else exclude)
        except ValueError as e:
            raise HTTPException(400, str(e))
        old = st.target
        if new == old:
            return
        if jobs.busy(ws.name) or any(r.workspace == ws.name and r.status == "running" for r in ctx.runner.runs.values()):
            raise HTTPException(409, "Arrête d'abord ce qui tourne sur cette cible (jobs, listeners, playbooks)")
        sessions.save(ws, f"Avant le changement d'adresse ({old} devient {new})", auto=True)

        def move(st):
            retarget(st, new)
            journal_mod.add_entry(st, "note", f"Nouvelle adresse de la cible : {new}", detail=f"Avant : {old}")
        ws.update(move)
        ws.retarget_endpoints(old, new)

    @app.patch("/api/workspaces/{name}", dependencies=[api])
    def patch_ws(name: str, body: WorkspacePatch):
        ws = ws_or_404(name)
        try:
            domain = validate_host(body.domain) if body.domain else body.domain
            scope = [validate_scope_entry(s) for s in body.scope] if body.scope is not None else None
            exclude = [validate_scope_entry(s) for s in body.exclude] if body.exclude is not None else None
            header = validate_header(body.header) if body.header is not None else None
            lhost = validate_host(body.lhost) if body.lhost and body.lhost.strip() else body.lhost and ""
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
                st.lhost = lhost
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
        if body.target is not None:
            change_target(ws, body.target, exclude)
        return ws.update(apply)

    @app.get("/api/workspaces/{name}/report.md", dependencies=[api],
             response_class=PlainTextResponse)
    def report(name: str):
        ws = ws_or_404(name)
        return to_markdown(ws.load(), jobs.list_jobs(ws))
