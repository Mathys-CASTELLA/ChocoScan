"""Pivot réseau : tunnel, routage des outils, carte de l'interne."""
from __future__ import annotations

import shutil

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from chocoscan import pivot as pivot_mod, remote as remote_mod, shells as shells_mod
from chocoscan.routes.context import Context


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


class PivotSweep(BaseModel):
    text: str = ""                        # sortie du balayage actif collée depuis le shell


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

    # ── Pivot réseau : tunnel, routage des outils, carte de l'interne ─────────
    def pivot_view(ws) -> dict:
        return pivot_mod.view(ws, jobs.list_jobs)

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
        pivot_mod.set_route_tools(ws, jobs.list_jobs(ws), body.on)
        return pivot_view(ws)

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
        return build_map(ws_or_404(name), body.text)

    def build_map(ws, text: str) -> dict:
        reachable = [f"{item['ip']}/24" for item in remote_mod.detect_lan_ips()]
        data = pivot_mod.parse_network(text, reachable)
        pivot_mod.save_map(ws, data)
        return data

    @app.get("/api/pivot/sweep/commands", dependencies=[api])
    def pivot_sweep_commands(subnet: str, os: str = "linux", ports: str = ""):
        """Commandes d'un balayage actif (ping sweep + scan de ports léger) du sous-réseau donné."""
        try:
            parsed_ports = [int(p) for p in ports.split(",") if p.strip().lstrip("-").isdigit()] or None
            return {"commands": pivot_mod.sweep_commands(subnet, os, parsed_ports)}
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/workspaces/{name}/pivot/sweep", dependencies=[api])
    def pivot_sweep(name: str, body: PivotSweep):
        """Relit la sortie du balayage actif et l'ajoute à la carte du réseau interne."""
        ws = ws_or_404(name)
        reachable = [f"{item['ip']}/24" for item in remote_mod.detect_lan_ips()]
        return pivot_mod.merge_sweep(ws, body.text, reachable)

    @app.post("/api/workspaces/{name}/pivot/search", dependencies=[api])
    async def pivot_search(name: str):
        """« Rechercher un pivot » : les lectures réseau dans le shell actif, puis la carte."""
        ws = ws_or_404(name)
        view = shells_mod.sessions(ws, jobs.list_jobs(ws))
        shell = next((s for s in view["sessions"] if s["id"] == view["active"] and s["alive"]), None)
        if shell is None or (shell["tool"] == "listener" and not shell["connected"]):
            raise HTTPException(409, "Aucun shell connecté : il faut d'abord un accès à la machine")
        outputs = []
        for cmd in pivot_mod.search_commands(shell["os"]):
            try:
                res = await jobs.exec_shell(shell["id"], cmd, timeout=25, windows=str(shell["os"]).startswith("win"))
            except KeyError as e:
                raise HTTPException(409, str(e))
            shells_mod.record_command(ws, shell["id"], cmd, res)
            outputs.append(res.get("stdout") or "")
            if res.get("timed_out") and not outputs[-1].strip():
                raise HTTPException(504, f"Le shell « {shell['name']} » ne répond pas : vérifie la console")
        return {**build_map(ws, "\n".join(outputs)), "shell": shell["name"]}

    # Utilisé par d'autres fichiers de routes
    ctx.pivot_view = pivot_view
