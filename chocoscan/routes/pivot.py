"""Pivot réseau : tunnel, routage des outils, carte de l'interne."""
from __future__ import annotations

import shutil

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from chocoscan import pivot as pivot_mod, remote as remote_mod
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


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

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

    # Utilisé par d'autres fichiers de routes
    ctx.pivot_view = pivot_view
