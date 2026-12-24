"""Repeater HTTP, et décodeur."""
from __future__ import annotations

import time

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from chocoscan import codec, journal as journal_mod, pivot as pivot_mod, repeater
from chocoscan.routes.context import Context


class RepeaterBody(BaseModel):
    method: str = "GET"
    url: str
    headers: str = ""
    body: str = ""
    follow: bool = False
    insecure: bool = True
    raw: bool = False          # envoi par socket brute : le chemin part octet pour octet
    file_field: str = ""       # nom du champ de formulaire (défaut « file ») si file_b64 est posé
    file_name: str = ""
    file_b64: str = ""         # fichier à envoyer en multipart/form-data (octets bruts, en base64)
    file_content_type: str = ""
    basic_auth_user: str = ""  # ajoute Authorization: Basic (si aucune n'est déjà dans `headers`)
    basic_auth_password: str = ""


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


class RepeaterFuzzBody(BaseModel):
    method: str = "GET"
    url: str
    headers: str = ""
    body: str = ""
    values: str = ""
    follow: bool = False
    insecure: bool = True
    raw: bool = False


class CodecBody(BaseModel):
    op: str
    text: str = ""
    secret: str = ""
    payload: str = ""
    alg: str = ""


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

    # ── Repeater HTTP : une requête à la main, dans le scope ─────────────────
    @app.post("/api/workspaces/{name}/repeater/send", dependencies=[api])
    def repeater_send(name: str, body: RepeaterBody):
        """Envoie la requête (refus 403 hors scope), la range dans l'historique et renvoie la réponse."""
        ws = ws_or_404(name)
        socks = pivot_mod.active_socks(ws, jobs.list_jobs(ws))
        try:
            # Pivot actif : la requête sort par le tunnel, donc une appli interne
            # (172.17.0.1, 10.0.0.x) est atteignable depuis le Repeater.
            extra = dict(file_field=body.file_field, file_name=body.file_name, file_b64=body.file_b64,
                        file_content_type=body.file_content_type, basic_auth_user=body.basic_auth_user,
                        basic_auth_password=body.basic_auth_password)
            if body.raw:
                # Mode brut : octets exacts du chemin (exploits path-based IIS/ASP.NET…).
                entry = repeater.send_raw(ws.load(), body.method, body.url, body.headers, body.body,
                                          insecure=body.insecure, socks=socks, **extra)
            else:
                entry = repeater.send(ws.load(), body.method, body.url, body.headers, body.body,
                                      follow=body.follow, insecure=body.insecure, socks=socks, **extra)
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
        if ctx.max_rate(st):
            if busy := ctx.rate_busy(ws, st):
                raise HTTPException(409, busy)
            ctx.fuzzing.add(ws.name)
        try:
            return repeater.fuzz(st, body.method, body.url, body.headers, body.body,
                                 body.values, follow=body.follow, insecure=body.insecure,
                                 raw=body.raw, socks=socks, rate=ctx.max_rate(st))
        except PermissionError as e:
            raise HTTPException(403, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))
        finally:
            ctx.fuzzing.discard(ws.name)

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

    # ── Décodeur / Encodeur rapide (mini-CyberChef) ───────────────────────────
    @app.post("/api/codec", dependencies=[api])
    def codec_transform(body: CodecBody):
        """Base64, PowerShell UTF-16LE, URL, Hex, JWT, ViewState, hash et timestamps."""
        try:
            return codec.transform(body.op, body.text, body.secret, body.payload, body.alg)
        except ValueError as e:
            raise HTTPException(400, str(e))

    # Utilisé par d'autres fichiers de routes
    ctx.repeater_entry_or_404 = repeater_entry_or_404
