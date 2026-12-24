"""Mode IA."""
from __future__ import annotations

import asyncio
import time
import uuid

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from chocoscan import ai as ai_mod, dashboard, proofs as proofs_mod
from chocoscan.registry import load_registry
from chocoscan.routes.context import Context
from chocoscan.workspace import Workspace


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


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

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
                kw["draft"] = ctx.draft_report(ws, st, f)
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
        dash = dashboard.build(st, jobs.list_jobs(ws), ctx.runner.list(ws.name), load_registry()) \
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
