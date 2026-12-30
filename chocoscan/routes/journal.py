"""Journal de bord, pense-bêtes et tableau de bord."""
from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel

from chocoscan import carnet, dashboard, docs as docs_mod, journal as journal_mod, machines, webtools
from chocoscan.registry import load_registry
from chocoscan.report import writeup
from chocoscan.revshells import detect_lhost
from chocoscan.routes.context import Context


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


class LessonBody(BaseModel):
    text: str


class CheckBody(BaseModel):
    checked: bool


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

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
            known = journal_mod.find_flag(st, body.detail) if body.kind == "flag" else None
            if known is not None:              # déjà noté tout seul : ton libellé le précise
                known.text, known.phase = text, p or known.phase
                out["e"] = known
                return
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

    # ── Carnet : ce qui a marché sur les anciennes boxes ─────────────────────
    @app.get("/api/workspaces/{name}/carnet", dependencies=[api])
    def get_carnet(name: str):
        """Les anciennes boxes qui ressemblent à celle-ci, avec les commandes adaptées à cette cible."""
        st = ws_or_404(name).load()
        known = carnet.pages(jobs.list_jobs, skip=name)
        return carnet.view(name, st, known, (st.lhost or detect_lhost()) if known else "")

    @app.get("/api/carnet", dependencies=[api])
    def all_carnet():
        """Toutes les pages, la plus récente d'abord."""
        found = [{k: v for k, v in p.items() if k not in ("techs", "lhost", "moved")}
                 | {"techs": [t["label"] for t in p["techs"].values() if t["label"]]} for p in carnet.pages(jobs.list_jobs)]
        return {"pages": sorted(found, key=lambda p: p["ts"], reverse=True)}

    @app.put("/api/workspaces/{name}/lesson", dependencies=[api])
    def set_lesson(name: str, body: LessonBody):
        if len(body.text) > carnet.MAX_LESSON:
            raise HTTPException(400, f"{carnet.MAX_LESSON} caractères au plus")
        ws = ws_or_404(name)
        ws.update(lambda st: setattr(st, "lesson", body.text.strip()))
        return {"lesson": body.text.strip()}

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
        ctx.settle_lookup(name, st)
        news = ws.news_in_scope(st, limit=1) if st.mode == "bounty" else None
        js_count = len(webtools.js_targets(ws, st, 100_000)) if st.mode == "bounty" else 0
        return JSONResponse(dashboard.build(st, jobs.list_jobs(ws), ctx.runner.list(name), load_registry(), news, js_count,
                                            machines.without_target(ws, st)))
