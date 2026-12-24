"""Résultats : preuves liées, brouillon de rapport, retrait."""
from __future__ import annotations

import contextlib
import time

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from chocoscan import journal as journal_mod, proofs as proofs_mod, repeater
from chocoscan.jobs import clean_log
from chocoscan.report import bounty_report, SEVERITY_FR
from chocoscan.routes.context import Context
from chocoscan.workspace import Finding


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


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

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
            entry = ctx.repeater_entry_or_404(ws, body.repeater)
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

    # Utilisé par d'autres fichiers de routes
    ctx.draft_report = draft_report
