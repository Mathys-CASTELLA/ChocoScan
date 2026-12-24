"""Bug bounty : scope, nouveautés, captures, comparateur A/B, rapports envoyés."""
from __future__ import annotations

import math
import time
import uuid
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel

from chocoscan import scopeimport, webtools
from chocoscan.routes.context import Context
from chocoscan.workspace import host_in_scope, parse_ab_request, validate_session_headers, Workspace


class ScopeText(BaseModel):
    text: str


class AbBody(BaseModel):
    a_headers: str = ""
    a_marker: str = ""
    b_headers: str = ""
    b_marker: str = ""
    requests: list[str] = []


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


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404 = ctx.api, ctx.ws_or_404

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
