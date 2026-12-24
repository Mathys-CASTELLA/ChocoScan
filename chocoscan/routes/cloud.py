"""Cloud."""
from __future__ import annotations

import re
import time

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

from chocoscan import cloud
from chocoscan.routes.context import Context


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404 = ctx.api, ctx.ws_or_404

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
