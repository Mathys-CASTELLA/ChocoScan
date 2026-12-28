"""OSINT."""
from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from chocoscan import osint, sitewords
from chocoscan.routes.context import Context


class OsintUsers(BaseModel):
    names: list[str] | None = None        # « Prénom Nom », une personne par ligne (LinkedIn, site, organigramme)
    format: str = "prenom.nom"
    from_emails: bool = False             # ou : les adresses trouvées (partie avant @)


class OsintPasswords(BaseModel):
    keywords: list[str] | None = None     # mots-clés (nom de la box/société, projet…), un par ligne
    names: list[str] | None = None        # « Prénom Nom » : prénom et nom en tirent des bases


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404 = ctx.api, ctx.ws_or_404

    # ── OSINT ─────────────────────────────────────────────────────────────────
    @app.get("/api/workspaces/{name}/osint", dependencies=[api])
    def osint_view(name: str):
        """Scope, adresses, format des identifiants, messagerie, infrastructure, noms et métadonnées."""
        ws = ws_or_404(name)
        st = ws.load()
        emails = [{**e, "in_scope": osint.email_allowed(st, e["email"]),
                   "person": e["email"].split("@")[0] not in osint.GENERIC} for e in st.osint_emails]
        known = {u.name.lower() for u in st.users}
        people = osint.person_locals(st)
        return {"scope": st.osint_scope, "kinds": {e: osint.kind_of(e) for e in st.osint_scope},
                "domains": sorted({e for e in st.osint_scope if osint.kind_of(e) == "domain"} | ({st.domain} if st.domain else set())),
                "emails": emails, "format": osint.detect_format([e["email"] for e in emails if e["in_scope"]]),
                "people": len(people), "people_new": len([p for p in people if p not in known]),
                "mail": list(st.osint_mail.values()), "formats": osint.FORMATS,
                "infra": sorted(st.osint_infra.values(), key=lambda h: (h.get("private", False), h.get("country", ""), h.get("ip", ""))),
                "countries": osint.country_summary({k: v for k, v in st.osint_infra.items() if not v.get("private")}),
                "names": st.osint_names, "site_words": sitewords.read_words(ws), "meta": st.osint_meta, "docs_dir": ctx.docs_dir(ws),
                "defaults": {**ctx.osint_defaults(st), "docs_dir": ctx.docs_dir(ws)}}

    @app.post("/api/workspaces/{name}/osint/users", dependencies=[api])
    def osint_users(name: str, body: OsintUsers):
        """Ajoute des identifiants probables à la liste d'utilisateurs (kerbrute, spraying, AS-REP…)."""
        ws = ws_or_404(name)
        if body.names is not None and len(body.names) > osint.MAX_NAMES:
            raise HTTPException(400, f"{osint.MAX_NAMES} noms au plus")
        try:
            names = osint.generate(body.names or [], body.format) if body.names else []
        except ValueError as e:
            raise HTTPException(400, str(e))
        from chocoscan.workspace import DomUser, merge_users
        added = {}

        def apply(st):
            users = list(names) + (osint.person_locals(st) if body.from_emails else [])
            added["n"] = merge_users(st, [DomUser(name=u, source="osint") for u in users])
            added["total"] = len(users)
        ws.update(apply)
        return {"added": added["n"], "total": added["total"], "sample": names[:5]}

    @app.post("/api/workspaces/{name}/osint/passwords", dependencies=[api])
    def osint_passwords(name: str, body: OsintPasswords):
        """Mots de passe candidats (nom de la box/société, employés trouvés) : proposition, pas
        des identifiants confirmés ; prêts pour un spray (nxc, hydra)."""
        if body.keywords and len(body.keywords) > osint.MAX_PASSWORD_WORDS:
            raise HTTPException(400, f"{osint.MAX_PASSWORD_WORDS} mots-clés au plus")
        if body.names and len(body.names) > osint.MAX_NAMES:
            raise HTTPException(400, f"{osint.MAX_NAMES} noms au plus")
        pwds = osint.passwords(body.keywords or [], body.names or [])
        ws = ws_or_404(name)
        ws.osint_passwords_file.write_text("\n".join(pwds) + ("\n" if pwds else ""), encoding="utf-8")
        return {"added": len(pwds), "sample": pwds[:8]}
