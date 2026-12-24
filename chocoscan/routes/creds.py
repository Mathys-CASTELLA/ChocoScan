"""Identifiants et utilisateurs trouvés."""
from __future__ import annotations

import re
import uuid

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from chocoscan import hashes as hashes_mod, journal as journal_mod
from chocoscan.routes.context import Context
from chocoscan.workspace import all_users, Cred, DomUser, merge_users


class CredBody(BaseModel):
    id: str = ""
    user: str = ""
    secret: str = ""
    kind: str = "mot de passe"
    service: str = ""
    source: str = ""
    valid: bool | None = None
    note: str = ""


class UsersBody(BaseModel):
    names: list[str]


class HashfileBody(BaseModel):
    all: bool = False


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404 = ctx.api, ctx.ws_or_404

    # ── Identifiants ─────────────────────────────────────────────────────────
    @app.post("/api/workspaces/{name}/creds", dependencies=[api])
    def save_cred(name: str, body: CredBody):
        ws = ws_or_404(name)
        if not (body.user.strip() or body.secret.strip()):
            raise HTTPException(400, "Indique au moins un utilisateur ou un secret")
        if body.id and not re.fullmatch(r"[0-9a-f]{8}", body.id):
            raise HTTPException(400, "Identifiant invalide")
        if len(body.secret) > 20000 or len(body.note) > 5000:
            raise HTTPException(400, "Trop long")
        cred = Cred(**{**body.model_dump(), "id": body.id or uuid.uuid4().hex[:8]})

        who = (cred.user or "?") + (f" ({cred.service})" if cred.service else "")

        def apply(st):
            for i, c in enumerate(st.creds):
                if c.id == cred.id:
                    if (c.user, c.secret, c.kind) == (cred.user, cred.secret, cred.kind):
                        cred.access = c.access          # le formulaire ne les renvoie pas
                    st.creds[i] = cred
                    if cred.valid and not c.valid:
                        journal_mod.add_entry(st, "cred", f"Identifiant valide : {who}", phase="access")
                    return
            st.creds.append(cred)
            journal_mod.add_entry(st, "cred", f"Identifiant {'valide ' if cred.valid else ''}noté : {who}",
                                  detail=cred.source)
        ws.update(apply)
        return cred

    @app.delete("/api/workspaces/{name}/creds/{cred_id}", dependencies=[api])
    def delete_cred(name: str, cred_id: str):
        ws = ws_or_404(name)
        ws.update(lambda st: setattr(st, "creds", [c for c in st.creds if c.id != cred_id]))
        return {"ok": True}

    @app.get("/api/workspaces/{name}/creds/{what}.txt", dependencies=[api],
             response_class=PlainTextResponse)
    def export_creds(name: str, what: str):
        """users.txt / passwords.txt alignés ligne à ligne (pour nxc --no-bruteforce)."""
        st = ws_or_404(name).load()
        rows = [c for c in st.creds if c.kind == "mot de passe" and c.valid is not False]
        if what == "users":
            return "\n".join(c.user for c in rows) + "\n"
        if what == "passwords":
            return "\n".join(c.secret for c in rows) + "\n"
        if what == "userlist":
            return "\n".join(all_users(st)) + "\n"
        if what == "hashes":
            return "\n".join(f"{c.user}:{c.secret}" for c in st.creds if "hash" in c.kind) + "\n"
        raise HTTPException(404, "users, passwords ou hashes")

    @app.post("/api/workspaces/{name}/creds/{cred_id}/hashfile", dependencies=[api])
    def cred_hashfile(name: str, cred_id: str, body: HashfileBody):
        """Écrit le hash (ou tous les hashes du même type) dans un fichier.

        S'il n'y a pas de mode hashcat pour ce hash (ex. yescrypt), le fichier est
        quand même produit : l'interface bascule alors sur john (outil john-hash),
        qui reconnaît le format tout seul.
        """
        ws = ws_or_404(name)
        st = ws.load()
        cred = next((c for c in st.creds if c.id == cred_id), None)
        if cred is None:
            raise HTTPException(404, "Identifiant introuvable")
        if "hash" not in cred.kind:
            raise HTTPException(400, "Ce n'est pas un hash")
        mode, label = hashes_mod.detect(cred.secret, cred.kind)
        group = [cred]
        if body.all and mode is not None:
            group = [c for c in st.creds if "hash" in c.kind and hashes_mod.detect(c.secret, c.kind)[0] == mode]
        lines = list(dict.fromkeys(hashes_mod.normalize(c.secret, c.kind) for c in group))
        folder = ws.jobs_dir.parent / "hashes"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / (f"mode-{mode}.hash" if (body.all and mode is not None) else f"{cred.id}.hash")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return {"path": str(path), "mode": str(mode) if mode is not None else "", "label": label, "count": len(lines)}

    @app.post("/api/workspaces/{name}/creds/{cred_id}/keyfile", dependencies=[api])
    def cred_keyfile(name: str, cred_id: str):
        """Écrit une clé privée SSH du workspace avec droits 600 pour l'utiliser avec ssh -i."""
        ws = ws_or_404(name)
        st = ws.load()
        cred = next((c for c in st.creds if c.id == cred_id), None)
        if cred is None:
            raise HTTPException(404, "Identifiant introuvable")
        if not cred.secret.strip():
            raise HTTPException(400, "Clé privée vide")
        folder = ws.dir / "keys"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{cred.id}.key"
        content = cred.secret.replace("\r\n", "\n").rstrip("\n") + "\n"
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_bytes(content.encode("utf-8"))
        tmp.replace(path)
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return {"path": str(path), "user": cred.user}

    @app.post("/api/workspaces/{name}/users", dependencies=[api])
    def add_users(name: str, body: UsersBody):
        ws = ws_or_404(name)
        names = [n.strip() for n in body.names if n.strip()][:5000]
        added = {}
        ws.update(lambda st: added.setdefault("n", merge_users(st, [DomUser(name=n, source="manuel") for n in names])))
        return {"added": added["n"]}

    @app.delete("/api/workspaces/{name}/users/{user}", dependencies=[api])
    def delete_user(name: str, user: str):
        ws = ws_or_404(name)
        ws.update(lambda st: setattr(st, "users", [u for u in st.users if u.name.lower() != user.lower()]))
        return {"ok": True}
