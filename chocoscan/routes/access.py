"""Accès initial : reverse shells, fichiers rapatriés."""
from __future__ import annotations

import asyncio
import contextlib
import json
import tempfile
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel

from chocoscan import (chromedecrypt, hashes as hashes_mod, kdbx, loot as loot_mod, nsscrypt,
                        shells as shells_mod)
from chocoscan.journal import add_entry
from chocoscan.registry import load_registry
from chocoscan.revshells import (build_shells, build_war, detect_lhost, interfaces, lhost_warning,
                                 staging as revshell_staging)
from chocoscan.routes.context import Context
from chocoscan.workspace import shown_name


class LootGrab(BaseModel):
    text: str = ""                        # sortie de console contenant le(s) bloc(s) base64


class RevShell(BaseModel):
    lhost: str = ""                       # IP d'écoute (vide = détection auto : tun0 en priorité)
    lport: int = 4444                     # port du listener
    os: str = "linux"                     # linux | windows : forme du payload servi et du trigger


class FirefoxDecrypt(BaseModel):
    key: str                              # key4.db / key3.db, nom dans le butin
    logins: str                           # logins.json / signons.sqlite, nom dans le butin
    password: str = ""                    # Primary Password ("" : essaie sans mot de passe)


class KeepassOpen(BaseModel):
    file: str                             # .kdbx, nom dans le butin
    password: str = ""                    # mot de passe maître (déjà cassé par crack-file, ou connu)


class ChromeDecrypt(BaseModel):
    file: str                             # « Login Data », nom dans le butin


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

    # ── Divers ────────────────────────────────────────────────────────────────
    @app.get("/api/revshells", dependencies=[api])
    def revshells(lhost: str, lport: int = 4444):
        try:
            return build_shells(lhost, lport)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.get("/api/workspaces/{name}/lhost", dependencies=[api])
    def lhost_info(name: str):
        """Ton IP pour les commandes : celle que tu as choisie, sinon tun0, et ce qui cloche."""
        st = ws_or_404(name).load()
        addrs, auto = interfaces(), detect_lhost()
        return {"lhost": st.lhost or auto, "saved": st.lhost, "auto": auto, "addresses": addrs,
                "warning": lhost_warning(st.lhost, st.target, addrs)}

    @app.get("/api/revshells/war", dependencies=[api])
    def revshell_war(lhost: str, lport: int = 4444, jsp_name: str = "shell"):
        """.war prêt à téléverser dans le Tomcat Manager (/manager/text/deploy) : un seul JSP qui
        ouvre un shell vers lhost:lport en visitant /<app>/<jsp_name>.jsp (Jerry). Rien n'est
        envoyé à une cible ici — juste le fichier, à déployer soi-même avec ses identifiants."""
        try:
            jsp_name, war = build_war(lhost, lport, jsp_name)
        except ValueError as e:
            raise HTTPException(400, str(e))
        return Response(war, media_type="application/java-archive",
                        headers={"Content-Disposition": f'attachment; filename="{jsp_name}.war"'})

    @app.post("/api/workspaces/{name}/revshell", dependencies=[api])
    async def revshell_setup(name: str, body: RevShell):
        """Monte la chaîne reverse shell en une fois : payload servi, listener, trigger.

        Dépose le payload (rev.sh / rev.ps1) dans un dossier servi du workspace, lance le
        serveur HTTP qui le sert et le listener qui attend la connexion, puis renvoie
        l'URL de staging et le one-liner à exécuter sur la cible.
        """
        ws = ws_or_404(name)
        lhost = body.lhost or ws.load().lhost or detect_lhost()
        serve_dir = ws.dir / "revshell"
        job_list = jobs.list_jobs(ws)
        sess = shells_mod.sessions(ws, job_list)["sessions"]
        # Deuxième clic : on garde le serveur du payload et le listener qui attend encore,
        # au lieu d'empiler des serveurs HTTP et des nc sur un port déjà pris.
        serve_id, http_port = shells_mod.payload_server(job_list, serve_dir, avoid=body.lport)
        listener_id = next((s["id"] for s in sess if s["tool"] == "listener" and s["alive"]
                            and not s["connected"] and s["port"] == body.lport), None)
        if not serve_id:
            http_port = shells_mod.next_port(sess, preferred=8000)
            if http_port == body.lport:
                http_port = shells_mod.next_port([*sess, {"alive": True, "port": body.lport}], preferred=8001)
        try:
            plan = revshell_staging(lhost, body.lport, body.os, http_port)
        except ValueError as e:
            raise HTTPException(400, str(e))
        taken = any(x["alive"] and x["port"] == body.lport for x in sess)     # un shell déjà reçu l'occupe
        if not listener_id and (taken or not shells_mod.port_is_free(body.lport)):
            free = shells_mod.next_port(sess)
            raise HTTPException(400, f"Port {body.lport} déjà utilisé (ou réservé à root) : essaie {free}")
        serve_dir.mkdir(parents=True, exist_ok=True)
        # LF même sous Windows : un \r dans rev.sh ferait échouer bash sur la cible
        (serve_dir / plan["filename"]).write_text(plan["content"], encoding="utf-8", newline="\n")
        reg = load_registry()
        notes: list[str] = []

        async def launch_tool(tool_id: str, values: dict):
            try:
                return await ctx.launch(ws, reg.get(tool_id), values)
            except (KeyError, RuntimeError, ValueError, PermissionError) as e:
                notes.append(f"{tool_id} non lancé : {e}")
                return None

        reused = [name for name, jid in (("serveur", serve_id), ("listener", listener_id)) if jid]
        if not serve_id:
            job = await launch_tool("serve-peas", {"http_port": str(http_port), "peas_dir": str(serve_dir)})
            serve_id = job.id if job else None
        if not listener_id:
            job = await launch_tool("listener", {"lport": str(body.lport)})
            listener_id = job.id if job else None
        if listener_id:                       # les boutons sous la console suivent l'OS de la cible
            with contextlib.suppress(ValueError):
                shells_mod.set_os(ws, jobs.list_jobs(ws), listener_id, plan["os"])
        # La commande va chercher le payload tout de suite : elle n'est donnée qu'une fois le serveur prêt
        if serve_id:
            server = jobs.jobs[serve_id]
            if not await shells_mod.wait_listening(http_port, lambda: server.status == shells_mod.RUNNING):
                if server.status == shells_mod.RUNNING:
                    notes.append("Le serveur du payload ne répond pas encore : "
                                 "attends un instant avant de lancer la commande")
                else:
                    notes.append("Le serveur du payload s'est arrêté : ouvre son job pour voir pourquoi")
                    serve_id = None
        return {**plan, "lhost": lhost, "lport": body.lport, "http_port": http_port,
                "serve_dir": str(serve_dir), "serve_job": serve_id, "listener_job": listener_id,
                "reused": reused,
                "notes": notes}

    # ── Butin : rapatrier un fichier de la cible par la console du shell ──────────
    @app.get("/api/postexploit/grab-command", dependencies=[api])
    def loot_grab_command(path: str, os: str = "linux"):
        """Commande à lancer dans le shell reçu pour faire revenir un fichier par la console."""
        try:
            return loot_mod.grab_command(path, os)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/workspaces/{name}/loot/grab", dependencies=[api])
    def loot_grab(name: str, body: LootGrab):
        """Décode les fichiers encodés dans une sortie de console et les range dans loot/."""
        ws = ws_or_404(name)
        files = loot_mod.extract(body.text)
        if not files:
            raise HTTPException(404, "Aucun bloc de fichier trouvé : vérifie que tu as bien collé "
                                     "la sortie complète, marqueurs compris.")
        saved, errors = [], []
        for f in files:
            if "error" in f:
                errors.append({"name": f["name"], "error": f["error"]})
                continue
            p = loot_mod.save(ws, f["name"], f["data"])
            saved.append({"name": p.name, "size": f["size"]})
        return {"saved": saved, "errors": errors}

    @app.get("/api/workspaces/{name}/loot", dependencies=[api])
    def loot_list(name: str):
        return {"files": loot_mod.listing(ws_or_404(name))}

    @app.post("/api/workspaces/{name}/loot/upload", dependencies=[api], status_code=201)
    async def loot_upload(name: str, request: Request, filename: str = Query(...)):
        """Fichier déposé depuis ton navigateur (capture, image de challenge…) : rangé dans loot/."""
        ws = ws_or_404(name)
        with tempfile.TemporaryFile() as tmp:                # une grosse capture ne tient pas forcément en mémoire
            size = 0
            async for chunk in request.stream():
                size += len(chunk)
                if size > loot_mod.MAX_UPLOAD:
                    raise HTTPException(413, f"Fichier trop lourd ({loot_mod.MAX_UPLOAD // 1024 ** 2} Mo au plus)")
                tmp.write(chunk)
            if not size:
                raise HTTPException(400, "Fichier vide")
            tmp.seek(0)
            p = await asyncio.to_thread(loot_mod.save_stream, ws, filename, tmp)
        return {"name": p.name, "size": size, "path": str(p)}

    @app.get("/api/workspaces/{name}/loot/file", dependencies=[api])
    def loot_file(name: str, file: str):
        f = loot_mod.path_in_loot(ws_or_404(name), file)
        if f is None:
            raise HTTPException(404, "Fichier introuvable")
        return FileResponse(f, filename=shown_name(f.name), media_type="application/octet-stream",
                            headers={"Content-Security-Policy": "sandbox"})

    @app.delete("/api/workspaces/{name}/loot/file", dependencies=[api])
    def loot_delete(name: str, file: str):
        f = loot_mod.path_in_loot(ws_or_404(name), file)
        if f is None:
            raise HTTPException(404, "Fichier introuvable")
        f.unlink()
        return {"ok": True}

    # ── Firefox : déchiffrer un profil rapatrié dans le butin, sans quitter l'interface ────────
    @app.get("/api/workspaces/{name}/firefox/profiles", dependencies=[api])
    def firefox_profiles(name: str):
        """Fichiers du butin reconnus comme un profil Firefox, groupés par rôle (par contenu,
        jamais par nom : un doublon renommé par un deuxième rapatriement, key4-2.db, est reconnu
        pareil que l'original). Le chemin absolu sert à préremplir le cassage par wordlist
        (même convention que /loot : ce champ attend un chemin, pas un nom)."""
        d = loot_mod.readable_dir(ws_or_404(name))
        groups = nsscrypt.scan_loot(d)
        return {"files": {kind: [{"name": n, "path": str(d / n)} for n in names] for kind, names in groups.items()}}

    @app.post("/api/workspaces/{name}/firefox/decrypt", dependencies=[api])
    def firefox_decrypt(name: str, body: FirefoxDecrypt):
        """Déchiffre un profil (key4.db+logins.json ou key3.db+signons.sqlite) déjà dans le
        butin. Le résultat est rangé dans le butin et les identifiants trouvés ajoutés tout
        seuls (comme un outil de cassage). 401 : Primary Password requis ou incorrect."""
        ws = ws_or_404(name)
        if len(body.password) > 1000:
            raise HTTPException(400, "Mot de passe trop long")
        key_path = loot_mod.path_in_loot(ws, body.key)
        logins_path = loot_mod.path_in_loot(ws, body.logins)
        if key_path is None or logins_path is None:
            raise HTTPException(404, "Fichier introuvable dans le butin")
        try:
            logins = nsscrypt.decrypt_profile(key_path, logins_path, body.password)
        except nsscrypt.WrongPassword as e:
            raise HTTPException(401, str(e))
        except nsscrypt.UnrecognizedProfile as e:
            raise HTTPException(400, str(e))

        found = [l for l in logins if "error" not in l]
        added = 0
        if found:
            new_creds = [hashes_mod.new_cred(user=l["user"], secret=l["password"], kind="mot de passe",
                                            service=l.get("hostname", ""), source="Firefox (déchiffré)")
                         for l in found]

            def apply(st) -> None:
                nonlocal added
                added = hashes_mod.merge_creds(st, new_creds)
                if added:
                    add_entry(st, "cred", f"{added} identifiant(s) Firefox déchiffré(s)",
                             detail=Path(body.key).name, phase="access")
            ws.update(apply)

        out_path = loot_mod.loot_dir(ws) / loot_mod.safe_name(f"firefox-{Path(body.key).stem}.json")
        out_path.write_text(json.dumps(logins, ensure_ascii=False, indent=2), encoding="utf-8")
        return {"logins": logins, "added": added, "saved_as": out_path.name}

    # ── KeePass : ouvrir une base .kdbx (mot de passe déjà cassé par crack-file, ou connu) ──────
    @app.get("/api/workspaces/{name}/keepass/files", dependencies=[api])
    def keepass_files(name: str):
        """Fichiers du butin reconnus comme une base KeePass (.kdbx, par contenu)."""
        d = loot_mod.readable_dir(ws_or_404(name))
        return {"files": [{"name": n, "path": str(d / n)} for n in kdbx.scan_loot(d)]}

    @app.post("/api/workspaces/{name}/keepass/open", dependencies=[api])
    def keepass_open(name: str, body: KeepassOpen):
        """Ouvre une base .kdbx (KDBX 3.1 ou 4) déjà dans le butin et liste ses identifiants.
        401 : mot de passe maître requis ou incorrect."""
        ws = ws_or_404(name)
        if len(body.password) > 1000:
            raise HTTPException(400, "Mot de passe trop long")
        path = loot_mod.path_in_loot(ws, body.file)
        if path is None:
            raise HTTPException(404, "Fichier introuvable dans le butin")
        try:
            entries = kdbx.open_database(path, body.password)
        except kdbx.WrongPassword as e:
            raise HTTPException(401, str(e))
        except kdbx.UnsupportedDatabase as e:
            raise HTTPException(400, str(e))

        added = 0
        if entries:
            new_creds = [hashes_mod.new_cred(user=e.get("user", ""), secret=e["password"], kind="mot de passe",
                                            service=e.get("url") or e.get("title", ""), source="KeePass (déchiffré)")
                         for e in entries if e.get("password")]

            def apply(st) -> None:
                nonlocal added
                added = hashes_mod.merge_creds(st, new_creds)
                if added:
                    add_entry(st, "cred", f"{added} identifiant(s) KeePass déchiffré(s)",
                             detail=Path(body.file).name, phase="access")
            ws.update(apply)

        out_path = loot_mod.loot_dir(ws) / loot_mod.safe_name(f"keepass-{Path(body.file).stem}.json")
        out_path.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")
        return {"entries": entries, "added": added, "saved_as": out_path.name}

    # ── Chrome/Chromium/Edge/Brave : « Login Data » Linux sans trousseau, hors ligne ────────────
    @app.get("/api/workspaces/{name}/chrome/files", dependencies=[api])
    def chrome_files(name: str):
        """Fichiers du butin reconnus comme un « Login Data » Chrome/Chromium (par contenu)."""
        d = loot_mod.readable_dir(ws_or_404(name))
        return {"files": [{"name": n, "path": str(d / n)} for n in chromedecrypt.scan_loot(d)]}

    @app.post("/api/workspaces/{name}/chrome/decrypt", dependencies=[api])
    def chrome_decrypt(name: str, body: ChromeDecrypt):
        """Déchiffre un « Login Data » déjà dans le butin (pas de mot de passe : la clé est fixe
        sur un Linux sans trousseau — voir chromedecrypt.py pour ce qui est hors sujet)."""
        ws = ws_or_404(name)
        path = loot_mod.path_in_loot(ws, body.file)
        if path is None:
            raise HTTPException(404, "Fichier introuvable dans le butin")
        try:
            logins = chromedecrypt.decrypt_profile(path)
        except chromedecrypt.UnrecognizedFile as e:
            raise HTTPException(400, str(e))

        found = [l for l in logins if "error" not in l]
        added = 0
        if found:
            new_creds = [hashes_mod.new_cred(user=l["user"], secret=l["password"], kind="mot de passe",
                                            service=l.get("url", ""), source="Chrome (déchiffré)")
                         for l in found]

            def apply(st) -> None:
                nonlocal added
                added = hashes_mod.merge_creds(st, new_creds)
                if added:
                    add_entry(st, "cred", f"{added} identifiant(s) Chrome déchiffré(s)",
                             detail=Path(body.file).name, phase="access")
            ws.update(apply)

        out_path = loot_mod.loot_dir(ws) / loot_mod.safe_name(f"chrome-{Path(body.file).stem}.json")
        out_path.write_text(json.dumps(logins, ensure_ascii=False, indent=2), encoding="utf-8")
        return {"logins": logins, "added": added, "saved_as": out_path.name}
