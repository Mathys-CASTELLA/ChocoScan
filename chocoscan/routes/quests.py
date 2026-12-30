"""Quêtes : missions à valider, sonde et actions en un clic."""
from __future__ import annotations

import asyncio
import re
import shlex
import shutil
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from chocoscan import (adpaths, exploits, journal as journal_mod, pivot as pivot_mod, postexploit, quests as quests_mod, shells
                       as shells_mod)
from chocoscan.jobs import job_env
from chocoscan.registry import extra_path, load_registry, Tool
from chocoscan.routes.context import Context
from chocoscan.workspace import check_scope, Cred


class QuestProbe(BaseModel):
    text: str
    os: str = "linux"


class QuestToggle(BaseModel):
    done: bool = True


class CredTestBody(BaseModel):
    job_id: str = ""


class QuickTunnelBody(BaseModel):
    cred_id: str


class PocFetch(BaseModel):
    edb_id: str


class ExploitRun(BaseModel):
    path: str
    args: str = ""
    aim: exploits.Choice = ""       # quand l'IP redirige vers un nom


_POC_EXT = {".py": "python3", ".rb": "ruby", ".pl": "perl", ".php": "php", ".sh": "bash"}


def _poc_interpreter(path: Path, content: str) -> str:
    """Interpréteur à utiliser pour un PoC, d'après son shebang puis son extension (vide si à compiler)."""
    first = next((ln for ln in content.lstrip().splitlines()[:1]), "")
    if first.startswith("#!"):
        for needle, interp in (("python", "python3"), ("ruby", "ruby"), ("perl", "perl"),
                               ("php", "php"), ("bash", "bash"), ("zsh", "bash"), ("/sh", "sh")):
            if needle in first:
                return interp
    return _POC_EXT.get(path.suffix.lower(), "")


def _poc_run_command(state, path: Path, interp: str) -> str:
    """Commande de lancement suggérée, cible pré-remplie — à ajuster selon l'en-tête du PoC."""
    if not interp:
        return ""
    target = (getattr(state, "target", "") or "<cible>")
    return f"{interp} {shlex.quote(str(path))} {target}   # ajuste les arguments d'après l'en-tête du PoC"


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404, jobs = ctx.api, ctx.ws_or_404, ctx.jobs

    # ── Quêtes : missions à valider après l'accès initial ────────────────────────
    def quests_view(ws) -> dict:
        st = ws.load()
        listed = jobs.list_jobs(ws)
        return quests_mod.build(st, shells_mod.sessions(ws, listed)["sessions"], adpaths.load(ws.dir),
                                quests_mod.vhost_lists(listed))

    @app.get("/api/workspaces/{name}/quests", dependencies=[api])
    def get_quests(name: str):
        # Réponse déjà en types simples : sans JSONResponse, FastAPI recopierait chaque valeur avant de l'écrire
        return JSONResponse(quests_view(ws_or_404(name)))

    @app.post("/api/workspaces/{name}/quests/probe", dependencies=[api])
    def quests_probe(name: str, body: QuestProbe):
        """Enregistre une sonde PrivEsc (sortie collée ou issue du shell) et renvoie les quêtes."""
        if len(body.text) > 500_000:
            raise HTTPException(400, "Sortie trop longue")
        os_name = "windows" if str(body.os).lower().startswith("win") else "linux"
        analyzed = (postexploit.analyze_windows_priv(body.text) if os_name == "windows"
                    else postexploit.analyze_linux_priv(body.text))
        # analyze_windows_priv() range ses pistes dans "privileges" / "checks", pas "findings" :
        # sans cette conversion, une sonde Windows ne fait jamais apparaître de quête secondaire.
        findings = (postexploit.windows_findings(analyzed) if os_name == "windows"
                    else analyzed.get("findings", []))
        ws = ws_or_404(name)
        ws.update(lambda st: setattr(st, "privesc", {
            "ts": time.time(), "os": os_name, "raw": body.text[:60_000],
            "findings": findings, "summary": analyzed.get("summary", "")}))
        return quests_view(ws)

    @app.post("/api/workspaces/{name}/quests/creds/{cred_id}/test", dependencies=[api])
    async def quest_test_cred(name: str, cred_id: str, body: CredTestBody):
        """Rejoue un mot de passe trouvé sur les comptes locaux (su), dans le shell actif."""
        ws = ws_or_404(name)
        st = ws.load()
        cred = next((c for c in st.creds if c.id == cred_id), None)
        if cred is None or cred.kind != "mot de passe" or not cred.secret:
            raise HTTPException(404, "Identifiant introuvable ou pas un mot de passe")
        sess = shells_mod.active_session(ws, jobs.list_jobs(ws))
        job_id = body.job_id or (sess["id"] if sess else "")
        if not job_id:
            raise HTTPException(409, "Aucun shell actif : ouvre d'abord un shell")
        users = postexploit.section((st.privesc or {}).get("raw", ""), "USERS")
        candidates = list(dict.fromkeys(
            [u.split(":", 1)[0] for u in users if u.split(":", 1)[0]] + ([cred.user] if cred.user else [])))
        candidates = [u for u in candidates if re.fullmatch(r"[\w.-]{1,32}", u)][:12] or [cred.user or "root"]
        cmd = "; ".join(
            # L'invite « Password: » part sur stderr, sans retour à la ligne : mélangée à la réponse, elle la cachait
            f"echo {shlex.quote(cred.secret)} | su {shlex.quote(u)} -c id 2>/dev/null | grep -q '^uid=' "
            f"&& echo OK:{u} || echo NO:{u}" for u in candidates)
        # root passe su sans mot de passe : tous les comptes sembleraient valides
        cmd = f'if [ "$(id -u)" = 0 ]; then echo IS:ROOT; else {cmd}; fi'
        try:
            res = await jobs.exec_shell(job_id, cmd, timeout=60)     # su attend 2 à 3 s après chaque refus
        except KeyError as e:
            raise HTTPException(409, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))
        if any(ln.strip() == "IS:ROOT" for ln in res.get("stdout", "").splitlines()):
            raise HTTPException(409, "Ce shell est déjà root : su n'y demande aucun mot de passe, "
                                     "le test ne prouverait rien")
        ok = sorted({ln.split(":", 1)[1] for ln in res.get("stdout", "").splitlines() if ln.startswith("OK:")})
        out: dict = {}

        def apply(stt):
            found = []
            for u in ok:
                if u == cred.user:
                    ref = next((c for c in stt.creds if c.id == cred_id), None)
                    if ref and not ref.valid:
                        ref.valid = True
                        ref.service = ref.service or "su (local)"
                        journal_mod.add_entry(stt, "cred", f"Identifiant valide : {u} (su, local)", phase="access")
                    found.append(u)
                    continue
                dup = next((c for c in stt.creds if c.user == u and c.secret == cred.secret), None)
                if dup is None:
                    stt.creds.append(Cred(id=uuid.uuid4().hex[:8], user=u, secret=cred.secret, kind="mot de passe",
                                          service="su (local)", valid=True,
                                          source=f"réutilisé (mot de passe de {cred.user or '?'})"))
                    journal_mod.add_entry(stt, "cred", f"Identifiant valide : {u} (réutilisé, su)", phase="access")
                elif not dup.valid:
                    dup.valid = True
                found.append(u)
            out["found"] = found
        ws.update(apply)
        return {"tested": candidates, "ok": out.get("found", [])}

    @app.post("/api/workspaces/{name}/quests/tunnel", dependencies=[api])
    async def quest_tunnel(name: str, body: QuickTunnelBody):
        """Monte un tunnel SSH -D avec un identifiant déjà valide, et route les autres outils dessus."""
        ws = ws_or_404(name)
        st = ws.load()
        cred = next((c for c in st.creds if c.id == body.cred_id), None)
        if cred is None or not cred.valid or cred.kind != "mot de passe" or not cred.user:
            raise HTTPException(400, "Choisis un mot de passe déjà valide, avec un utilisateur")
        existing = pivot_mod.tunnels(ws, jobs.list_jobs(ws))       # le sien : celui d'une autre machine n'y change rien
        if existing["socks"] and existing["route_tools"]:
            return {"ok": True, "already": True, **existing["socks"]}
        tool = load_registry().get("ssh-socks")
        if not tool.installed:
            raise HTTPException(400, f"{tool.needs} n'est pas installé")
        port = shells_mod.next_port([], preferred=1080)
        try:
            job = await ctx.launch(ws, tool, {"user": cred.user, "socks_port": str(port)})
        except (KeyError, RuntimeError, ValueError, PermissionError) as e:
            raise HTTPException(400, f"Tunnel non lancé : {e}")
        q = jobs.subscribe()
        sent, deadline = False, time.monotonic() + 10
        try:
            while time.monotonic() < deadline:
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=deadline - time.monotonic())
                except asyncio.TimeoutError:
                    break
                if ev.get("type") == "output" and ev.get("job") == job.id:
                    if not sent and re.search(r"(?i)password", str(ev.get("data") or "")):
                        await jobs.write(job.id, cred.secret + "\n")
                        sent = True
                elif (ev.get("type") == "job" and isinstance(ev.get("job"), dict)
                      and ev["job"].get("id") == job.id and ev["job"].get("status") != "running"):
                    break
        finally:
            jobs.unsubscribe(q)
        if not sent:
            await jobs.cancel(job.id)
            raise HTTPException(400, "Pas d'invite de mot de passe reçue : regarde la console du job")
        up = False
        for _ in range(20):
            await asyncio.sleep(0.5)
            if pivot_mod.socks_alive(port):
                up = True
                break
        if not up:
            await jobs.cancel(job.id)
            raise HTTPException(400, "Le tunnel ne répond pas : mot de passe refusé ou SSH injoignable")
        def mark_service(stt):
            ref = next((c for c in stt.creds if c.id == cred.id), None)
            if ref and not ref.service:
                ref.service = "ssh"
        ws.update(mark_service)
        pivot_mod.set_active(ws, jobs.list_jobs(ws), job.id)
        pivot_mod.set_route_tools(ws, jobs.list_jobs(ws), True)
        return {"ok": True, "job": job.id, "host": "127.0.0.1", "port": port}

    @app.post("/api/workspaces/{name}/quests/poc", dependencies=[api])
    async def quest_poc(name: str, body: PocFetch):
        """Récupère un PoC depuis Exploit-DB (searchsploit -m) dans le workspace, et le renvoie à lire."""
        ws = ws_or_404(name)
        if not re.fullmatch(r"\d{1,8}", body.edb_id or ""):
            raise HTTPException(400, "Identifiant Exploit-DB invalide")
        if shutil.which("searchsploit", path=extra_path()) is None:
            raise HTTPException(400, "searchsploit n'est pas installé")
        poc_dir = ws.dir / "pocs"
        poc_dir.mkdir(parents=True, exist_ok=True)
        before = {p.name for p in poc_dir.glob("*")}
        try:
            proc = await asyncio.create_subprocess_exec(
                "searchsploit", "-m", body.edb_id, cwd=str(poc_dir),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
        except (OSError, asyncio.TimeoutError) as e:
            raise HTTPException(400, f"searchsploit a échoué : {e}")
        text = out.decode(errors="replace")
        m = re.search(r"(?mi)^\s*Copied to:\s*(.+?)\s*$", text)
        path = Path(m.group(1).strip('"')) if m else None
        if path is None or not path.is_file():
            fresh = [p for p in poc_dir.glob("*") if p.name not in before and p.is_file()]
            path = max(fresh, key=lambda p: p.stat().st_mtime) if fresh else None
        if path is None or not path.is_file():
            raise HTTPException(404, f"PoC introuvable : {text[:200]}")
        content = path.read_text(errors="replace")[:40_000]
        interp = _poc_interpreter(path, content)
        return {"path": str(path.resolve()), "name": path.name, "interpreter": interp,
                "content": content, "run_command": _poc_run_command(ws.load(), path, interp)}

    @app.post("/api/workspaces/{name}/quests/exploit", dependencies=[api])
    async def quest_exploit(name: str, body: ExploitRun):
        """Lance un PoC déjà récupéré (interpréteur connu, fichier du workspace, sans shell)."""
        ws = ws_or_404(name)
        st = ws.load()
        poc_dir = (ws.dir / "pocs").resolve()
        try:
            poc = Path(body.path).resolve()
        except (OSError, ValueError, RuntimeError):
            raise HTTPException(400, "Chemin de PoC invalide")
        if poc_dir not in poc.parents or not poc.is_file():
            raise HTTPException(400, "Le PoC doit être un fichier récupéré dans ce workspace")
        interp = _poc_interpreter(poc, poc.read_text(errors="replace")[:4_000])
        if not interp:
            raise HTTPException(400, "PoC non lançable automatiquement (à compiler ou éditer à la main)")
        if shutil.which(interp) is None:
            raise HTTPException(400, f"{interp} n'est pas installé")
        try:
            extra = shlex.split(body.args or "")
        except ValueError as e:
            raise HTTPException(400, f"Arguments illisibles : {e}")
        # Tout argument qui ressemble à un hôte/URL doit rester dans le scope de la mission.
        for a in extra:
            host = urlsplit(a).hostname if "://" in a else a
            if host and re.fullmatch(r"[\w.-]+", host) and "." in host:
                try:
                    check_scope({"target": host}, st.scope, st.exclude)
                except (ValueError, PermissionError) as e:
                    raise HTTPException(400, str(e))
        # Après le scope : le nom choisi mène à l'IP qui vient d'y être vérifiée
        extra, redirect = exploits.choose(st, extra, extra, poc.read_text(errors="replace"), body.aim)
        if redirect:
            return {"redirect": redirect}
        tool = Tool(id="exploit-run", name=f"PoC {poc.name}"[:60], phase="exploits",
                    cmd=f"{interp} {poc.name}", pty=True)
        out_base = jobs.new_out_base(ws, tool)
        try:
            job = await jobs.start(ws, tool, [interp, str(poc), *extra], out_base, extra_env=job_env(ws, tool))
        except (RuntimeError, OSError) as e:
            raise HTTPException(400, str(e))
        ws.update(lambda s: journal_mod.add_entry(s, "note", f"PoC lancé : {poc.name}", phase="access"))
        return job.to_dict()

    @app.post("/api/workspaces/{name}/quests/{quest_id:path}", dependencies=[api])
    def set_quest(name: str, quest_id: str, body: QuestToggle):
        ws = ws_or_404(name)
        try:
            ws.update(lambda st: quests_mod.toggle(st, quest_id, body.done))
        except ValueError as e:
            raise HTTPException(400, str(e))
        return quests_view(ws)

    @app.delete("/api/workspaces/{name}/quests/{quest_id:path}", dependencies=[api])
    def hide_quest(name: str, quest_id: str):
        ws = ws_or_404(name)
        try:
            ws.update(lambda st: quests_mod.hide(st, quest_id))
        except ValueError as e:
            raise HTTPException(400, str(e))
        return quests_view(ws)
