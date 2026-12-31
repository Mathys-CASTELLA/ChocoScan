"""
Moteur de jobs : lance les outils en tâche de fond, diffuse leur sortie en
direct, permet d'écrire sur leur entrée standard et de les arrêter.

Aucun shell n'est utilisé : la commande est une liste d'arguments (argv).
"""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import time
import uuid
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from chocoscan import adpaths, cloud, cves, filecache, hashes, journal, logins, osint, proofs, shells, wifi
from chocoscan.parsers import ParseResult, get_parser
from chocoscan.registry import Tool, extra_path
from chocoscan.workspace import (DISK_FULL, Workspace, disk_full, host_in_scope, merge_hostnames, merge_results,
                                 merge_subdomains, merge_users, merge_webapps)

JOB_ID_RE = re.compile(r"^[\w.-]{1,120}$")      # « 20261214-0758-nmap-quick-ab12 » : jamais de « / »
# Outils qui ne s'arrêtent pas tout seuls : leurs résultats sont lus pendant qu'ils tournent
LIVE_PARSERS = {"ssrf"}
LIVE_EVERY = 1.5        # secondes entre deux lectures : une cible qui boucle ne fige pas l'interface
# Quand leur entrée est un tube, ces outils y lisent d'autres cibles jusqu'à sa fermeture : laissée ouverte, Katana,
# Httpx, Subfinder et Dnsx ne finissent jamais, et Nuclei attend 3 minutes avant de commencer. Les autres la gardent
# ouverte : on y écrit depuis la console, et ntlmrelayx s'arrête si elle se ferme.
READS_STDIN_TARGETS = frozenset({"katana", "httpx", "httpx-toolkit", "subfinder", "dnsx", "nuclei", "dalfox"})
# Les outils gardent leurs couleurs (la console de l'interface les affiche),
# mais les parseurs reçoivent toujours du texte brut.
COLOR_ENV = {"TERM": "xterm-256color", "FORCE_COLOR": "1", "CLICOLOR_FORCE": "1", "PY_COLORS": "1"}
WINDOWS = os.name == "nt"
# Groupe de processus à part : « Arrêter » coupe l'outil et tout ce qu'il a lancé
GROUP = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {"start_new_session": True})


class StopRefused(RuntimeError):
    """Le système refuse d'arrêter cet outil (il appartient à un autre utilisateur)."""


async def kill_tree(pid: int, force: bool) -> None:
    """Arrête un outil et ses enfants. Windows n'a ni killpg ni SIGKILL : taskkill /T."""
    if WINDOWS:
        argv = ["taskkill", "/PID", str(pid), "/T", *(["/F"] if force else [])]
        p = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.DEVNULL,
                                                 stderr=asyncio.subprocess.DEVNULL)
        await p.wait()
    else:
        os.killpg(pid, signal.SIGKILL if force else signal.SIGTERM)


def group_alive(pid: int) -> bool:
    """Reste-t-il un processus dans le groupe de cet outil ? (jamais sous Windows, qui n'a pas de groupes)"""
    if WINDOWS:
        return False
    try:
        os.killpg(pid, 0)
        return True
    except PermissionError:                       # il en reste, mais lancés par un autre utilisateur
        return True
    except OSError:
        return False


ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b[=>]")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


# Lignes de progression (réécrites sur place par \r ou par les barres d'indicatif) :
# ffuf « :: Progress: [..] », gobuster « Progress: 120 / 4700 », feroxbuster « [####>---] - 5s »,
# nuclei -stats « [0:00:05] | Templates: », barres génériques « 45% |█████ ».
PROGRESS_RE = re.compile(
    r"^\s*(?::: Progress: \[|Progress: \d+ / \d+|\[[#>=\-\s]*\]\s+-\s+\d+[smh]\s|"
    r"\[\d+:\d{2}:\d{2}\]\s+\|\s+Templates:|\d{1,3}%\s*\|[█▉▊▋▌▍▎▏#=\s>-]*\|)")


def clean_log(text: str) -> str:
    """
    Console lisible pour l'API et le mode IA : sans couleurs, chaque ligne réécrite par \r
    réduite à sa dernière version, et les barres de progression retirées sauf la dernière
    (rappelée en fin de log). Les hits de ffuf / feroxbuster restent intacts.
    """
    out, last_progress = [], ""
    for raw in strip_ansi(text).split("\n"):
        line = raw.rstrip("\r")
        line = line[line.rfind("\r") + 1:]
        if PROGRESS_RE.match(line):
            last_progress = line.strip()
            continue
        out.append(line)
    while out and not out[-1].strip():
        out.pop()
    if last_progress:
        out.append(f"[dernière progression] {last_progress}")
    return "\n".join(out) + ("\n" if out else "")


@dataclass
class Job:
    id: str
    workspace: str
    tool: str
    tool_name: str
    argv: list[str]
    status: str = "running"      # running | done | failed | cancelled
    returncode: int | None = None
    started: float = 0.0
    ended: float | None = None
    parsed: str = ""
    shell_connected: bool = False
    diagnostic: str = ""
    pty: bool = False
    hidden: bool = False         # masqué dans la liste de l'interface ; ni arrêté, ni supprimé

    @property
    def command(self) -> str:
        import shlex
        return shlex.join(self.argv)

    def to_dict(self) -> dict:
        return {**asdict(self), "command": self.command}


SHELL_CONNECT_RE = re.compile(
    r"(?i)(?:connect(?:ion)?\s+(?:received|from)|connect to \[|Microsoft Windows \[Version|"
    r"Windows PowerShell|PS [A-Za-z]:\\|uid=\d+\(|^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+:[^$#]*[$#]|"
    r"^\[[\w.-]+@[\w.-]+ [^\]\n]*\][$#]|^Last login: |Launching semi-interactive shell)",
    re.M,
)
DIAG_ERR_RE = re.compile(
    r"(?i)(HTTP/1\.[01]\s+[45]\d\d|Invalid URL|Bad Request|Runtime Error|Server Error in|"
    r"Compilation Error|Traceback \(most recent call last\)|Exception:|Error:|FATAL|"
    r"no such file|wordlist.*not found|permission denied|connection refused|timed? ?out|error\(s\)|\[ERROR\]|"
    r"(?:unable|failed) to (?:connect|resolve)|(?:could|can) ?not connect|no servers could be reached)"
)

# Des outils finissent sur 0 sans avoir rien pu faire (mot de passe refusé, horloge décalée, cible éteinte) : sans leur
# message, la fiche disait « aucun hash trouvé » ou « rien à exploiter ».
QUIET_ERR_RE = re.compile(
    r"^[^\[]*\[-\] .*?(?:SessionError|bindRequest|failed: |Got error|\[Errno|due to errors|(?:STATUS|KDC_ERR|KRB_AP_ERR)_)"
    r"|^(?:Kerberos SessionError|\[Errno|Cannot connect to server|result was NT_STATUS_|Failed to resolve |setup_target: failed|"
    r"ERROR Opening: |ERROR: Could not connect|Error connecting to URL|\+ (?:ERROR: |No web server found))"
    r"|^\[[\d:]+\] \[ERROR\] unable to connect")
# Compte inconnu ou désactivé pendant un essai AS-REP : l'outil a bien fait son travail
NORMAL_RE = re.compile(r"KDC_ERR_(?:C_PRINCIPAL_UNKNOWN|CLIENT_REVOKED)")


def _set_pty_winsize(fd: int, rows: int, cols: int) -> None:
    """Met à jour la taille fenêtre d'un PTY POSIX (TIOCSWINSZ)."""
    if WINDOWS:
        return
    try:
        import fcntl
        import struct
        import termios
        rows = max(10, min(200, int(rows)))
        cols = max(40, min(400, int(cols)))
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    except OSError:
        pass


def extract_failure_hint(console: str, limit: int = 1200) -> tuple[str, str]:
    """(résumé court pour job.parsed, extrait de diagnostic pour job.diagnostic) d'un job en échec."""
    lines: list[str] = []
    for raw in strip_ansi(console or "").replace("\r\n", "\n").splitlines():
        line = raw.rstrip("\r")
        if "\r" in line:
            line = line[line.rfind("\r") + 1:]
        line = line.rstrip()
        if line.strip() and not PROGRESS_RE.match(line):
            lines.append(line)
    if lines and lines[0].startswith("$ "):
        lines = lines[1:]
    if not lines:
        return "", ""
    hits = [i for i, l in enumerate(lines) if DIAG_ERR_RE.search(l)]
    if hits:
        idx = hits[-1]
        summary = lines[idx].strip()[:180]
        lo = max(0, idx - 3)
        hi = min(len(lines), idx + 10)
        return summary, "\n".join(lines[lo:hi])[:limit]
    return lines[-1].strip()[:180], "\n".join(lines[-8:])[:limit]


def quiet_error(console: str) -> str:
    """L'erreur affichée par un outil qui a pourtant fini sur 0, ou ""."""
    for line in console.splitlines():
        if QUIET_ERR_RE.search(line) and not NORMAL_RE.search(line):
            return (line.partition("[-] ")[2] or line).strip()[:180]
    return ""


# Outil fini mais sortie encore tenue par un processus détaché : on cesse de lire après EXIT_GRACE s
# de silence, ou EXIT_MAX s en tout (un démon bavard ne retient pas le job).
EXIT_GRACE = 1.0
EXIT_MAX = 5.0
EXEC_WINDOW = 8192          # fin de sortie où chercher le marqueur d'une commande de shell


# Outils qui ne cherchent que des mots de passe ou des hashes : ce que dit leur résumé quand il n'y en a pas
SECRET_PARSERS = {"hashes": "aucun hash trouvé", "secretsdump": "aucun hash trouvé", "responder": "aucun hash reçu",
                  **dict.fromkeys(("hashcat", "johncrack", "filecrack", "firefoxcrack", "hydra", "defaultcreds", "gpp"),
                                  "aucun mot de passe trouvé")}


# Un site qui répond à tout donne une « page » par mot de la liste. Avec 100 000 résultats, la fiche pesait 62 Mo et chaque
# clic prenait une à trois secondes.
MAX_FINDINGS = 5000
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def trim(findings: list) -> int:
    """Garde les MAX_FINDINGS résultats les plus graves d'un job ; renvoie combien sont laissés de côté."""
    extra = max(0, len(findings) - MAX_FINDINGS)
    if extra:
        findings.sort(key=lambda f: SEVERITY_RANK.get(f.severity, 4))
        del findings[MAX_FINDINGS:]
    return extra


def summary(*counts: tuple[int, str]) -> str:
    """« 3 service(s), 1 URL(s) » : seulement ce qui n'est pas à zéro."""
    return ", ".join(f"{n} {what}" for n, what in counts if n)


def secrets_summary(parser: str, result, counts: dict) -> str:
    kind = "hash(es)" if all("hash" in c.kind for c in result.creds) else "identifiant(s)"
    text = summary((counts["cracked"], "mot(s) de passe trouvé(s)"), (counts["creds"], f"{kind} ajouté(s) aux identifiants"))
    known = "rien de nouveau dans les identifiants" if result.creds or result.cracked else SECRET_PARSERS.get(parser, "")
    return ", ".join(filter(None, (text or known, summary((counts["users"], "utilisateur(s)"), (counts["hosts"], "nom(s) d'hôte")))))


class JobManager:
    def __init__(self) -> None:
        self.jobs: dict[str, Job] = {}
        self._procs: dict[str, asyncio.subprocess.Process] = {}
        self._ptys: dict[str, int] = {}             # job_id -> master_fd (POSIX PTY)
        self._exec_locks: dict[str, asyncio.Lock] = {}
        self._live: dict[str, asyncio.Task] = {}          # lecture des résultats en cours de job
        self._subscribers: set[asyncio.Queue] = set()
        self._done: dict[str, asyncio.Event] = {}
        self._pumps: set[asyncio.Task] = set()    # asyncio ne garde qu'une référence faible aux tâches
        self.after_scan = None        # rappel après un scan nmap (recherche des CVE en ligne)
        # Jobs d'une session précédente, lus sur le disque : le .job.json d'un job fini ne
        # change plus, donc list_jobs() (appelée plusieurs fois par requête, sur tout job en cours
        # ou passé) ne le reparse pas tant que son mtime n'a pas bougé.
        self._disk_cache: dict[str, tuple[float, dict]] = {}

    # ── Diffusion vers les navigateurs ────────────────────────────────────────
    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=5000)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subscribers.discard(q)

    def publish(self, event: dict) -> None:
        for q in list(self._subscribers):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                pass  # navigateur trop lent : il relira le log complet

    # ── Cycle de vie ──────────────────────────────────────────────────────────
    async def start(self, ws: Workspace, tool: Tool, argv: list[str], out_base: Path, *,
                    extra_env: dict[str, str] | None = None, use_pty: bool | None = None) -> Job:
        want_pty = (bool(getattr(tool, "pty", False)) if use_pty is None else bool(use_pty)) and not WINDOWS
        job = Job(id=out_base.name, workspace=ws.name, tool=tool.id,
                  tool_name=tool.name, argv=argv, started=time.time(), pty=want_pty)
        ws.jobs_dir.mkdir(parents=True, exist_ok=True)
        log_path = Path(f"{out_base}.log")
        env = {**os.environ, "PATH": extra_path(), "PYTHONUNBUFFERED": "1",
               "PYTHONIOENCODING": "utf-8", **COLOR_ENV, **(extra_env or {})}
        master_fd: int | None = None
        slave_fd: int | None = None
        closed = Path((tool.cmd.split() or [""])[0]).stem in READS_STDIN_TARGETS
        self._save_meta(ws, job)                  # disque plein : on le sait avant de lancer l'outil
        self.jobs[job.id] = job
        try:
            if want_pty:
                import fcntl as _fcntl
                import pty as _pty
                import termios as _termios
                master_fd, slave_fd = _pty.openpty()
                _set_pty_winsize(slave_fd, 36, 120)
                sfd = slave_fd

                def _pty_setup() -> None:
                    os.setsid()
                    try:
                        _fcntl.ioctl(sfd, _termios.TIOCSCTTY, 0)
                    except OSError:
                        pass

                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdin=slave_fd,
                    stdout=slave_fd,
                    stderr=slave_fd,
                    preexec_fn=_pty_setup,
                    cwd=ws.jobs_dir,
                    env=env,
                )
                os.close(slave_fd)
                slave_fd = None
                os.set_blocking(master_fd, False)
            else:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdin=asyncio.subprocess.DEVNULL if closed else asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                    **GROUP,                  # groupe de processus -> arrêt propre
                    cwd=ws.jobs_dir,          # fichiers écrits par l'outil (zip BloodHound…) rangés avec le job
                    env=env,                  # Windows : sinon cp1252 quand la sortie est un tube,
                )
        except BaseException as exc:              # même un playbook arrêté à cet instant
            for fd in (slave_fd, master_fd):
                if fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(fd)
            del self.jobs[job.id]
            (ws.jobs_dir / f"{job.id}.job.json").unlink(missing_ok=True)
            if isinstance(exc, OSError) and not disk_full(exc):
                name = Path(argv[0]).name
                if shutil.which(argv[0], path=env.get("PATH")) is None:
                    raise RuntimeError(f"{name} n'est pas installé")
                # Téléchargement raté, ou venv pipx dont le Python a disparu avec une mise à jour du système
                raise RuntimeError(f"{name} est là mais ne démarre pas ({exc.strerror or exc}) : réinstalle-le")
            raise
        self._procs[job.id] = proc
        if master_fd is not None:
            self._ptys[job.id] = master_fd
        self._done[job.id] = asyncio.Event()
        self.publish({"type": "job", "job": job.to_dict()})
        task = asyncio.create_task(self._pump(ws, tool, job, proc, log_path, out_base, master_fd))
        self._pumps.add(task)                     # sinon la tâche peut être ramassée en cours de job
        task.add_done_callback(self._pumps.discard)
        return job

    async def _pump(self, ws, tool, job, proc, log_path: Path, out_base: Path,
                    master_fd: int | None = None) -> None:
        try:
            await self._pump_body(ws, tool, job, proc, log_path, out_base, master_fd)
        except Exception as exc:                  # disque plein : la sortie ne peut plus être enregistrée
            with contextlib.suppress(StopRefused, OSError):
                await self._stop(proc)
            if job.status == "running":
                job.status = "failed"
            job.returncode, job.ended = proc.returncode, job.ended or time.time()
            job.parsed = DISK_FULL if disk_full(exc) else f"arrêté par une erreur : {exc}"
            with contextlib.suppress(OSError):
                self._save_meta(ws, job)
            self.publish({"type": "job", "job": job.to_dict()})
        finally:
            # Quoi qu'il arrive, les playbooks qui attendent ce job ne doivent jamais rester bloqués.
            self._stop_live(job.id)
            self._procs.pop(job.id, None)
            self._exec_locks.pop(job.id, None)
            fd = self._ptys.pop(job.id, None)
            if fd is not None:
                try:
                    asyncio.get_running_loop().remove_reader(fd)
                except Exception:
                    pass
                try:
                    os.close(fd)
                except OSError:
                    pass
            event = self._done.pop(job.id, None)
            if event is not None:
                event.set()

    async def _iter_chunks(self, proc, master_fd: int | None, job: Job):
        if master_fd is None:
            exited = 0.0                          # quand on a vu que l'outil était fini
            while True:
                try:
                    chunk = await asyncio.wait_for(proc.stdout.read(4096), EXIT_GRACE)
                    if not chunk:
                        return
                    yield chunk
                except asyncio.TimeoutError:
                    chunk = b""
                # Un enfant resté dans le groupe travaille encore, et « Arrêter » l'atteint : on attend.
                # Un processus détaché (setsid) garde le tube ouvert mais ne doit pas retenir le job.
                if proc.returncode is None or (group_alive(proc.pid) and job.status != "cancelled"):
                    continue
                now = time.monotonic()
                if not exited:
                    exited = now
                elif not chunk or now - exited > EXIT_MAX:
                    with contextlib.suppress(Exception):
                        proc._transport.close()   # sinon le tube reste ouvert jusqu'à la fin du démon
                    return
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[bytes | None] = asyncio.Queue()

        def _on_readable():
            try:
                data = os.read(master_fd, 4096)
                if data:
                    q.put_nowait(data)
                else:
                    q.put_nowait(None)
            except BlockingIOError:
                return
            except OSError:
                q.put_nowait(None)

        loop.add_reader(master_fd, _on_readable)
        wait_task = asyncio.create_task(proc.wait())

        def _on_exit(_t):
            # Laisse une courte fenêtre pour drainer les derniers octets du buffer PTY
            loop.call_later(0.05, q.put_nowait, None)

        wait_task.add_done_callback(_on_exit)
        try:
            while True:
                chunk = await q.get()
                if chunk is None:
                    # Draine tout reliquat encore lisible sans bloquer
                    while True:
                        try:
                            rem = os.read(master_fd, 4096)
                            if not rem:
                                break
                            yield rem
                        except OSError:
                            break
                    break
                yield chunk
        finally:
            try:
                loop.remove_reader(master_fd)
            except Exception:
                pass
            if not wait_task.done():
                wait_task.cancel()

    async def _pump_body(self, ws, tool, job, proc, log_path: Path, out_base: Path,
                         master_fd: int | None = None) -> None:
        # Décodeur incrémental : un caractère accentué (é, ─, ✓…) coupé entre deux
        # blocs de 4096 octets ne devient pas «  » dans la console en direct.
        from chocoscan import postexploit
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        is_shell = shells.is_shell_job({"tool": tool.id})
        watch = shells.AccessWatch(job.to_dict()) if is_shell else None
        flags: dict[str, bool] = {}        # flag -> noté dans le journal (faux : attend un clic)
        noted, recent_plain = "", ""
        fresh = asyncio.Event()
        if tool.parser in LIVE_PARSERS:
            self._live[job.id] = asyncio.create_task(self._live_results(ws, tool, job, log_path, out_base, fresh))
        with log_path.open("ab") as log:
            log.write(f"$ {job.command}\n".encode())
            log.flush()
            async for chunk in self._iter_chunks(proc, master_fd, job):
                log.write(chunk)
                log.flush()
                fresh.set()
                text = decoder.decode(chunk)
                if text:
                    # pos : où ce morceau finit dans le log, pour que l'interface ne le perde ni ne le double
                    self.publish({"type": "output", "job": job.id, "data": text, "pos": log.tell()})
                    plain = strip_ansi(text) if is_shell else ""
                    if is_shell and not job.shell_connected:
                        m = SHELL_CONNECT_RE.search(plain)
                        if m:
                            job.shell_connected = True
                            job.hidden = False              # un listener masqué qui reçoit un shell doit se voir
                            line = next((l.strip() for l in plain.splitlines() if m.group(0) in l), m.group(0))
                            self._save_meta(ws, job)
                            self.publish({"type": "shell_connected", "job": job.id, "workspace": ws.name,
                                          "info": line[:160]})
                            self.publish({"type": "job", "job": job.to_dict()})
                    if is_shell:
                        before = watch.text
                        if access := watch.feed(plain, job.shell_connected):
                            noted = await self._note(ws, "", lambda st, old=noted, was=before: journal.note_access(
                                st, job, access, old, was))
                        recent_plain = (recent_plain + plain)[-4000:]
                        for fl in postexploit.detect_flags(recent_plain):
                            if flags.get(fl["flag"]):
                                continue
                            source = postexploit.flag_source(recent_plain, fl["flag"])
                            if source is None and fl["flag"] in flags:
                                continue                    # déjà signalé, toujours à confirmer
                            flags[fl["flag"]] = source is not None
                            if source is None:
                                self.publish({"type": "flag_detected", "job": job.id, "workspace": ws.name, **fl})
                                continue
                            label, root = source
                            if await self._note(ws, False, lambda st: journal.note_flag(st, job, label, fl["flag"], root)):
                                self.publish({"type": "flag_detected", "job": job.id, "workspace": ws.name,
                                              "flag": fl["flag"], "label": label, "noted": True,
                                              "kind": "root" if root else "user" if label.startswith("user") else "flag"})
            tail = decoder.decode(b"", final=True)
            if tail:
                self.publish({"type": "output", "job": job.id, "data": tail, "pos": log.tell()})
        self._stop_live(job.id)            # l'analyse finale relit tout le log
        job.returncode = proc.returncode if proc.returncode is not None else await proc.wait()
        job.ended = time.time()
        final = job.status if job.status == "cancelled" else "done" if job.returncode == 0 else "failed"
        self._procs.pop(job.id, None)

        await self._settle(ws, tool, job, log_path, out_base, final)
        # (l'événement « fini » est levé par _pump, après le parseur : l'étape suivante voit les résultats)

    async def _settle(self, ws, tool, job, log_path: Path, out_base: Path, final: str) -> None:
        """Range les résultats d'un job fini, puis l'annonce."""
        # Dans un thread : sur une grosse fiche, l'analyse figerait l'interface et les autres consoles
        try:
            found, counts = await asyncio.to_thread(self._analyse, ws, tool, job, log_path, out_base)
            if final != "cancelled" and (counts.get("found_exit") or counts.get("failed")):
                final = "failed" if counts.get("failed") else "done"
        finally:
            job.status = final      # « terminé » ne s'annonce qu'une fois les résultats rangés
        # Recherche des CVE du NVD : après nmap, ou quand une appli web (Langflow, Grafana…) a une version
        if self.after_scan is not None and (
                tool.parser == "nmap" or counts.get("webapps") or tool.parser == "import" and counts.get("services")):
            try:
                self.after_scan(ws)
            except Exception:
                pass
        try:
            await asyncio.to_thread(ws.update, lambda st: journal.record_job(st, job, tool.phase, found))
            self.publish({"type": "state", "workspace": ws.name})
        except Exception:
            pass                           # le journal ne doit jamais bloquer la fin d'un job
        with contextlib.suppress(OSError):
            self._save_meta(ws, job)
        self.publish({"type": "job", "job": job.to_dict()})

    async def import_result(self, ws: Workspace, text: str, filename: str = "") -> Job:
        """Un résultat obtenu ailleurs devient un job terminé, lu comme les autres (voir importer.py)."""
        from chocoscan import importer
        kinds = await asyncio.to_thread(importer.detect, text)
        tool = importer.tool_for(kinds)
        out_base = self.new_out_base(ws, tool)
        ws.jobs_dir.mkdir(parents=True, exist_ok=True)
        now = time.time()
        job = Job(id=out_base.name, workspace=ws.name, tool=tool.id, tool_name=tool.name, returncode=0,
                  argv=importer.command(text, kinds, filename), started=now, ended=now)
        log_path = Path(f"{out_base}.log")
        first = f"$ {job.command}\n"                    # déjà en tête d'un texte copié avec sa commande
        log_path.write_text(first + text.removeprefix(first), encoding="utf-8")
        self.jobs[job.id] = job
        await self._settle(ws, tool, job, log_path, out_base, "done")
        return job

    async def _note(self, ws, default, write):
        """Écrit dans le journal pendant que le shell tourne. Un souci de journal ne coupe jamais la console."""
        out = [default]
        try:
            await asyncio.to_thread(ws.update, lambda st: out.__setitem__(0, write(st)))
        except Exception:
            return default
        self.publish({"type": "state", "workspace": ws.name})
        return out[0]

    def _stop_live(self, job_id: str) -> None:
        task = self._live.pop(job_id, None)
        if task is not None:
            task.cancel()

    async def _live_results(self, ws, tool, job, log_path: Path, out_base: Path, fresh: asyncio.Event) -> None:
        """Range les résultats d'un outil qui ne s'arrête pas tout seul, au fil de sa sortie."""
        def read() -> bool:
            console = strip_ansi(log_path.read_text(encoding="utf-8", errors="replace"))
            findings = get_parser(tool.parser)(out_base, console, ws.load()).findings
            for f in findings:
                f.job = job.id
            new = []

            def apply(st):
                n = len(st.findings)
                merge_results(st, findings=findings)
                new[:] = st.findings[n:]
            if findings:
                ws.update(apply)
            return bool(new)

        while True:
            await fresh.wait()
            fresh.clear()
            with contextlib.suppress(Exception):       # une lecture ratée ne doit pas arrêter le suivi
                if await asyncio.to_thread(read):
                    self.publish({"type": "state", "workspace": ws.name})
            await asyncio.sleep(LIVE_EVERY)

    def _analyse(self, ws, tool, job, log_path: Path, out_base: Path) -> tuple[list, dict]:
        """Lit les résultats de l'outil et les range dans la fiche : (nouveautés pour le journal, compteurs)."""
        found: list = []
        counts: dict = {}
        console, problem = "", ""
        nothing = not tool.parser                      # rien trouvé (ou rien à lire) : une erreur l'explique peut-être
        with contextlib.suppress(OSError):
            console = strip_ansi(log_path.read_text(encoding="utf-8", errors="replace"))
        if tool.parser:
            try:
                result = get_parser(tool.parser)(out_base, console, ws.load())
                problem = result.problem
                extra = trim(result.findings)
                nothing = replace(result, problem="") == ParseResult()
                for f in result.findings:            # chaque résultat garde le job qui l'a trouvé
                    f.job = job.id
                    for p in f.proofs:
                        p.update(ref=f"job:{job.id}", command=job.command[:2000])

                if result.ad.get("writable"):        # droits du compte avec lequel l'outil a tourné
                    who = adpaths.principal_from_argv(job.argv)
                    entries = result.ad["writable"].pop("", [])
                    result.ad["writable"] = {who: entries} if who else {}
                if result.ad.get("adcs"):
                    for hit in result.ad["adcs"]:
                        hit["who"] = adpaths.principal_from_argv(job.argv)
                news = {}

                def apply(st):
                    adpaths.merge(ws.dir, result.ad)
                    before = journal.snapshot(st)
                    subs0, sites0 = set(st.subdomains), set(st.urls)
                    merge_results(st, result.services, result.urls, result.findings)
                    counts["creds"] = hashes.merge_creds(st, result.creds)
                    counts["logins"] = logins.merge(st, result.logins) if result.logins else []
                    counts["users"] = merge_users(st, result.users)
                    counts["hosts"] = merge_hostnames(st, result.hostnames)
                    counts["services"] = len(result.services)
                    counts["webapps"] = merge_webapps(st, result.webapps) if result.webapps else 0
                    counts["subs"] = merge_subdomains(st, result.subdomains)
                    for cap in result.captures:     # une capture par site : la plus récente
                        st.captures = [c for c in st.captures if c["url"] != cap["url"]] + [{**cap, "ts": time.time()}]
                    if result.wifi_networks:
                        counts["wifi"] = wifi.merge_networks(st, result.wifi_networks)
                    for cap in result.wifi_captures:
                        st.wifi_captures = [c for c in st.wifi_captures if c != cap][-9:] + [cap]
                    if result.cloud_tenants:
                        counts["tenants"] = cloud.merge_tenants(st, result.cloud_tenants)
                    if result.cloud_assets:
                        counts["assets"] = cloud.merge_assets(st, result.cloud_assets)
                    if result.cloud_identity:
                        cloud.merge_identity(st, result.cloud_identity)
                    if result.osint_emails:
                        counts["emails"] = osint.merge_emails(st, result.osint_emails)
                    if result.osint_mail:
                        st.osint_mail[result.osint_mail["domain"]] = result.osint_mail
                    if result.osint_infra:
                        counts["infra"] = osint.merge_infra(st, result.osint_infra)
                    if result.osint_names:
                        counts["names"] = osint.merge_names(st, result.osint_names, tool.name[:40])
                    if result.osint_meta:
                        st.osint_meta = result.osint_meta
                    news["subdomain"] = [x for x in st.subdomains if x not in subs0]
                    news["site"] = [x for x in st.urls if x not in sites0]
                    counts["cracked"] = hashes.apply_cracked(st, result.cracked)
                    cve_before = {(f.cve, f.host, f.port) for f in st.findings if f.source == "cve"}
                    cves.refresh(st)
                    # CVE apportées par ce job (pas le total de la cible, sinon chaque job affiche « 8 CVE »)
                    counts["cve"] = sum(1 for f in st.findings if f.source == "cve"
                                        and (f.cve, f.host, f.port) not in cve_before)
                    for cve_id, host, port, vulnerable in result.verdicts:
                        if not vulnerable and job.returncode != 0:
                            continue        # la commande a échoué : on ne conclut rien
                        cves.apply_verdict(st, cve_id, host, port, vulnerable)
                        for f in st.findings if vulnerable else ():
                            if (f.source, f.cve, f.host, f.port) == ("cve", cve_id, host, port):
                                with contextlib.suppress(ValueError):       # déjà 10 preuves
                                    proofs.attach(f, proofs.from_job(job.to_dict(), proofs.excerpt(console, f)))
                    found[:] = journal.changes(before, st)
                ws.update(apply)
                for kind, items in news.items():
                    ws.record_new(kind, items)
                counts["endpoints"] = ws.add_endpoints(result.endpoints) if result.endpoints else 0
                if result.verdicts:
                    job.parsed = "vulnérabilité CONFIRMÉE" if result.verdicts[0][3] else (
                        "preuve non trouvée : CVE écartée" if job.returncode == 0 else "vérification impossible")
                elif tool.parser == "subdomains":
                    job.parsed = f"{len(result.subdomains)} sous-domaine(s), {counts['subs']} nouveau(x)"
                elif tool.parser == "urls":
                    job.parsed = (f"{len(result.endpoints)} URL(s), {counts['endpoints']} nouvelle(s), "
                                  f"{len(result.findings)} à regarder")
                elif tool.parser == "nuclei":
                    sev = [f.severity for f in result.findings]
                    job.parsed = f"{len(sev)} résultat(s)" + "".join(
                        f", {sev.count(x)} {x}" for x in ("critical", "high", "medium", "low") if x in sev)
                elif tool.parser == "takeover":
                    sev = [f.severity for f in result.findings]
                    job.parsed = (f"{sev.count('high')} prise(s) de contrôle probable(s), "
                                  f"{len(sev) - sev.count('high')} CNAME à vérifier")
                elif tool.parser == "captures":
                    job.parsed = f"{len(result.captures)} capture(s) d'écran, {len(result.urls)} site(s)"
                elif tool.parser == "jsscan":
                    kinds = [f.title.split(" ")[0] for f in result.findings]
                    n_sec = sum(1 for f in result.findings if f.severity == "high")
                    job.parsed = (f"{len(result.endpoints)} URL(s), {counts['endpoints']} nouvelle(s), "
                                  f"{n_sec} secret(s) possible(s), {len(kinds) - n_sec} autre(s) piste(s)")
                elif tool.parser in ("abcompare", "leadcheck", "webprobe"):
                    sev = [f.severity for f in result.findings]
                    job.parsed = (f"{len(sev)} résultat(s) à vérifier à la main" + "".join(
                        f", {sev.count(x)} {x}" for x in ("high", "medium", "low") if x in sev)) if sev \
                        else "rien de suspect"
                elif tool.parser == "dalfox":
                    n, sure = len(result.findings), sum(f.severity == "high" for f in result.findings)
                    job.parsed = f"{n} XSS : " + ", ".join(filter(None, (
                        f"{sure} confirmée{'s' if sure > 1 else ''}" if sure else "",
                        f"{n - sure} à vérifier" if n > sure else ""))) if n else "aucune XSS trouvée"
                    counts["found_exit"] = bool(n) and job.returncode == 1     # Dalfox sort en 1 quand il trouve
                elif tool.parser == "bloodhound":
                    bh = result.ad.get("bh")
                    job.parsed = (f"{len(bh['nodes'])} objets AD lus : voir les quêtes" if bh
                                  else "zip BloodHound non lu")
                elif tool.parser == "certipy-auth":
                    n = len(result.creds)
                    job.parsed = f"{n} hash NT récupéré : voir Identifiants" if n else "aucun hash NT (authentification échouée ?)"
                elif tool.parser == "certipy":
                    n = len(result.ad.get("adcs") or [])
                    job.parsed = f"{n} résultat(s) : voir les quêtes" if n else "rien à exploiter"
                elif tool.parser in ("writable", "delegation"):
                    n = len(result.findings)
                    job.parsed = f"{n} résultat(s) : voir les quêtes" if n else "rien à exploiter"
                elif tool.parser == "ssrf":
                    job.parsed = f"{len(result.findings)} requête(s) reçue(s)" if result.findings else "aucune requête reçue"
                elif tool.parser in ("snmp", "showmount", "mongo", "rsync", "docker", "kubelet", "k8s", "etcd"):
                    job.parsed = (f"{len(result.findings)} résultat(s)" if result.findings else "rien à relever") + (
                        f", {counts['creds']} identifiant(s)" if counts["creds"] else "")
                elif tool.parser == "import":
                    n = {"service(s)": len(result.services), "résultat(s)": len(result.findings),
                         "utilisateur(s)": counts["users"], "identifiant(s)": counts["creds"],
                         "accès": len(counts["logins"]), "nom(s) d'hôte": counts["hosts"]}
                    job.parsed = ", ".join(f"{v} {k}" for k, v in n.items() if v) or "rien de nouveau"
                elif tool.parser == "pistes":
                    n = sum(f.severity in ("medium", "high") for f in result.findings)
                    job.parsed = (f"{n} piste(s)" if n else "rien de caché trouvé") + (
                        f", {counts['creds']} nouvel(s) identifiant(s)" if counts["creds"] else "")
                elif tool.parser == "logins":
                    opened = counts["logins"]
                    job.parsed = ("ça marche : " + ", ".join(opened[:5]) if opened else
                                  "aucun nouvel accès" if result.logins else "aucune réponse lisible (voir la console)")
                elif tool.parser == "users":
                    job.parsed = f"{len(result.users)} utilisateur(s), {counts['users']} nouveau(x)"
                elif tool.parser in ("whatweb", "webver"):
                    names = ", ".join(dict.fromkeys(f"{a.name} {a.version}" for a in result.webapps))
                    job.parsed = (f"{len(result.webapps)} appli(s) avec version : {names[:200]}"
                                  if result.webapps else "aucune version d'application reconnue")
                elif tool.parser == "airodump":
                    job.parsed = f"{len(result.wifi_networks)} réseau(x), {counts.get('wifi', 0)} nouveau(x)"
                elif tool.parser in ("hcxcapture", "wpahash") and not result.creds:
                    job.parsed = (f"{len(result.wifi_captures)} capture(s)" if result.wifi_captures
                                  else "aucun handshake / PMKID capturé")
                elif tool.parser == "cloudrecon":
                    t = result.cloud_tenants[0] if result.cloud_tenants else {}
                    job.parsed = ("pas de réponse de Microsoft (voir la console)" if not t else
                                  "pas de tenant Microsoft 365" if not t.get("m365") else
                                  f"tenant {t.get('tenant_id') or '?'}"
                                  + (" (fédéré)" if t.get("namespace") == "Federated" else ""))
                elif tool.parser == "cloudenum":
                    acc = [a["access"] for a in result.cloud_assets]
                    job.parsed = (f"{acc.count('public')} ouvert(s), {acc.count('protected')} protégé(s), "
                                  f"{len(acc) - acc.count('public') - acc.count('protected')} autre(s)")
                elif tool.parser == "cloudident":
                    job.parsed = cloud.identity_summary(ws.load(), result.cloud_identity)
                elif tool.parser == "prowler":
                    sev = [f.severity for f in result.findings]
                    job.parsed = (f"{len(sev)} contrôle(s) en échec" + "".join(
                        f", {sev.count(x)} {x}" for x in ("critical", "high", "medium") if x in sev)) if sev \
                        else "aucun contrôle critique, haut ou moyen en échec (ou pas de CSV)"
                elif tool.parser == "harvester":
                    cur = ws.load()
                    job.parsed = (f"{len(result.osint_emails)} adresse(s), {counts.get('emails', 0)} nouvelle(s) ; "
                                  f"{len(result.subdomains)} hôte(s), {counts['subs']} nouveau(x) dans le scope"
                                  + (" (ajoute le domaine au scope de la cible pour les voir dans Recon)"
                                     if result.subdomains and not any(host_in_scope(x, cur.scope, cur.exclude)
                                                                      for x in result.subdomains) else ""))
                elif tool.parser == "osintmail":
                    m = result.osint_mail
                    job.parsed = ("pas de réponse DNS" if not m else
                                  ("USURPATION POSSIBLE : " + ", ".join(m.get("issues", []))) if m.get("spoofable")
                                  else f"SPF {m.get('spf_all')} et DMARC p={m.get('policy')} : usurpation bloquée")
                elif tool.parser == "osintip":
                    hs = result.osint_infra
                    pub = [h for h in hs if not h.get("private")]
                    countries = sorted({h.get("country") for h in pub if h.get("country")})
                    job.parsed = (f"{len(hs)} IP, {len(pub)} publique(s)" + (f" ; pays : {', '.join(countries)}" if countries else "")
                                  + f" ; {sum(1 for h in pub if h.get('vulns'))} avec des CVE Shodan") if hs else "aucune IP résolue"
                elif tool.parser == "osintmeta":
                    m = result.osint_meta
                    job.parsed = (f"{m.get('files', 0)} fichier(s) : {len(m.get('authors') or [])} auteur(s), "
                                  f"{len(m.get('software') or [])} logiciel(s), {len(m.get('gps') or [])} avec GPS ; "
                                  f"{counts.get('names', 0)} nom(s) pour « Noms → identifiants »") if m else "aucun fichier lu"
                elif tool.parser == "crosslinked":
                    job.parsed = (f"{len(result.osint_names)} employé(s), {counts.get('names', 0)} nouveau(x) : "
                                  "génère leurs identifiants dans « Noms → identifiants »") if result.osint_names \
                        else "aucun nom (moteurs de recherche bloqués ? relance avec -j 3)"
                elif tool.parser == "holehe":
                    job.parsed = result.findings[0].title if result.findings else "aucun service trouvé"
                elif tool.parser == "trufflehog":
                    sev = [f.severity for f in result.findings]
                    job.parsed = (f"{sev.count('critical')} secret(s) VALIDE(S), {sev.count('medium')} à vérifier"
                                  if sev else "aucun secret trouvé")
                elif tool.parser == "wifikey":
                    job.parsed = (f"clé trouvée : {result.creds[0].secret}" if result.creds
                                  else "pas encore de clé")
                elif result.creds or result.cracked or (tool.parser in SECRET_PARSERS and not result.findings):
                    job.parsed = secrets_summary(tool.parser, result, counts)
                else:
                    job.parsed = summary((len(result.services), "service(s)"), (len(result.urls), "URL(s)"),
                                         (len(result.findings), "résultat(s)"), (counts["cve"], "CVE"),
                                         (counts["hosts"], "nom(s) d'hôte")) or (
                        "aucun port ouvert" if tool.parser == "nmap" else "aucun résultat")
                if extra:
                    n = len(result.findings)
                    job.parsed = f"{n + extra} résultat(s), {n} gardés" + (
                        " : le site répond à presque tout, relance en filtrant la taille ou le code de ces fausses pages"
                        if tool.parser in ("ffuf", "gobuster", "feroxbuster") else " (les plus graves)")
                if tool.parser == "hashcat" and job.returncode == 1:
                    counts["found_exit"] = True                       # liste épuisée : une fin normale
            except Exception as exc:  # un parseur ne doit jamais faire tomber le serveur
                job.parsed = DISK_FULL if disk_full(exc) else f"échec du parseur : {exc}"
        if job.status == "cancelled" or counts.get("found_exit") or tool.parser == "import":
            return found, counts
        why = problem or (quiet_error(console) if nothing and not tool.pty else "")
        if job.returncode or why:
            hint, excerpt = extract_failure_hint(console)
            job.diagnostic = excerpt if job.returncode else why
            if (why or hint) and (nothing or not job.parsed):
                job.parsed = f"échec{f' (rc={job.returncode})' if job.returncode else ''} : {why or hint}"
            counts["failed"] = True
        return found, counts

    def active(self, job: Job) -> bool:
        """Le job tourne, s'arrête, ou range encore ses résultats."""
        return job.status == "running" or job.id in self._done

    def busy(self, ws_name: str) -> bool:
        """Un job de cette cible tourne, ou range encore ses résultats."""
        return any(j.workspace == ws_name and self.active(j)
                   for j in list(self.jobs.values()))

    async def wait(self, job_id: str) -> Job:
        """Attend la fin d'un job (sortie lue ET résultats fusionnés dans le workspace)."""
        event = self._done.get(job_id)
        if event is not None:
            await event.wait()
        return self.jobs[job_id]

    async def write(self, job_id: str, data: str) -> None:
        fd = self._ptys.get(job_id)
        if fd is not None:
            raw = data.encode()
            view = memoryview(raw)
            written = 0
            retries = 0
            while written < len(raw):
                try:
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise BrokenPipeError("Écriture PTY fermée")
                    written += n
                    retries = 0
                except BlockingIOError:
                    retries += 1
                    if retries > 200:
                        raise BrokenPipeError("PTY saturé")
                    await asyncio.sleep(0.01)
                except OSError as e:
                    raise BrokenPipeError(str(e)) from e
            return
        proc = self._procs.get(job_id)
        if proc is None or proc.stdin is None:
            raise KeyError("Ce job n'est plus en cours")
        proc.stdin.write(data.encode())
        await proc.stdin.drain()

    def resize(self, job_id: str, rows: int, cols: int) -> bool:
        """Redimensionne la fenêtre du PTY d'un job interactif et envoie SIGWINCH."""
        fd = self._ptys.get(job_id)
        proc = self._procs.get(job_id)
        if fd is None or proc is None:
            return False
        _set_pty_winsize(fd, rows, cols)
        if not WINDOWS:
            try:
                os.killpg(proc.pid, signal.SIGWINCH)
            except OSError:
                pass
        return True

    async def exec_shell(self, job_id: str, cmd: str, *, timeout: float = 15.0, windows: bool | None = None) -> dict:
        """Envoie une ligne sur stdin d'un job interactif et isole stdout entre deux marqueurs.
        `windows` : cmd.exe/PowerShell n'ont pas printf ; déduit du type de job (evil-winrm, impacket…)
        si l'appelant ne le précise pas (utile pour un simple listener nc.exe, étiqueté Windows ailleurs)."""
        cmd_clean = (cmd or "").strip()
        if not cmd_clean:
            raise ValueError("Commande vide")
        if any(c in cmd_clean for c in "\r\n\x00"):
            raise ValueError("Une seule ligne par commande")
        timeout = max(0.5, min(120.0, float(timeout)))
        if job_id not in self._procs:
            raise KeyError("Ce shell n'est plus en cours")
        lock = self._exec_locks.setdefault(job_id, asyncio.Lock())
        async with lock:
            return await self._exec_shell_locked(job_id, cmd_clean, timeout=timeout, windows=windows)

    async def _exec_shell_locked(self, job_id: str, cmd_clean: str, *, timeout: float = 15.0,
                                  windows: bool | None = None) -> dict:
        if job_id not in self._procs:
            raise KeyError("Ce shell n'est plus en cours")

        tok = uuid.uuid4().hex[:10]
        start_m = f"__CS_{tok}_S__"
        end_m = f"__CS_{tok}_E__"
        if windows is None:
            job = self.jobs.get(job_id)
            windows = bool(job) and job.tool in shells.WINDOWS_SHELL_TOOLS
        if windows:
            # cmd.exe utilise « & », PowerShell « ; » : une ligne par commande marche dans les deux,
            # comme avant. Ni l'un ni l'autre n'a printf.
            sent = f"echo {start_m}\n{cmd_clean}\necho {end_m}"
        else:
            # Les marqueurs sont imprimés par la commande elle-même, chacun seul sur sa ligne (printf '\n%s\n').
            # On ne garde que ce qu'il y a entre les deux lignes « == marqueur == » exactes : l'invite du shell
            # (« # », « bash-5.2$ »…) et l'écho de la frappe (surtout en PTY) restent dehors.
            sent = shells.typed(f"printf '\\n%s\\n' {start_m}; {cmd_clean}; printf '\\n%s\\n' {end_m}")

        def cut(plain: str):
            lines = plain.replace("\r\n", "\n").replace("\r", "\n").split("\n")
            try:
                i = next(k for k, ln in enumerate(lines) if ln.strip() == start_m)
                j = next(k for k in range(len(lines) - 1, i, -1) if lines[k].strip() == end_m)
            except StopIteration:
                return None
            return "\n".join(lines[i + 1:j]).strip("\n")

        q = self.subscribe()
        t0 = time.monotonic()
        chunks: list[str] = []
        tail, fresh = "", True           # fin de la sortie ; fresh : marqueur de fin peut-être arrivé
        timed_out = False
        closed = False
        body = None
        try:
            try:
                await self.write(job_id, sent + "\n")
            except (BrokenPipeError, ConnectionResetError):
                raise KeyError("Ce shell n'est plus en cours")
            deadline = t0 + timeout
            while True:
                # Toute la sortie n'est relue que si le marqueur de fin vient de passer : la relire à
                # chaque morceau rendait une commande bavarde (cat d'un gros fichier) très lente.
                if fresh and end_m in strip_ansi(tail):
                    body = cut(strip_ansi("".join(chunks)))
                    if body is not None:
                        break
                fresh = False
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=remaining)
                except asyncio.TimeoutError:
                    timed_out = True
                    break
                if ev.get("type") == "output" and ev.get("job") == job_id:
                    data = str(ev.get("data") or "")
                    chunks.append(data)
                    tail, fresh = (tail + data)[-EXEC_WINDOW:], True
                elif ev.get("type") == "job" and isinstance(ev.get("job"), dict):
                    j = ev["job"]
                    if j.get("id") == job_id and j.get("status") != "running":
                        closed = True
                        break
        finally:
            self.unsubscribe(q)

        complete = body is not None
        if not complete:                 # délai dépassé ou shell fermé : au mieux, tout après le marqueur de début
            plain = strip_ansi("".join(chunks)).replace("\r\n", "\n").replace("\r", "\n")
            after = plain.split(f"\n{start_m}\n", 1)
            body = after[1].split(f"\n{end_m}\n", 1)[0] if len(after) == 2 else ""
        stdout = body.strip("\n")
        return {
            "ok": not timed_out and not closed and complete,
            "stdout": stdout,
            "timed_out": timed_out,
            "closed": closed or job_id not in self._procs,
            "elapsed_ms": round((time.monotonic() - t0) * 1000),
            "cmd": cmd_clean,
        }

    async def cancel(self, job_id: str) -> None:
        proc = self._procs.get(job_id)
        if proc is None:
            return
        job = self.jobs[job_id]
        before, job.status = job.status, "cancelled"
        try:
            await self._stop(proc)
        except StopRefused:
            job.status = before
            raise

    @staticmethod
    async def _stop(proc) -> None:
        """Arrête l'outil et ce qu'il a lancé : on le demande, puis on force ce qui reste."""
        try:
            try:
                await kill_tree(proc.pid, force=False)
            except PermissionError:               # outil perso lancé par sudo : il appartient à root
                raise StopRefused("Arrêt refusé par le système : l'outil tourne avec d'autres droits (sudo). "
                                  f"Dans un terminal : sudo kill -- -{proc.pid}") from None
            await asyncio.wait_for(proc.wait(), timeout=3)
            for _ in range(30):                   # l'outil est fini, ses enfants pas forcément
                if not group_alive(proc.pid):
                    return
                await asyncio.sleep(0.1)
            await kill_tree(proc.pid, force=True)
        except (ProcessLookupError, PermissionError, asyncio.TimeoutError):
            with contextlib.suppress(ProcessLookupError, PermissionError):
                await kill_tree(proc.pid, force=True)

    async def shutdown(self) -> None:
        # Tous à la fois : un outil qui traîne prend plusieurs secondes, et on couperait ChocoScan avant la fin
        await asyncio.gather(*(self.cancel(job_id) for job_id in list(self._procs)), return_exceptions=True)
        if self._pumps:                  # laisse les résultats déjà lus finir de se ranger
            await asyncio.wait(list(self._pumps), timeout=5)

    # ── Historique ────────────────────────────────────────────────────────────
    @staticmethod
    def new_out_base(ws: Workspace, tool: Tool) -> Path:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        return ws.jobs_dir / f"{stamp}-{tool.id}-{uuid.uuid4().hex[:4]}"

    @staticmethod
    def _save_meta(ws: Workspace, job: Job) -> None:
        # Écriture atomique : un arrêt brutal ne laisse jamais un .job.json à moitié écrit
        path = ws.jobs_dir / f"{job.id}.job.json"
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(job.to_dict(), indent=2), encoding="utf-8")
        filecache.swap(tmp, path)

    def list_jobs(self, ws: Workspace) -> list[dict]:
        out = []
        for meta in sorted(ws.jobs_dir.glob("*.job.json"), reverse=True):
            job_id = meta.name[: -len(".job.json")]
            live = self.jobs.get(job_id)
            if live is not None and live.workspace == ws.name:     # une copie de cible a les mêmes identifiants de jobs
                out.append(live.to_dict())
                continue
            try:
                mtime = meta.stat().st_mtime
            except OSError:
                continue
            cached = self._disk_cache.get(str(meta))
            if cached and cached[0] == mtime:
                out.append(dict(cached[1]))   # copie : l'appelant ne touche jamais l'entrée du cache
                continue
            try:
                d = json.loads(meta.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue        # fichier abîmé : on ne bloque pas toute la liste (et le tableau de bord)
            if not isinstance(d, dict) or "id" not in d:
                continue
            # .job.json incomplet (autre version, sauvegarde importée) : le tableau de bord lit ces clés
            for key, default in (("tool", ""), ("tool_name", ""), ("argv", []), ("command", ""),
                                 ("status", "interrupted"), ("started", 0.0), ("workspace", ws.name),
                                 ("parsed", ""), ("shell_connected", False), ("diagnostic", ""), ("pty", False), ("hidden", False)):
                d.setdefault(key, default)
            if d.get("status") == "running":   # serveur redémarré pendant le job
                d["status"] = "interrupted"
            d["workspace"] = ws.name            # cible renommée ou copiée : le fichier garde l'ancien nom
            self._disk_cache[str(meta)] = (mtime, d)
            out.append(dict(d))
        return out

    def set_hidden(self, ws: Workspace, ids: list[str], hidden: bool) -> int:
        """Masque des jobs dans la liste, ou les y remet. Leur sortie, leurs résultats et leur exécution ne changent pas."""
        count = 0
        for job_id in dict.fromkeys(ids):
            path = ws.jobs_dir / f"{job_id}.job.json"
            if not JOB_ID_RE.match(job_id) or not path.is_file():
                continue
            live = self.jobs.get(job_id)
            if live is not None and live.workspace == ws.name:
                live.hidden = hidden
                self._save_meta(ws, live)
            else:                                  # job d'avant le redémarrage : on ne touche qu'à ce champ
                try:
                    d = json.loads(path.read_text(encoding="utf-8", errors="replace"))
                except (OSError, ValueError):
                    continue
                if not isinstance(d, dict):
                    continue
                d["hidden"] = hidden
                tmp = path.with_name(path.name + ".tmp")
                tmp.write_text(json.dumps(d, indent=2), encoding="utf-8")
                filecache.swap(tmp, path)
                self._disk_cache.pop(str(path), None)
            count += 1
        return count

    @staticmethod
    def read_log_bytes(ws: Workspace, job_id: str) -> bytes:
        if not JOB_ID_RE.match(job_id):
            raise KeyError(job_id)
        path = ws.jobs_dir / f"{job_id}.log"
        try:
            return path.read_bytes()
        except OSError:
            raise KeyError(job_id)

    @classmethod
    def read_log(cls, ws: Workspace, job_id: str) -> str:
        return cls.read_log_bytes(ws, job_id).decode("utf-8", errors="replace")   # garde les \r (barres de progression)


def job_env(ws: Workspace, tool: Tool) -> dict[str, str]:
    """Variables d'environnement additionnelles du workspace : ticket Kerberos actif (KRB5CCNAME),
    et pour les outils AD, la correction d'horloge mesurée face au DC (libfaketime). Partagé par
    tout ce qui lance un job (le serveur comme le pilote automatique)."""
    from chocoscan import kerberos, kerberos_clock, winsupport
    env: dict[str, str] = {}
    cc = kerberos.active_path(ws)
    if cc:
        env["KRB5CCNAME"] = cc
    if tool.phase == "ad" and tool.id != "clock-check":
        env.update(kerberos_clock.faketime_env(ws))
    if winsupport.WINDOWS and env:
        prev = os.environ.get("WSLENV", "")
        parts = [p for p in prev.split(":") if p]
        existing = {p.split("/", 1)[0] for p in parts}
        parts += [f"{k}/p" for k in env if k != "WSLENV" and k not in existing]
        env["WSLENV"] = ":".join(parts)
    return env
