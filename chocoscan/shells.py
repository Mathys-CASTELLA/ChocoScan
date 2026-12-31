"""
Plusieurs shells reçus en parallèle dans la console.

Jusqu'ici un seul shell à la fois était utilisable : le listener était un job comme
un autre et les panneaux « Lancer » (secrets post-exploit, rapatriement de fichier)
envoyaient leurs commandes au job sélectionné, quel qu'il soit. Dès qu'on a deux
machines compromises (très courant : un conteneur **et** l'hôte, ou deux hôtes d'un
même domaine), on perd le fil.

Ce module ajoute une couche de **sessions** par-dessus les jobs de shell existants :

- chaque job de shell (listener netcat, evil-winrm…) devient une session nommée,
  nommable à la main (« conteneur web », « DC01 ») et étiquetable par OS ;
- une session est **active** : c'est elle que visent les boutons « Lancer » des
  panneaux, et la bascule d'une session à l'autre se fait d'un clic ;
- quand une session tombe (shell perdu, cible redémarrée), elle passe en « fermée »
  et l'active bascule toute seule sur une autre session encore en vie, sans toucher
  aux autres ni au listener qui attend encore ;
- un port libre est proposé pour chaque nouveau listener, pour qu'un deuxième
  listener ne vienne pas se cogner au port du premier.

Rien n'est lancé ici : le module ne fait que **décrire** les jobs de shell du
workspace et retenir leurs noms (fichier `shells.json` du workspace). Le moteur de
jobs reste seul à parler aux processus.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import socket
import time
from typing import Any, Callable, Iterable

from chocoscan import filecache

# Outils dont le job est un shell interactif (l'interface a la même liste).
WINDOWS_SHELL_TOOLS = ("evil-winrm", "evil-winrm-hash", "impacket-psexec", "impacket-psexec-hash",
                       "impacket-wmiexec", "impacket-wmiexec-hash", "impacket-smbexec")
SHELL_TOOLS = ("listener", "ssh-client", "ssh-key", *WINDOWS_SHELL_TOOLS)

MAX_NAME = 60
NAME_BAD = re.compile(r"[\x00-\x1f\x7f]")
RUNNING = "running"


def is_shell_job(job: dict) -> bool:
    """Vrai si ce job est un shell interactif (et pas un scan)."""
    return isinstance(job, dict) and job.get("tool") in SHELL_TOOLS


def clean_name(name: str) -> str:
    """Nom de session lisible : pas de caractère de contrôle, longueur bornée."""
    out = NAME_BAD.sub(" ", str(name or "")).strip()
    return out[:MAX_NAME]


def job_port(job: dict) -> int | None:
    """Port d'écoute d'un job listener (`nc -lvnp 4444`). Ignore les clients (evil-winrm, ssh)."""
    if job.get("tool") != "listener":
        return None
    argv = job.get("argv") or []
    for arg in reversed([str(a) for a in argv]):
        if arg.isdigit() and 0 < int(arg) < 65536:
            return int(arg)
    return None


def job_host(job: dict) -> str:
    """Hôte visé quand le shell en vise un (evil-winrm -i 10.10.11.5, ssh user@10.10.11.5)."""
    argv = [str(a) for a in (job.get("argv") or [])]
    for flag in ("-i", "--ip", "-t", "--target"):
        if flag in argv:
            idx = argv.index(flag) + 1
            if idx < len(argv):
                # Pour ssh -i <clé>, ce n'est pas l'hôte mais le chemin de clé
                if job.get("tool") in ("ssh-client", "ssh-key") and flag == "-i":
                    continue
                return argv[idx]
    for arg in reversed(argv):
        if "@" in arg and not arg.startswith("-"):
            return arg.rsplit("@", 1)[-1]
    return ""


MAX_TYPED = 900                 # BusyBox coupe une ligne tapée à 1024 caractères (2048 sous Alpine), un terminal à 4095


def typed(cmd: str) -> str:
    """Une longue commande sh, coupée en lignes courtes pour qu'un terminal l'accepte. Les accolades font attendre la
    dernière ligne au shell : rien ne se lance à moitié. Une commande courte revient telle quelle."""
    if len(cmd.encode()) <= MAX_TYPED:
        return cmd
    parts, start, quote, i = [], 0, "", 0
    while i < len(cmd):
        c = cmd[i]
        if c == "\\" and quote != "'":
            i += 1
        elif quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c == ";" and cmd[i + 1:i + 2] == " " and cmd[i - 1] != ";":      # « ;; » ferme une branche de case
            parts.append(cmd[start:i])
            start = i + 2
        i += 1
    lines = ["{ " + parts[0]] if parts else ["{ " + cmd]
    for part in [*parts[1:], cmd[start:]] if parts else []:
        if len(f"{lines[-1]}; {part}".encode()) <= MAX_TYPED:
            lines[-1] += f"; {part}"
        else:
            # Garde le ; qui refermait la commande précédente : avant un « while cond », un simple saut de
            # ligne suffirait pour la plupart des sh, mais « do »/« then » tout seuls en tête de ligne, sans
            # lui, ont fait planter un ash en silence (tout ce qui suivait était perdu).
            lines[-1] += ";"
            lines.append(part)
    return "\n".join([*lines, "}"])


def guess_os(job: dict) -> str:
    """« windows » pour evil-winrm / impacket-*exec, « linux » par défaut (modifiable à la main)."""
    return "windows" if job.get("tool") in WINDOWS_SHELL_TOOLS else "linux"


# ── Accès obtenu : ce qu'on en note dans le journal ───────────────────────────

_ACCESS_NAMES = (("ssh", "SSH"), ("evil-winrm", "WinRM"), ("impacket-psexec", "PsExec"),
                 ("impacket-wmiexec", "WmiExec"), ("impacket-smbexec", "SmbExec"))
# Ligne que nc ou ncat écrit quand une connexion arrive
_PEER_RE = re.compile(r"(?i)^[^\n]*\bconnect(?:ion)?\s+(?:received on|to \[[^\]\n]*\] from|from)\s([^\n]*)\n", re.M)
_IPV4_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
# Le compte et la machine : « www-data@box:/var/www$ », « [bob@web ~]$ », puis `id` et `whoami`
_PROMPT_RE = re.compile(r"^(?:\([^)\n]{1,40}\) ?)?\[?([A-Za-z_][\w.-]*@[A-Za-z0-9][\w.-]*)[: ][^\n$#]{0,200}[$#]", re.M)
_UID_RE = re.compile(r"\buid=\d+\(([^)\s]+)\)")
_WHOAMI_RE = re.compile(r"\bwhoami[ \t]*\n\s*(?!whoami\b)([\w.$-]+(?: [\w.$-]+)*(?:\\[\w.$-]+(?: [\w.$-]+)*)?)[ \t]*$", re.M | re.I)
# Un interpréteur de commandes répond, sans dire qui on est
_ANSWERS_RE = re.compile(r"no job control in this shell|Microsoft Windows \[|^PS [A-Za-z]:\\|^[A-Za-z]:\\[^\n<>|]*>"
                         r"|^[^\n<>{}]{0,80}[$#] \Z", re.M)


def job_account(job: dict) -> str:
    """« bob@10.10.11.5 » pour un shell ouvert avec un compte. Le mot de passe n'y figure jamais."""
    argv = [str(a) for a in (job.get("argv") or [])]
    host, user = job_host(job), ""
    if "-u" in argv[:-1]:
        user = argv[argv.index("-u") + 1]
    else:
        login = next((a for a in reversed(argv) if "@" in a and not a.startswith("-")), "")
        user = login.rpartition("@")[0].partition(":")[0].rpartition("/")[2]
    return f"{user}@{host}" if user and host else user or host


class AccessWatch:
    """
    Lit la console d'un shell et dit quoi noter dans le journal : « Shell SSH : bob@10.10.11.5 »,
    « Reverse shell reçu : www-data@box ».

    Une connexion sur un listener ne suffit pas : un `curl` de test ou un fichier envoyé par `nc`
    arrivent de la même façon. On attend qu'un interpréteur de commandes réponde.
    """

    def __init__(self, job: dict):
        self.job, self.text, self.done = job, "", False
        self._buf, self._peer = "", None

    def feed(self, plain: str, connected: bool) -> str:
        """Texte à noter s'il est nouveau ou plus précis que le précédent, sinon une chaîne vide."""
        if self.done:
            return ""
        if self.job.get("tool") != "listener":
            if not connected:
                return ""
            self.done = True
            tool = str(self.job.get("tool"))
            name = next((label for prefix, label in _ACCESS_NAMES if tool.startswith(prefix)), tool)
            self.text = f"Shell {name} : {job_account(self.job)}".removesuffix(" : ")
            return self.text
        self._buf = (self._buf + plain).replace("\r\n", "\n").replace("\r", "\n")[-6000:]
        for m in reversed(list(_PEER_RE.finditer(self._buf))):
            ip = _IPV4_RE.search(m.group(1))
            self._peer = ip.group(0) if ip else self._peer or ""
            self._buf = self._buf[m.end():]
            break
        if self._peer is None:
            return ""
        text = self._describe()
        if not text or text == self.text:
            return ""
        self.text = text
        return text

    def _describe(self) -> str:
        if m := _PROMPT_RE.search(self._buf):
            who = m.group(1)
        elif m := _UID_RE.search(self._buf) or _WHOAMI_RE.search(self._buf):
            who = m.group(1).strip() + (f"@{self._peer}" if self._peer else "")
        elif _ANSWERS_RE.search(self._buf):
            return "Reverse shell reçu" + (f" de {self._peer}" if self._peer else "")
        else:
            return ""
        self.done = True
        return f"Reverse shell reçu : {who}"


# ── Sous quel compte répond le shell en ce moment (pour le chemin d'attaque) ──

# Une invite tout au bout de la console : un fichier affiché qui contient « root@kali:~# » ne trompe pas
_LAST_PROMPT_RE = re.compile(r"(?:^|\n)(?:\([^)\n]{1,40}\) ?)?\[?([A-Za-z_][\w.-]*)@[A-Za-z0-9][\w.-]*[: ]"
                             r"[^\n$#]{0,200}[$#] ?\Z")
_ROOT_NAMES = {"root", "system", "nt authority\\system", "administrator", "administrateur"}


def current_account(text: str) -> str:
    """Le compte d'après la fin de la console : l'invite, sinon le dernier `id` ou `whoami`. Vide si on ne sait pas."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if m := _LAST_PROMPT_RE.search(text):
        return m.group(1)
    found = [*_UID_RE.finditer(text), *_WHOAMI_RE.finditer(text)]
    return max(found, key=lambda m: m.start()).group(1).strip() if found else ""


def is_root(account: str) -> bool:
    name = account.lower()
    return name in _ROOT_NAMES or name.rpartition("\\")[2] in ("administrator", "administrateur")


# ── Comment ce shell est passé root (pour le carnet) ──────────────────────────

# « www-data@box:/tmp$ sudo vim », « [bob@box ~]$ id », « (venv) bob@box:~$ … »
_TYPED_RE = re.compile(r"^(?:\([^)\n]{1,40}\) ?)?\[?([A-Za-z_][\w.-]*)@[A-Za-z0-9][\w.-]*[: ][^\n$#]{0,200}[$#] ?(.*)$")
_BARE_RE = re.compile(r"^([$#]) (.*)$")                     # invite d'un `sh` sans TTY
_ROOT_ID_RE = re.compile(r"\buid=0\(root\)")
# Regarder autour de soi ne fait pas passer root : la commande d'avant compte
_LOOKING_RE = re.compile(r"^(?:id|whoami|ls|ll|la|cd|pwd|clear|reset|cat|less|more|head|tail|file|stat|which|echo|hostname|"
                         r"uname|env|exit|export|stty|ps|ss|netstat|ip|ifconfig|history|sudo -l|sudo -ll)\b")
_ROOT_LOOK_RE = re.compile(r"id|whoami|cat /root/\S+|ls(?: -\w+)? /root/?")
_ESCAPE_RE = re.compile(r"\x1b\[([0-9;?]*)([ -/]*[@-~])|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b[=>]")


def _as_shown(raw: str) -> str:
    """La ligne telle qu'on la lit à l'écran, une fois appliqués les retours arrière et les flèches."""
    buf: list[str] = []
    pos = i = 0
    while i < len(raw):
        m = _ESCAPE_RE.match(raw, i)
        if m:
            i = m.end()
            n = int(m.group(1)) if (m.group(1) or "").isdigit() else 1
            op = m.group(2)
            if op == "K":
                if m.group(1) in ("", "0"):
                    del buf[pos:]
                elif m.group(1) == "2":
                    buf[:] = [" "] * pos
            elif op == "C":
                pos = min(pos + n, len(buf))
            elif op == "D":
                pos = max(0, pos - n)
            elif op == "P":
                del buf[pos:pos + n]
            elif op == "@":
                buf[pos:pos] = [" "] * min(n, 500)
            continue
        c = raw[i]
        i += 1
        if c == "\b":
            pos = max(0, pos - 1)
        elif c == "\r":
            pos = 0
        elif c >= " ":
            buf[pos:pos + 1] = [c]
            pos += 1
    return "".join(buf)


def escalation(log: str, clean) -> str:
    """La dernière commande tapée sans être root juste avant que ce shell réponde en root. Vide s'il n'est
    jamais passé root, ou s'il l'était dès le départ. `clean` retire les codes couleur."""
    last, user_seen, named = "", False, False
    for raw in log.split("\n"):
        raw = raw.rstrip("\r")
        if not ("$" in raw or "#" in raw or "uid=0" in raw):
            continue
        line = clean(raw).replace("\r", "").replace("\b", "")
        m = _TYPED_RE.match(line)
        bare = None if m or named else _BARE_RE.match(line)
        if m or bare:
            if "\b" in raw or "\x1b[" in raw or "\r" in raw:             # ligne corrigée au clavier
                shown = _as_shown(raw)
                m = m and _TYPED_RE.match(shown) or m
                bare = bare and _BARE_RE.match(shown) or bare
            typed = (m.group(2) if m else bare.group(2)).strip()
            if m:
                named = True
                root = is_root(m.group(1))
            else:                       # « # » ouvre aussi un commentaire : il faut un indice de plus
                root = bare.group(1) == "#" and _ROOT_LOOK_RE.fullmatch(typed) is not None
                if bare.group(1) == "#" and not root:
                    continue
            if root:
                return last if user_seen else ""
            user_seen = True
            if typed and not _LOOKING_RE.match(typed):
                last = typed[:500]
        elif user_seen and last and _ROOT_ID_RE.search(line):
            return last
    return ""


def live_shell(ws, jobs: list[dict], clean) -> dict | None:
    """`{user, root}` du shell actif s'il répond, sinon None. `clean` retire les codes couleur."""
    view = sessions(ws, jobs)
    shell = next((s for s in view["sessions"] if s["id"] == view["active"] and s["alive"]), None)
    if shell is None or (shell["tool"] == "listener" and not shell["connected"]):
        return None
    try:
        with (ws.jobs_dir / f"{shell['id']}.log").open("rb") as f:
            f.seek(max(0, f.seek(0, 2) - 6000))
            tail = clean(f.read().decode("utf-8", errors="replace"))
    except OSError:
        tail = ""
    user = current_account(tail)
    if not user and shell["tool"] != "listener":              # SSH, WinRM… : le compte est dans la commande
        job = next(j for j in jobs if str(j.get("id")) == shell["id"])
        user = job_account(job).rpartition("@")[0]
    return {"user": user, "root": is_root(user)}


# ── Noms et session active, retenus dans le workspace ─────────────────────────

def _path(ws):
    return ws.dir / "shells.json"


MAX_HISTORY = 100


def load_meta(ws) -> dict:
    """{'names': {job_id: nom}, 'os': {job_id: linux|windows}, 'active': job_id, 'history': {job_id: [...]}}."""
    try:
        data = json.loads(filecache.read_text(_path(ws)))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    names = data.get("names") if isinstance(data.get("names"), dict) else {}
    oses = data.get("os") if isinstance(data.get("os"), dict) else {}
    hist = data.get("history") if isinstance(data.get("history"), dict) else {}
    return {
        "names": {str(k): clean_name(v) for k, v in names.items() if clean_name(v)},
        "os": {str(k): ("windows" if str(v).lower().startswith("win") else "linux") for k, v in oses.items()},
        "active": str(data.get("active") or ""),
        "history": {str(k): v[-MAX_HISTORY:] for k, v in hist.items() if isinstance(v, list)},
    }


def update_meta(ws, change) -> dict:
    """`change(meta)` rend les clés à remplacer."""
    return filecache.update_json(_path(ws), lambda: load_meta(ws), change)


# ── Vue des sessions ──────────────────────────────────────────────────────────

def sessions(ws, jobs: Iterable[dict]) -> dict:
    """Décrit les shells du workspace : sessions (vivantes d'abord) et session active.

    Renvoie `{"sessions": [...], "active": job_id, "alive": n, "next_port": p}`.
    Chaque session : `id, name, auto_name, tool, tool_name, os, port, host, status,
    alive, connected, active, started, command`.
    """
    meta = load_meta(ws)
    shells = [j for j in jobs if is_shell_job(j)]
    # Les plus anciennes d'abord pour que « shell 1 » reste « shell 1 » d'un appel à l'autre
    shells.sort(key=lambda j: (float(j.get("started") or 0), str(j.get("id"))))

    out: list[dict] = []
    for i, job in enumerate(shells, start=1):
        jid = str(job.get("id") or "")
        port = job_port(job)
        auto = f"shell {i}" + (f" (port {port})" if port else "")
        alive = job.get("status") == RUNNING
        out.append({
            "id": jid,
            "name": meta["names"].get(jid) or auto,
            "auto_name": auto,
            "named": jid in meta["names"],
            "tool": job.get("tool", ""),
            "tool_name": job.get("tool_name", ""),
            "os": meta["os"].get(jid) or guess_os(job),
            "port": port,
            "host": job_host(job),
            "status": job.get("status", ""),
            "alive": alive,
            "connected": bool(job.get("shell_connected")),
            "active": False,
            "started": float(job.get("started") or 0),
            "command": job.get("command", ""),
        })

    # Vivantes en premier, puis les plus récentes : la liste reste lisible après
    # une longue session où des shells sont tombés.
    out.sort(key=lambda s: (not s["alive"], -s["started"]))

    active = resolve_active(out, meta["active"])
    for s in out:
        s["active"] = s["id"] == active
    if active != meta["active"]:
        update_meta(ws, lambda _: {"active": active})

    alive_ids = [s["id"] for s in out if s["alive"]]
    return {
        "sessions": out,
        "active": active,
        "alive": len(alive_ids),
        "next_port": next_port(out),
    }


def resolve_active(session_list: list[dict], wanted: str) -> str:
    """Session active, avec repli : si celle demandée est tombée, on prend une vivante.

    C'est la « survie propre » quand un shell meurt : les boutons « Lancer » ne
    continuent jamais d'envoyer des commandes dans un shell mort.
    """
    by_id = {s["id"]: s for s in session_list}
    if wanted and wanted in by_id and by_id[wanted]["alive"]:
        return wanted
    for s in session_list:            # déjà triées : vivantes d'abord, plus récente en tête
        if s["alive"]:
            return s["id"]
    return wanted if wanted in by_id else ""


def set_active(ws, jobs: Iterable[dict], job_id: str) -> dict:
    """Bascule sur une session (refuse un job inconnu ou qui n'est pas un shell)."""
    job_id = str(job_id or "")
    view = sessions(ws, jobs)
    if job_id and job_id not in {s["id"] for s in view["sessions"]}:
        raise ValueError("Session de shell inconnue")
    update_meta(ws, lambda _: {"active": job_id})
    return sessions(ws, jobs)


def rename(ws, jobs: Iterable[dict], job_id: str, name: str) -> dict:
    """Nomme une session (« conteneur web », « DC01 »). Nom vide = retour au nom auto."""
    job_id = str(job_id or "")
    view = sessions(ws, jobs)
    if job_id not in {s["id"] for s in view["sessions"]}:
        raise ValueError("Session de shell inconnue")
    # Un nom vide est ignoré à la lecture : la session reprend son nom automatique
    update_meta(ws, lambda meta: {"names": {**meta["names"], job_id: clean_name(name)}})
    return sessions(ws, jobs)


def set_os(ws, jobs: Iterable[dict], job_id: str, os_name: str) -> dict:
    """Étiquette l'OS d'une session : décide des commandes proposées dans la console."""
    job_id = str(job_id or "")
    view = sessions(ws, jobs)
    if job_id not in {s["id"] for s in view["sessions"]}:
        raise ValueError("Session de shell inconnue")
    os_name = "windows" if str(os_name).lower().startswith("win") else "linux"
    update_meta(ws, lambda meta: {"os": {**meta["os"], job_id: os_name}})
    return sessions(ws, jobs)


def active_session(ws, jobs: Iterable[dict]) -> dict | None:
    """Session active **vivante**, ou None : c'est elle que visent les boutons « Lancer »."""
    view = sessions(ws, jobs)
    for s in view["sessions"]:
        if s["active"] and s["alive"]:
            return s
    return None


def forget(ws, keep_ids: Iterable[str]) -> dict:
    """Oublie les noms des jobs disparus (log supprimé, workspace nettoyé)."""
    keep = {str(x) for x in keep_ids}
    return update_meta(ws, lambda meta: {
        "names": {k: v for k, v in meta["names"].items() if k in keep},
        "os": {k: v for k, v in meta["os"].items() if k in keep},
        "active": meta["active"] if meta["active"] in keep else "",
        "history": {k: v for k, v in meta["history"].items() if k in keep},
    })


def record_command(ws, job_id: str, cmd: str, result: dict) -> list[dict]:
    """Ajoute une commande exécutée à l'historique de cette session (100 au plus)."""
    import time
    entry = {
        "ts": time.time(),
        "cmd": str(cmd)[:500],
        "ok": bool(result.get("ok")),
        "timed_out": bool(result.get("timed_out")),
        "elapsed_ms": int(result.get("elapsed_ms") or 0),
        "preview": str(result.get("stdout") or "")[:300],
    }
    meta = update_meta(ws, lambda meta: {"history": {
        **meta["history"], job_id: [*meta["history"].get(job_id, []), entry][-MAX_HISTORY:]}})
    return meta["history"][job_id]


def get_history(ws, job_id: str) -> list[dict]:
    return list(load_meta(ws)["history"].get(str(job_id), []))


def upgrade_commands(os_name: str = "linux") -> list[dict]:
    """Commandes standards pour stabiliser le terminal interactif d'une session."""
    if str(os_name).lower().startswith("win"):
        return [
            {"label": "Encodage UTF-8 (chcp)", "cmd": "chcp 65001"},
            {"label": "Contexte PowerShell", "cmd": "$PSVersionTable.PSVersion; whoami /all"},
        ]
    return [
        {"label": "PTY Python 3", "cmd": "python3 -c 'import pty; pty.spawn(\"/bin/bash\")'"},
        {"label": "PTY script", "cmd": "script -qc /bin/bash /dev/null"},
        {"label": "Variables terminal", "cmd": "export TERM=xterm-256color; stty rows 40 cols 140"},
    ]


# ── Ports ─────────────────────────────────────────────────────────────────────

def port_is_free(port: int, host: str = "0.0.0.0") -> bool:
    """Vrai si on peut écouter sur ce port maintenant (aucun paquet envoyé)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if os.name != "nt":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, int(port)))
        return True
    except (OSError, ValueError, OverflowError):
        return False


def next_port(session_list: list[dict], preferred: int = 4444) -> int:
    """Port à proposer pour un nouveau listener : libre et pas déjà pris par un shell.

    Un deuxième shell sur le port d'un listener déjà en écoute échouerait tout de
    suite (« Address already in use ») : l'interface propose donc 4445, 4446…
    """
    taken = {s["port"] for s in session_list if s["alive"] and s["port"]}
    start = max(1024, min(65000, int(preferred)))
    for port in range(start, min(65536, start + 60)):
        if port not in taken and port_is_free(port):
            return port
    return start


SERVER_WAIT = 5.0           # secondes laissées à un serveur qu'on vient de lancer pour répondre


async def wait_listening(port: int, running: Callable[[], bool]) -> bool:
    """Attend qu'un serveur lancé à l'instant réponde ; faux s'il s'arrête ou tarde trop.

    Une connexion vide suffit. Jamais sur un listener : nc la prendrait pour le shell attendu.
    """
    end = time.monotonic() + SERVER_WAIT
    while running() and time.monotonic() < end:
        with contextlib.suppress(OSError):
            _, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.close()
            return True
        await asyncio.sleep(0.05)
    return False


def payload_server(jobs: Iterable[dict], folder, avoid: int = 0) -> tuple[str | None, int]:
    """Serveur HTTP déjà lancé sur ce dossier : (id du job, port), ou (None, 0)."""
    for job in jobs:
        argv = [str(a) for a in (job.get("argv") or [])]
        if job.get("tool") != "serve-peas" or job.get("status") != RUNNING or str(folder) not in argv:
            continue
        port = next((int(a) for a in argv if a.isdigit() and 0 < int(a) < 65536), 0)
        if port and port != avoid:
            return str(job.get("id") or ""), port
    return None, 0


def summary(view: dict[str, Any]) -> str:
    """Phrase courte pour le journal / les toasts : « 2 shells en vie, actif : DC01 »."""
    alive = view.get("alive", 0)
    name = next((s["name"] for s in view.get("sessions", []) if s.get("active")), "")
    if not alive:
        return "aucun shell en vie"
    return f"{alive} shell(s) en vie" + (f", actif : {name}" if name else "")
