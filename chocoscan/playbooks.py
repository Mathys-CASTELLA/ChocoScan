"""
Playbooks : une phase entière en un clic.

Un playbook enchaîne des étapes. Chaque étape lance un outil du registre,
éventuellement une fois par URL ou par service découvert par les étapes
précédentes (le workspace est relu avant chaque étape).

    - id: recon-complete
      name: Recon complète
      phase: recon
      help: ...
      steps:
        - tool: nmap-quick
        - tool: ffuf-dirs
          for_each: url            # une fois par URL HTTP trouvée
        - tool: ffuf-vhosts
          for_each: url
          when: domain             # seulement si un domaine est défini
        - tool: searchsploit
          for_each: service        # query = "produit version"
        - tool: nxc-smb
          when_port: [445]         # seulement si le port 445 est ouvert

Les outils absents de la machine sont sautés (et signalés), jamais bloquants.

Bug bounty avec un débit maximum : les outils qui touchent la cible passent un par un (chacun
prend tout le débit), et ceux qui ne savent pas le tenir sont sautés.
"""

from __future__ import annotations

import asyncio
import shlex
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass, field

from chocoscan import cves, logins, ratelimit, versions
from chocoscan.jobs import StopRefused
from chocoscan.registry import ID_RE, MODE_LABEL, Tool, mode_args, quiet, selected_options
from chocoscan.workspace import error_text

FOR_EACH = {None, "url", "service", "password", "hash"}
WHEN = {"domain", "user"}
STEP_FIELDS = {"tool", "for_each", "when", "when_port", "values", "max", "options"}
PB_FIELDS = {"id", "name", "phase", "help", "steps", "parallel"}


@dataclass
class Step:
    tool: str
    for_each: str | None = None
    when: list[str] = field(default_factory=list)      # domain, user
    when_port: list[int] = field(default_factory=list)
    options: list[str] | None = None                   # None = options par défaut de l'outil
    values: dict[str, str] = field(default_factory=dict)
    max: int = 10            # nombre max de cibles pour un for_each


@dataclass
class Playbook:
    id: str
    name: str
    phase: str
    steps: list[Step]
    help: str = ""
    parallel: int = 3
    custom: bool = False

    def to_dict(self, tools: dict[str, Tool]) -> dict:
        return {
            "id": self.id, "name": self.name, "phase": self.phase, "help": self.help,
            "custom": self.custom, "parallel": self.parallel,
            "steps": [{**asdict(s), "name": tools[s.tool].name if s.tool in tools else s.tool,
                       "installed": s.tool in tools and tools[s.tool].installed} for s in self.steps],
        }


def validate_playbook(raw: dict, phases: dict, tools: dict[str, Tool], custom: bool = False) -> Playbook:
    if not isinstance(raw, dict):
        raise ValueError("Un playbook doit être un objet YAML")
    unknown = set(raw) - PB_FIELDS
    if unknown:
        raise ValueError(f"Champs inconnus : {', '.join(sorted(unknown))}")
    for key in ("id", "name", "phase", "steps"):
        if not raw.get(key):
            raise ValueError(f"Champ obligatoire manquant : {key}")
    if not ID_RE.match(str(raw["id"])):
        raise ValueError("id de playbook invalide")
    if raw["phase"] not in phases:
        raise ValueError(f"Phase inconnue '{raw['phase']}'")
    if not isinstance(raw.get("steps"), list):
        raise ValueError("steps doit être une liste")
    steps = []
    for i, st in enumerate(raw["steps"], 1):
        if isinstance(st, str):
            st = {"tool": st}
        if not isinstance(st, dict) or set(st) - STEP_FIELDS:
            raise ValueError(f"Étape {i} invalide")
        when = st.get("when") or []
        when = [when] if isinstance(when, str) else when
        if not isinstance(when, list):
            raise ValueError(f"Étape {i} : when doit être une liste")
        opts = st.get("options")
        if opts is not None and not isinstance(opts, list):
            raise ValueError(f"Étape {i} : options doit être une liste")
        when_port_raw = st.get("when_port")
        if when_port_raw is not None and not isinstance(when_port_raw, list):
            raise ValueError(f"Étape {i} : when_port doit être une liste")
        vals_raw = st.get("values")
        if vals_raw is not None and not isinstance(vals_raw, dict):
            raise ValueError(f"Étape {i} : values doit être un dictionnaire")
        max_raw = 10 if st.get("max") is None else st.get("max")
        try:
            max_val = int(max_raw)
            when_port = [int(p) for p in (when_port_raw or [])]
        except (TypeError, ValueError):
            raise ValueError(f"Étape {i} : entier invalide pour max ou when_port") from None
        step = Step(tool=str(st.get("tool", "")), for_each=st.get("for_each"),
                    when=[str(w) for w in when],
                    options=[str(o) for o in opts] if opts is not None else None,
                    when_port=when_port,
                    values={str(k): str(v) for k, v in (vals_raw or {}).items()},
                    max=max_val)
        if step.tool not in tools:
            raise ValueError(f"Étape {i} : outil inconnu « {step.tool} »")
        if step.for_each not in FOR_EACH:
            raise ValueError(f"Étape {i} : for_each doit valoir url, service, password ou hash")
        if set(step.when) - WHEN:
            raise ValueError(f"Étape {i} : when doit valoir domain et/ou user")
        if step.options is not None:
            known = {o["id"] for o in tools[step.tool].options}
            if set(step.options) - known:
                raise ValueError(f"Étape {i} : option inconnue pour {step.tool}")
        if not 1 <= step.max <= 50:
            raise ValueError(f"Étape {i} : max doit être entre 1 et 50")
        steps.append(step)
    par_raw = 3 if raw.get("parallel") is None else raw.get("parallel")
    try:
        parallel = int(par_raw)
    except (TypeError, ValueError):
        raise ValueError("parallel doit être un entier entre 1 et 8") from None
    if not 1 <= parallel <= 8:
        raise ValueError("parallel doit être entre 1 et 8")
    return Playbook(id=str(raw["id"]), name=str(raw["name"]), phase=raw["phase"],
                    help=str(raw.get("help", "")), steps=steps, parallel=parallel, custom=custom)


def exploit_queries(state) -> list[str]:
    """Une recherche Exploit-DB par logiciel dont la version est connue : services nmap et applis web."""
    return list(dict.fromkeys(versions.exploit_query(s.product, s.version, s.extrainfo)
                              for s in cves.targets(state) if versions.version(s)))


def pick_cred(state):
    """Le meilleur identifiant à utiliser : un mot de passe valide, sinon un pas encore testé."""
    pw = [c for c in state.creds if c.kind == "mot de passe" and c.user]
    return next((c for c in pw if c.valid), None) or next((c for c in pw if c.valid is None), None)


def expand_step(step: Step, state, cred_id: str = "") -> tuple[list[dict], str]:
    """
    `cred_id` : ne tester que cet identifiant (étapes password / hash).
    Renvoie (liste de valeurs à appliquer, raison si l'étape est sautée).
    Chaque élément de la liste donne un job.
    """
    if "domain" in step.when and not state.domain:
        return [], "pas de domaine défini"
    if "user" in step.when:
        cred = pick_cred(state)
        if cred is None:
            return [], "aucun identifiant (onglet Identifiants)"
        step = Step(**{**asdict(step), "values": {"user": cred.user, "password": cred.secret, **step.values}})
    if step.when_port:
        open_ports = {s.port for s in state.services}
        if not open_ports & set(step.when_port):
            return [], f"port {'/'.join(map(str, step.when_port))} fermé"
    if step.for_each in ("password", "hash"):
        kind = logins.PASSWORD if step.for_each == "password" else logins.NTLM
        creds = logins.to_test(state, kind, (step.options or [""])[0], cred_id)[: step.max]
        return ([{**step.values, "user": c.user, step.for_each: c.secret} for c in creds],
                "" if creds else f"aucun {kind} à y essayer")
    if step.for_each == "url":
        urls = state.urls[: step.max]
        return ([{**step.values, "url": u} for u in urls], "" if urls else "aucune URL HTTP trouvée")
    if step.for_each == "service":
        queries = exploit_queries(state)[: step.max]
        return ([{**step.values, "query": q} for q in queries],
                "" if queries else "aucune version de service détectée")
    return [dict(step.values)], ""


def fit_rate(tool: Tool, options: list[str] | None, state) -> tuple[list[str] | None, str, str]:
    """Débit max du programme : (options à utiliser, remarque pour le journal, raison si l'étape est sautée)."""
    rate = state.rate_limit if state.mode == "bounty" else 0
    if not rate or not ratelimit.counts(tool):
        return options, "", ""
    kept, removed = ratelimit.strict_options(tool, selected_options(tool, options))
    why = ratelimit.problem(tool, kept, shlex.split(mode_args(tool, state.mode)), rate)
    note = f"débit max : sans {', '.join(o['args'] for o in removed)}" if removed else ""
    return [o["id"] for o in kept] if removed else options, note, why


@asynccontextmanager
async def _no_turn(ws, tool, run):
    yield


@dataclass
class Run:
    id: str
    playbook: str
    name: str
    workspace: str
    status: str = "running"         # running | done | cancelled | failed
    current: int = 0                 # index de l'étape en cours (0-based)
    log: list[str] = field(default_factory=list)
    jobs: list[str] = field(default_factory=list)
    started: float = field(default_factory=time.time)
    ended: float | None = None
    report: str = ""                 # rapport du pilote automatique (nom du fichier)

    def to_dict(self) -> dict:
        return asdict(self)


class PlaybookRunner:
    """Exécute les playbooks en tâche de fond, au-dessus du JobManager."""

    def __init__(self, jobs, launch, turn=_no_turn) -> None:
        # launch(ws, tool, values) -> Job : construit argv (scope compris) et démarre le job
        self.jobs = jobs
        # turn(ws, tool, run) : attend que le débit max du programme soit libre avant de lancer
        self.launch = launch
        self.turn = turn
        self.runs: dict[str, Run] = {}
        self._tasks: dict[str, asyncio.Task] = {}

    def _emit(self, run: Run) -> None:
        self.jobs.publish({"type": "playbook", "run": run.to_dict()})

    def start(self, ws, pb: Playbook, tools: dict[str, Tool], cred_id: str = "") -> Run:
        if any(r.workspace == ws.name and r.status == "running" for r in self.runs.values()):
            raise RuntimeError("Un playbook tourne déjà sur ce workspace")
        run = Run(id=uuid.uuid4().hex[:8], playbook=pb.id, name=pb.name, workspace=ws.name)
        self.runs[run.id] = run
        self._tasks[run.id] = asyncio.create_task(self._run(ws, pb, tools, run, cred_id))
        self._emit(run)
        return run

    async def _steps(self, ws, pb: Playbook, tools: dict[str, Tool], run: Run, cred_id: str = "") -> None:
        """Les étapes d'un playbook, dans un run (le pilote automatique en enchaîne plusieurs)."""
        sem = asyncio.Semaphore(pb.parallel)
        for i, step in enumerate(pb.steps):
            run.current = i
            tool = tools[step.tool]
            if not tool.installed:
                run.log.append(f"⏭ {tool.name} : {tool.needs} n'est pas installé, étape sautée")
                self._emit(run)
                continue
            state = ws.load()
            if tool.noisy and quiet(state.mode):
                run.log.append(f"⏭ {tool.name} : bruyant, sauté en mode {MODE_LABEL[state.mode]}")
                self._emit(run)
                continue
            items, reason = expand_step(step, state, cred_id)
            if not items:
                run.log.append(f"⏭ {tool.name} : {reason}")
                self._emit(run)
                continue
            options, note, why = fit_rate(tool, step.options, state)
            if why:
                run.log.append(f"⏭ {why} Étape sautée, à lancer à la main si le programme l'accepte.")
                self._emit(run)
                continue
            run.log.append(f"▶ {tool.name}" + (f" × {len(items)}" if len(items) > 1 else "")
                           + (f" ({note})" if note else ""))
            self._emit(run)

            async def one(values: dict, _tool=tool, _options=options):
                async with sem:
                    if run.status != "running":
                        return
                    try:
                        async with self.turn(ws, _tool, run):
                            if run.status != "running":
                                return
                            job = await self.launch(ws, _tool, values, _options)
                    except Exception as e:
                        run.log.append(f"  ✗ {_tool.name} : {error_text(e)}")
                        self._emit(run)
                        return
                    run.jobs.append(job.id)
                    if run.status != "running":
                        await self.jobs.cancel(job.id)
                        return
                    self._emit(run)
                    await self.jobs.wait(job.id)

            await asyncio.gather(*(one(v) for v in items))
            if run.status != "running":
                return

    async def _run(self, ws, pb: Playbook, tools: dict[str, Tool], run: Run, cred_id: str = "") -> None:
        try:
            await self._steps(ws, pb, tools, run, cred_id)
            if run.status == "running":
                run.status = "done"
                run.log.append("✓ Playbook terminé")
        except Exception as e:     # le serveur ne doit jamais tomber à cause d'un playbook
            run.status = "failed"
            run.log.append(f"✗ Erreur : {error_text(e)}")
        finally:
            run.ended = time.time()
            self._tasks.pop(run.id, None)
            self._emit(run)

    def start_task(self, ws, run: Run, coro_factory) -> Run:
        """Démarre un run personnalisé (pilote automatique) : un seul run à la fois par workspace."""
        if any(r.workspace == ws.name and r.status == "running" for r in self.runs.values()):
            raise RuntimeError("Un playbook tourne déjà sur ce workspace")
        self.runs[run.id] = run
        self._tasks[run.id] = asyncio.create_task(coro_factory(run))
        self._emit(run)
        return run

    async def cancel(self, run_id: str) -> None:
        run = self.runs.get(run_id)
        if run is None or run.status != "running":
            return
        run.status = "cancelled"
        run.log.append("■ Arrêté")
        for job_id in run.jobs:
            try:
                await self.jobs.cancel(job_id)
            except StopRefused as e:             # les autres outils s'arrêtent quand même
                run.log.append(f"  ✗ {e}")
        self._emit(run)

    def list(self, ws_name: str) -> list[dict]:
        return [r.to_dict() for r in sorted(self.runs.values(), key=lambda r: -r.started)
                if r.workspace == ws_name][:10]
