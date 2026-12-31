"""
Pilote automatique : la recon, puis les playbooks utiles selon ce qui est trouvé,
une tentative d'accès initial et d'élévation, et un petit rapport à la fin.

- Uniquement en mode CTF (en mode réel, on choisit soi-même ce qu'on lance).
- Mêmes garde-fous qu'un clic : scope vérifié pour chaque outil, outils absents
  sautés, un seul run à la fois, bouton Arrêter.
- Chaque playbook est décidé au dernier moment, sur l'état à jour de la cible.
- L'accès initial automatique ne touche jamais à un module Metasploit : comme
  partout ailleurs dans ChocoScan, msfconsole n'exécute jamais `run` tout seul.
  Seul un exploit Exploit-DB (récupéré puis lancé comme un script, même geste
  que l'Atelier) peut être tenté sans clic. Une seule tentative par run, pour
  l'accès comme pour l'élévation : jamais de boucle qui s'acharne toute seule.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import shlex
import shutil
import subprocess
import time
import uuid
from pathlib import Path

from chocoscan import access, adpaths, exploits, hostsfile, journal, logins, postexploit
from chocoscan import pivot as pivot_mod
from chocoscan import quests as quests_mod
from chocoscan import shells as shells_mod
from chocoscan.cves import load_known
from chocoscan.dashboard import ENUM_PORTS
from chocoscan.jobs import StopRefused, job_env
from chocoscan.playbooks import Run
from chocoscan.registry import Tool, load_registry
from chocoscan.revshells import detect_lhost
from chocoscan.workspace import error_text, linux_only

DC_PORTS = {88, 389, 3268}
# API Docker, Kubernetes et etcd exposées sans authentification (voir enum-conteneurs)
CONTAINER_PORTS = {2375, 6443, 2379}
CVE_WAIT = 180          # secondes max pour laisser finir la recherche de CVE avant le rapport
EXPLOIT_WAIT = 180      # secondes max pour laisser finir l'exploit tenté automatiquement
SHELL_WAIT = 20         # secondes laissées à un exploit pour ouvrir un shell avant de sonder
REPORT_RE = re.compile(r"^pilote-\d{8}-\d{6}\.md$")


def _ports(st) -> set[int]:
    return {s.port for s in st.services}


# (playbook, condition sur l'état, raison si on le saute, a besoin du domaine)
PLAN = [
    ("recon-complete", lambda st: True, "", False),
    # Tous les ports TCP tôt : un service hors du top 1000 (ActiveMQ sur 61616, cas Broker)
    # doit être vu AVANT l'énumération et la recherche de CVE, sinon aucun playbook ne l'exploite.
    ("recon-approfondie", lambda st: True, "", False),
    # La recon a pu voir passer un domaine (redirection HTTP, LDAP, reverse DNS…) trop tard pour
    # en profiter elle-même (son étape ffuf-vhosts tourne avant) : on l'applique ici et on
    # rattrape les vhosts et le transfert de zone DNS avant de passer à la suite.
    ("vhosts-domaine", lambda st: bool(st.urls), "aucune URL HTTP trouvée", True),
    ("enum-smb-ad", lambda st: bool(_ports(st) & ENUM_PORTS), "aucun port SMB, LDAP, NFS ou SNMP ouvert", False),
    ("enum-conteneurs", lambda st: bool(_ports(st) & CONTAINER_PORTS),
     "aucun port Docker, Kubernetes ou etcd ouvert", False),
    ("active-directory", lambda st: bool(_ports(st) & DC_PORTS) and not linux_only(st),
     "pas de contrôleur de domaine (ports 88/389 fermés, ou cible Linux)", True),
    ("reuse-creds", logins.reusable, "aucun identifiant à réutiliser", False),
]

# Playbooks à rejouer après avoir cassé des hashes : ils ont besoin d'un identifiant valide
# (BloodHound, Kerberoasting, réutilisation des creds). Au premier passage ils étaient sautés.
AFTER_CRACK = ["active-directory", "reuse-creds"]

# hashcat : modes qu'il vaut la peine de tenter tout seul sur une box (AS-REP, Kerberoast,
# NetNTLMv2, NTLM, hashes Linux, hashes web courants). On évite le WPA (22000) et l'inconnu.
CRACK_MODES = frozenset({18200, 32200, 32100, 13100, 19700, 19600, 5600, 1000, 1800, 500, 3200, 1600, 100, 1400, 0})
CRACK_WAIT = 300        # secondes max par groupe de hashes avant d'abandonner


def crackable_groups(state) -> list[tuple[int, list[str]]]:
    """[(mode hashcat, hashes normalisés)] pour les hashes pas encore cassés, groupés par mode."""
    from chocoscan import hashes as hashes_mod
    groups: dict[int, list[str]] = {}
    for c in state.creds:
        if "hash" not in c.kind or "cassé" in (c.note or ""):
            continue
        mode, _ = hashes_mod.detect(c.secret, c.kind)
        if mode is None or mode not in CRACK_MODES:
            continue
        groups.setdefault(mode, []).append(hashes_mod.normalize(c.secret, c.kind))
    return [(m, list(dict.fromkeys(hs))) for m, hs in sorted(groups.items())]


def report_dir(ws) -> Path:
    return ws.dir / "rapports"


def read_report(ws, name: str) -> str:
    if not REPORT_RE.match(name):
        raise ValueError("Nom de rapport invalide")
    path = report_dir(ws) / name
    if not path.is_file():
        raise FileNotFoundError(name)
    return path.read_text(encoding="utf-8")


async def sync_hosts(ws, run_: Run, warned: set[str]) -> None:
    """
    Noms trouvés → /etc/hosts, sinon les outils lancés sur http://box.htb ne résolvent rien.
    Sans clic, donc seulement si ça se fait sans mot de passe (root, sudo NOPASSWD).
    """
    try:
        added = await asyncio.to_thread(hostsfile.apply, ws.load(), auto=True)
    except hostsfile.HostsError as e:
        if str(e) not in warned:
            warned.add(str(e))
            run_.log.append(f"⚠ {hostsfile.HOSTS_PATH} pas modifié ({e}) : utilise le bandeau « nom(s) à ajouter »")
        return
    if added:
        run_.log.append(f"ℹ {hostsfile.HOSTS_PATH} : {', '.join(added)}")


def _tune_playbook(pb, state):
    """Playbook ajusté à l'état : on retire kerbrute si les utilisateurs sont déjà connus
    (session nulle, rpcclient, NetExec) — sinon il passe 8 M de noms avant l'AS-REP roasting."""
    from dataclasses import replace
    from chocoscan.workspace import all_users
    if any(s.tool == "kerbrute-users" for s in pb.steps) and all_users(state):
        steps = [s for s in pb.steps if s.tool != "kerbrute-users"]
        return replace(pb, steps=steps), "utilisateurs déjà connus, kerbrute sauté"
    return pb, ""


async def _run_playbook(runner, ws, registry, run_, pb_id, cond, why_not, needs_domain, warned) -> bool:
    """Un playbook du plan : condition, domaine, /etc/hosts, puis ses étapes. False si sauté."""
    st = ws.load()
    pb = registry.playbooks.get(pb_id)
    if pb is None:
        return False
    if not cond(st):
        run_.log.append(f"⏭ {pb.name} : {why_not}")
        runner._emit(run_)
        return False
    # Avant l'AD : le domaine détecté (LDAP, NTLM, reverse DNS…) sert aux outils Kerberos
    if needs_domain and not st.domain:
        dom = hostsfile.best_domain(st)
        if dom:
            from chocoscan.workspace import apply_domain
            ws.update(lambda s, _d=dom: (apply_domain(s, _d), journal.add_entry(
                s, "note", f"Domaine {_d} utilisé par le pilote automatique", phase="enum")))
            run_.log.append(f"ℹ Domaine {dom} détecté et utilisé")
            st = ws.load()
    await sync_hosts(ws, run_, warned)
    pb, note = _tune_playbook(pb, st)
    run_.log.append(f"━━ {pb.name}" + (f" ({note})" if note else ""))
    runner._emit(run_)
    await runner._steps(ws, pb, registry.tools, run_)
    return True


async def crack_hashes(runner, ws, registry, run_: Run) -> int:
    """Casse les hashes récoltés (AS-REP, Kerberoast, NTLM…) avec hashcat, par mode. Renvoie le
    nombre de mots de passe obtenus — qui débloquent la réutilisation des creds et l'AD."""
    tool = registry.tools.get("hashcat")
    if tool is None or not tool.installed:
        run_.log.append("⏭ Cassage des hashes : hashcat n'est pas installé")
        return 0
    groups = crackable_groups(ws.load())
    if not groups:
        return 0
    before = {(c.user, c.secret) for c in ws.load().creds if c.kind == "mot de passe"}
    folder = ws.jobs_dir.parent / "hashes"
    folder.mkdir(parents=True, exist_ok=True)
    run_.log.append("━━ Cassage des hashes récoltés")
    runner._emit(run_)
    for mode, hs in groups:
        if run_.status != "running":
            break
        path = folder / f"auto-mode-{mode}.hash"
        path.write_text("\n".join(hs) + "\n", encoding="utf-8")
        run_.log.append(f"▶ Hashcat mode {mode} × {len(hs)}")
        runner._emit(run_)
        try:
            # force : tourner même sans GPU (VM) ; best64 : variantes (Password1, p@ss…)
            job = await runner.launch(ws, tool, {"hash_mode": str(mode), "hashfile": str(path)}, ["best64", "force"])
        except Exception as e:
            run_.log.append(f"  ✗ hashcat (mode {mode}) : {error_text(e)}")
            continue
        run_.jobs.append(job.id)
        try:
            await asyncio.wait_for(runner.jobs.wait(job.id), CRACK_WAIT)
        except asyncio.TimeoutError:
            with contextlib.suppress(StopRefused):
                await runner.jobs.cancel(job.id)
            run_.log.append(f"  ⏭ mode {mode} : {CRACK_WAIT}s écoulées, cassage interrompu")
    after = {(c.user, c.secret) for c in ws.load().creds if c.kind == "mot de passe"}
    new = len(after - before)
    run_.log.append(f"ℹ {new} mot(s) de passe obtenu(s) par cassage" if new else "ℹ aucun hash cassé")
    runner._emit(run_)
    return new


def _lhost_lport(st) -> tuple[str, str]:
    return (st.lhost or detect_lhost(), str(load_registry().defaults.get("lport", "4444")))


async def attempt_access(runner, ws, run_: Run) -> bool:
    """Tente l'accès initial sans clic : le meilleur exploit **Exploit-DB** de la meilleure
    cible du plan, récupéré et lancé comme un script (même geste que « Tenter l'accès » ou
    l'Atelier). Un module Metasploit repéré n'est jamais choisi ici : msfconsole n'exécute
    `run` que si quelqu'un le tape, en pilote automatique comme partout ailleurs — il n'y a
    personne pour le taper, donc rien à tenter avec un module msf seul. Renvoie True si un
    exploit a été lancé (pour savoir s'il vaut la peine d'attendre un shell avant de sonder)."""
    st = ws.load()
    lhost, lport = _lhost_lport(st)
    targets = access.plan(st, load_known(), access.MsfContext(lhost=lhost, lport=lport))
    if not targets:
        run_.log.append("⏭ Accès initial : aucune faille avec exploit candidat")
        runner._emit(run_)
        return False
    top = targets[0]
    f = next((f for f in st.findings if f.source == "cve" and f.cve == top["cve"] and f.host == top["host"]
              and f.port == top["port"]), None)
    if f is None:
        return False
    cands = access.candidates(f, load_known().get(f.cve))
    edb = next((c for c in cands if c.kind == "edb"), None)
    if edb is None:
        has_msf = any(c.kind == "metasploit" for c in cands)
        run_.log.append(f"⏭ Accès initial : {f.cve} n'a pas d'exploit Exploit-DB automatisable"
                        + (" (un module Metasploit est repéré : à adapter et lancer toi-même)" if has_msf
                           else " (rien qu'un lien externe)"))
        runner._emit(run_)
        return False
    run_.log.append(f"━━ Accès initial : {f.cve} ({top['target']})")
    runner._emit(run_)
    try:
        info = await asyncio.to_thread(exploits.fetch, ws, edb.ref)     # searchsploit prend plusieurs secondes
    except (ValueError, OSError, subprocess.SubprocessError) as e:
        run_.log.append(f"✗ Récupération EDB-{edb.ref} : {e}")
        runner._emit(run_)
        return False
    vars_map = {"target": st.target, "domain": st.domain,
                "url": st.urls[0] if st.urls else f"http://{st.domain or st.target}",
                "lhost": lhost, "lport": lport, "ws_dir": str(ws.dir)}
    args = [f.host or st.target]
    try:
        redirect = exploits.aim(st, args, exploits.read(ws, info["name"]), f.port)
        if redirect:                     # personne à qui demander : le nom s'il mène à la box, sinon l'IP
            what = f"{args[0]} redirige vers {redirect['names'][0]}"
            run_.log.append(f"ℹ {what} : l'exploit vise ce nom" if redirect["ready"] else
                            f"⚠ {what}, l'exploit risque de ne voir que cette redirection. {redirect['hint']}")
            args = redirect["args"] if redirect["ready"] else args
        argv = exploits.build_run_argv(ws, info["name"], args, "auto", vars_map)
    except (FileNotFoundError, ValueError) as e:
        run_.log.append(f"⏭ EDB-{edb.ref} : {e}")
        runner._emit(run_)
        return False
    pv = pivot_mod.view(ws, runner.jobs.list_jobs)
    if pv["route_tools"]:
        argv, _notes = pivot_mod.through_tunnel(ws, argv, pv["socks"], kind=pv["kind"], which=shutil.which)
    tool = Tool(id=f"auto-edb-{edb.ref}", name=f"Exploit EDB-{edb.ref}", phase="exploits", cmd=shlex.join(argv))
    out_base = runner.jobs.new_out_base(ws, tool)
    try:
        job = await runner.jobs.start(ws, tool, argv, out_base, extra_env=job_env(ws, tool))
    except RuntimeError as e:
        run_.log.append(f"✗ EDB-{edb.ref} : {e}")
        runner._emit(run_)
        return False
    run_.jobs.append(job.id)
    run_.log.append(f"▶ EDB-{edb.ref} lancé : {info['name']}")
    runner._emit(run_)
    try:
        await asyncio.wait_for(runner.jobs.wait(job.id), EXPLOIT_WAIT)
    except asyncio.TimeoutError:
        run_.log.append(f"⏭ EDB-{edb.ref} : {EXPLOIT_WAIT}s écoulées, encore en cours (regarde sa console)")
    runner._emit(run_)
    return True


async def attempt_privesc(runner, ws, run_: Run) -> None:
    """Tente l'élévation sans clic, si un shell est connecté : sonde-le, puis envoie la
    meilleure piste trouvée (GTFOBins, sudo, cron…) — une seule tentative, jamais de boucle."""
    sess = shells_mod.active_session(ws, runner.jobs.list_jobs(ws))
    if sess is None or not sess.get("connected"):
        run_.log.append("⏭ Élévation : aucun shell connecté")
        runner._emit(run_)
        return
    run_.log.append(f"━━ Élévation des privilèges : sonde « {sess['name']} »")
    runner._emit(run_)
    os_name = "windows" if str(sess.get("os", "linux")).startswith("win") else "linux"
    probe = postexploit.privesc_probe_command(os_name)
    try:
        res = await runner.jobs.exec_shell(sess["id"], probe, timeout=30, windows=os_name == "windows")
    except (KeyError, ValueError) as e:
        run_.log.append(f"✗ Sonde : {e}")
        runner._emit(run_)
        return
    shells_mod.record_command(ws, sess["id"], probe, res)
    out = res.get("stdout", "")
    if not out.strip():
        run_.log.append("⏭ Élévation : sonde sans sortie")
        runner._emit(run_)
        return
    analyzed = postexploit.analyze_windows_priv(out) if os_name == "windows" else postexploit.analyze_linux_priv(out)
    findings = postexploit.windows_findings(analyzed) if os_name == "windows" else analyzed.get("findings", [])
    ws.update(lambda st, _os=os_name, _out=out, _f=findings, _s=analyzed.get("summary", ""): setattr(
        st, "privesc", {"ts": time.time(), "os": _os, "raw": _out[:60_000], "findings": _f, "summary": _s}))
    st = ws.load()
    d = quests_mod.build(st, shells_mod.sessions(ws, runner.jobs.list_jobs(ws))["sessions"], adpaths.load(ws.dir))
    top = next((q for q in d["quests"] if q["line"] == "side" and q["status"] != "done" and q.get("command")
               and q["cat"] in ("privesc", "root") and q["cat"] != "ad" and not q.get("local")), None)
    if top is None:
        run_.log.append("⏭ Élévation : sonde faite, aucune piste prête à envoyer")
        runner._emit(run_)
        return
    cmd = top["command"].split("  #")[0].strip()
    run_.log.append(f"▶ Tentative d'élévation : {top['title']}")
    runner._emit(run_)
    try:
        res2 = await runner.jobs.exec_shell(sess["id"], cmd, timeout=30, windows=os_name == "windows")
    except (KeyError, ValueError) as e:
        run_.log.append(f"✗ Tentative : {e}")
        runner._emit(run_)
        return
    shells_mod.record_command(ws, sess["id"], cmd, res2)
    out2 = (res2.get("stdout") or "").strip()
    run_.log.append(f"ℹ Résultat : {out2[:300] or '(aucune sortie)'}")
    runner._emit(run_)


async def run(runner, ws, registry, run_: Run, wait_cves, build_report) -> None:
    """Corps du run « Pilote automatique » (lancé par PlaybookRunner.start_task)."""
    emit = lambda: runner._emit(run_)       # noqa: E731
    warned: set[str] = set()
    try:
        for pb_id, cond, why_not, needs_domain in PLAN:
            if run_.status != "running":
                break
            await _run_playbook(runner, ws, registry, run_, pb_id, cond, why_not, needs_domain, warned)
        # Casser les hashes récoltés, puis rejouer les playbooks qui avaient besoin d'un
        # identifiant (BloodHound, Kerberoasting, réutilisation des creds) — maintenant qu'un
        # mot de passe a pu être obtenu (cas Forest, Sauna, Active).
        if run_.status == "running" and await crack_hashes(runner, ws, registry, run_):
            plan = {p[0]: p for p in PLAN}
            for pb_id in AFTER_CRACK:
                if run_.status != "running":
                    break
                _id, cond, why_not, needs_domain = plan[pb_id]
                await _run_playbook(runner, ws, registry, run_, pb_id, cond, why_not, needs_domain, warned)
        if run_.status == "running":
            await sync_hosts(ws, run_, warned)          # vhosts du dernier playbook
            run_.log.append("… attente de la recherche de CVE")
            emit()
            try:
                await asyncio.wait_for(wait_cves(ws), CVE_WAIT)
            except asyncio.TimeoutError:
                run_.log.append("⏭ recherche de CVE encore en cours : le rapport sera incomplet sur ce point")
        launched = False
        if run_.status == "running":
            launched = await attempt_access(runner, ws, run_)
        if run_.status == "running":
            # Un exploit lancé peut avoir mis un peu de temps à ouvrir un shell (reverse shell,
            # payload à exécuter côté cible) : une courte attente avant de sonder — seulement si
            # quelque chose a réellement été tenté (rien à attendre sinon).
            if launched and shells_mod.active_session(ws, runner.jobs.list_jobs(ws)) is None:
                await asyncio.sleep(SHELL_WAIT)
            await attempt_privesc(runner, ws, run_)
        if run_.status == "running":
            run_.status = "done"
            run_.log.append("✓ Pilote automatique terminé")
    except Exception as e:      # le serveur ne doit jamais tomber à cause du pilote
        run_.status = "failed"
        run_.log.append(f"✗ Erreur : {error_text(e)}")
    finally:
        run_.ended = time.time()
        try:
            run_.report = write_report(ws, run_, build_report)
            run_.log.append(f"📄 Rapport : {run_.report}")
        except Exception as e:
            run_.log.append(f"✗ Rapport impossible : {error_text(e)}")
        runner._tasks.pop(run_.id, None)
        emit()


def write_report(ws, run_: Run, build_report) -> str:
    name = time.strftime("pilote-%Y%m%d-%H%M%S.md", time.localtime(run_.started))
    report_dir(ws).mkdir(parents=True, exist_ok=True)
    (report_dir(ws) / name).write_text(build_report(ws, run_), encoding="utf-8")
    ws.update(lambda st: journal.add_entry(
        st, "note", f"Pilote automatique {'terminé' if run_.status == 'done' else 'arrêté'} : rapport {name}",
        detail="\n".join(run_.log[-40:]), phase="recon"))
    return name


def new_run(ws) -> Run:
    return Run(id=uuid.uuid4().hex[:8], playbook="auto", name="Pilote automatique", workspace=ws.name)
