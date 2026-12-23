"""
Pilote automatique : la recon, puis les playbooks utiles selon ce qui est trouvé,
et un petit rapport à la fin.

- Uniquement en mode CTF (en mode réel, on choisit soi-même ce qu'on lance).
- Mêmes garde-fous qu'un clic : scope vérifié pour chaque outil, outils absents
  sautés, un seul run à la fois, bouton Arrêter.
- Chaque playbook est décidé au dernier moment, sur l'état à jour de la cible.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
import uuid
from pathlib import Path

from chocoscan import hostsfile, journal, logins
from chocoscan.dashboard import ENUM_PORTS
from chocoscan.jobs import StopRefused
from chocoscan.playbooks import Run

DC_PORTS = {88, 389, 3268}
# API Docker, Kubernetes et etcd exposées sans authentification (voir enum-conteneurs)
CONTAINER_PORTS = {2375, 6443, 2379}
CVE_WAIT = 180          # secondes max pour laisser finir la recherche de CVE avant le rapport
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
    ("active-directory", lambda st: bool(_ports(st) & DC_PORTS), "pas de contrôleur de domaine (ports 88/389 fermés)", True),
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
            run_.log.append(f"  ✗ hashcat (mode {mode}) : {e}")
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
            if run_.status == "running":
                run_.status = "done"
                run_.log.append("✓ Pilote automatique terminé")
    except Exception as e:      # le serveur ne doit jamais tomber à cause du pilote
        run_.status = "failed"
        run_.log.append(f"✗ Erreur : {e}")
    finally:
        run_.ended = time.time()
        try:
            run_.report = write_report(ws, run_, build_report)
            run_.log.append(f"📄 Rapport : {run_.report}")
        except Exception as e:
            run_.log.append(f"✗ Rapport impossible : {e}")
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
