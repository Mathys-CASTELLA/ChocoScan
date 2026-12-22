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
import re
import time
import uuid
from pathlib import Path

from chocoscan import hostsfile, journal
from chocoscan.dashboard import ENUM_PORTS
from chocoscan.playbooks import Run, pick_cred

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
    # La recon complète a pu voir passer un domaine (redirection HTTP, LDAP…) trop tard pour
    # en profiter elle-même (son étape ffuf-vhosts tourne avant) : on l'applique ici et on
    # rattrape les vhosts et le transfert de zone DNS avant de passer à la suite.
    ("vhosts-domaine", lambda st: bool(st.urls), "aucune URL HTTP trouvée", True),
    ("enum-smb-ad", lambda st: bool(_ports(st) & ENUM_PORTS), "aucun port SMB, LDAP, NFS ou SNMP ouvert", False),
    ("enum-conteneurs", lambda st: bool(_ports(st) & CONTAINER_PORTS),
     "aucun port Docker, Kubernetes ou etcd ouvert", False),
    ("active-directory", lambda st: bool(_ports(st) & DC_PORTS), "pas de contrôleur de domaine (ports 88/389 fermés)", True),
    ("reuse-creds", lambda st: pick_cred(st) is not None, "aucun identifiant à réutiliser", False),
    # Toujours : si le top 1000 ne donne rien, c'est justement là qu'il faut tous les ports
    ("recon-approfondie", lambda st: True, "", False),
]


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


async def run(runner, ws, registry, run_: Run, wait_cves, build_report) -> None:
    """Corps du run « Pilote automatique » (lancé par PlaybookRunner.start_task)."""
    emit = lambda: runner._emit(run_)       # noqa: E731
    warned: set[str] = set()
    try:
        for pb_id, cond, why_not, needs_domain in PLAN:
            if run_.status != "running":
                break
            st = ws.load()
            pb = registry.playbooks.get(pb_id)
            if pb is None:
                continue
            if not cond(st):
                run_.log.append(f"⏭ {pb.name} : {why_not}")
                emit()
                continue
            # Avant l'AD : le domaine détecté (LDAP, NTLM…) sert aux outils Kerberos
            if needs_domain and not st.domain:
                dom = hostsfile.best_domain(st)
                if dom:
                    from chocoscan.workspace import apply_domain
                    ws.update(lambda s, _d=dom: (apply_domain(s, _d), journal.add_entry(
                        s, "note", f"Domaine {_d} utilisé par le pilote automatique", phase="enum")))
                    run_.log.append(f"ℹ Domaine {dom} détecté et utilisé")
            await sync_hosts(ws, run_, warned)
            run_.log.append(f"━━ {pb.name}")
            emit()
            await runner._steps(ws, pb, registry.tools, run_)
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
