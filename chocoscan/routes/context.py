"""Ce que les fichiers de routes partagent."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from chocoscan.jobs import JobManager
from chocoscan.playbooks import PlaybookRunner
from chocoscan.remote import RemoteFollower
from chocoscan.workspace import Workspace


class Context:
    """
    Rempli par create_app, puis par chaque register() pour les fonctions qu'un autre fichier appelle.
    Elles se lisent au moment de l'appel (ctx.nom) : peu importe quel fichier est déclaré en premier.
    """
    # server.py
    token: str
    jobs: JobManager
    remote: RemoteFollower
    api: Any                                    # dépendance : jeton exigé
    local_only: Callable                        # dépendance : jeton de la machine hôte seulement
    ws_or_404: Callable[[str], Workspace]

    # findings.py
    draft_report: Callable
    # repeater.py
    repeater_entry_or_404: Callable
    # jobs.py
    resolve_values: Callable
    set_out: Callable
    docs_dir: Callable
    osint_defaults: Callable
    max_rate: Callable
    rate_lock: Callable
    rate_busy: Callable
    rate_turn: Callable
    fuzzing: set[str]                           # cibles que le Repeater est en train de fuzzer
    # playbooks.py
    runner: PlaybookRunner
    launch: Callable
    recon_scheduler: Callable
    # cves.py
    lookups: dict[str, asyncio.Task]            # recherches de CVE en cours, par cible
    settle_lookup: Callable
    schedule_lookup: Callable
    # pivot.py
    pivot_view: Callable

    def __init__(self, token: str, jobs: JobManager, remote: RemoteFollower):
        self.token, self.jobs, self.remote = token, jobs, remote
