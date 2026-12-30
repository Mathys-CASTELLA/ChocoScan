"""
Bouton « Installer » des outils absents.

Pour chaque binaire manquant, propose les méthodes connues (install.yaml, ou le
champ « install » d'un outil perso) :

    pipx / go / github / gem / git   lancées depuis l'interface comme un job, sans droits admin ;
    apt                              commande « sudo apt install » à copier, ou lancée depuis
                                     l'interface si le système sait demander l'autorisation
                                     lui-même (pkexec) : ChocoScan ne voit jamais le mot de passe.

Beaucoup de paquets n'existent que sur Kali, et un seul nom inconnu fait échouer tout un
« apt install » (« Unable to locate package »). apt_known() demande donc à la machine ce
qu'elle connaît : un paquet absent de ses dépôts n'est jamais mis dans une commande.

Sous Windows :
    winget               lancé depuis l'interface (Windows peut demander l'accord admin) ;
    pipx / go / github   pareil que sous Linux (binaire Windows de la release) ;
    apt                  devient « Kali dans WSL2 », où root n'a pas de mot de passe.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from chocoscan import filecache, winsupport
from chocoscan.installer import REPO_RE
from chocoscan.registry import Tool, bin_dir, extra_path, load_registry

SPEC_FILE = Path(__file__).with_name("install.yaml")
KINDS = ("winget", "pipx", "go", "github", "gem", "git", "apt", "web")
APT_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{1,60}$")
PIPX_RE = re.compile(r"^(git\+https://github\.com/[\w.-]+/[\w.-]+?(\.git)?(@[\w][\w.-]*)?|[A-Za-z0-9][A-Za-z0-9_.-]{0,60})$")
WINGET_RE = re.compile(r"^[A-Za-z0-9][\w.+-]{1,80}$")       # Insecure.Nmap
GO_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}(/[\w.~-]+)+@[\w.+-]+$")
GEM_RE = re.compile(r"^[A-Za-z0-9][\w.-]{0,60}$")
GIT_RE = re.compile(r"^https://(github|gitlab)\.com/[\w.-]+/[\w.-]+$")
WEB_RE = re.compile(r"^https://[\w.-]+(/[\w./#%-]*)?$")
# Paquets pipx qui s'installent sous Windows mais n'y fonctionnent pas (ou pas en .exe) : Kali seulement
KALI_ONLY_PIPX = {"sshuttle", "enum4linux-ng", "az"}
LABELS = {"winget": "Paquet Windows (winget)", "pipx": "Paquet Python (pipx)", "go": "Module Go (go install)",
          "github": "Binaire de la dernière release GitHub", "gem": "Paquet Ruby (gem)",
          "git": "Dépôt git, copié dans ton dossier personnel",
          "apt": "Paquet Debian / Kali (apt)", "web": "Page d'installation officielle"}
# Paquets apt qui fournissent les installateurs eux-mêmes
PREREQ = {"pipx": ["pipx"], "gem": ["ruby-dev", "build-essential", "libreadline-dev"], "git": ["git"], "go": ["golang-go"]}

# Première ligne : nombre de listes de paquets téléchargées (0 : « apt update » jamais fait)
APT_CHECK = 'ls /var/lib/apt/lists 2>/dev/null | grep -c _Packages; LC_ALL=C apt-cache policy "$@" 2>/dev/null'
APT_RUN = 'export DEBIAN_FRONTEND=noninteractive; apt-get update; exec apt-get install -y "$@"'
APT_TTL = 600
_apt: dict = {"at": time.monotonic(), "known": {}}
_apt_lock = threading.Lock()


def validate_spec(spec: dict) -> dict:
    if not isinstance(spec, dict) or set(spec) - set(KINDS):
        raise ValueError(f"install : méthodes possibles {', '.join(KINDS)}")
    checks = {"winget": WINGET_RE, "apt": APT_RE, "pipx": PIPX_RE, "go": GO_RE, "github": REPO_RE,
              "gem": GEM_RE, "git": GIT_RE, "web": WEB_RE}
    for kind, value in spec.items():
        if not isinstance(value, str) or not checks[kind].match(value):
            raise ValueError(f"install.{kind} invalide : {value!r}")
    return spec


# ── Ce que apt connaît sur cette machine ──────────────────────────────────────

def _apt_query(packages: list[str]) -> set[str] | None:
    """Les paquets installables d'après apt, ou None s'il ne peut pas répondre (pas d'apt, listes jamais téléchargées)."""
    argv = ["sh", "-c", APT_CHECK, "sh", *packages]
    if winsupport.WINDOWS:
        if not winsupport.distro_installed():
            return None
        argv = ["wsl.exe", "-d", winsupport.DISTRO, "--exec", *argv]
    elif shutil.which("apt-cache") is None:
        return None
    try:
        out = subprocess.run(argv, capture_output=True, timeout=30).stdout.decode("utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return None
    lists, _, policy = out.partition("\n")
    if not lists.strip().isdigit() or int(lists) == 0:
        return None
    found, name = set(), ""
    for line in policy.splitlines():
        if line and not line[0].isspace():
            name = line.rstrip(":")
        elif line.strip().startswith("Candidate:") and "(none)" not in line:
            found.add(name)
    return found


def apt_known(packages) -> dict[str, bool | None]:
    """Paquet -> connu d'apt ? (None : impossible à dire). Gardé 10 minutes."""
    packages = [p for p in dict.fromkeys(packages) if p and APT_RE.match(p)]
    with _apt_lock:
        if time.monotonic() - _apt["at"] > APT_TTL:
            _apt.update(at=time.monotonic(), known={})
        known = _apt["known"]
        todo = [p for p in packages if p not in known]
        if todo:
            res = _apt_query(todo)
            known.update({p: None if res is None else p in res for p in todo})
        return {p: known[p] for p in packages}


def prefetch() -> None:
    """Au lancement, dans un thread : apt met une à trois secondes à répondre, et la page attendait sa réponse."""
    specs = load_specs()
    wanted = {spec_for(t, specs).get("apt", "") for t in load_registry().tools.values()}
    apt_known(sorted(wanted.union(*PREREQ.values())))


def forget() -> None:
    """Après une installation ou un « apt update » : on redemande à apt."""
    with _apt_lock:
        _apt.update(at=time.monotonic(), known={})


def apt_argv(packages: list[str]) -> list[str]:
    """
    Commande qui installe des paquets depuis l'interface, ou [] si c'est à faire dans un terminal.

    Jamais sudo : son mot de passe devrait passer par ChocoScan. pkexec ouvre la fenêtre
    d'autorisation du bureau, comme winget sous Windows.
    """
    run = ["sh", "-c", APT_RUN, "sh", *packages]
    if winsupport.WINDOWS:
        return ["wsl.exe", "-d", winsupport.DISTRO, "-u", "root", "--exec", *run] if winsupport.distro_installed() else []
    if shutil.which("apt-get") is None:
        return []
    if os.geteuid() == 0:
        return run
    desktop = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    return ["pkexec", *run] if desktop and shutil.which("pkexec") else []


def apt_command(packages: list[str]) -> str:
    """Commande à coller dans un terminal. Avec « update » : des listes périmées suffisent à ne rien trouver."""
    if winsupport.WINDOWS:
        return winsupport.apt_command(packages)
    return f"sudo apt update && sudo apt install -y {shlex.join(packages)}"


def load_specs(path: Path = SPEC_FILE) -> dict[str, dict]:
    def read():
        data = filecache.parse_yaml(path.read_text(encoding="utf-8")) or {}
        return {binary: validate_spec(spec) for binary, spec in data.items()}
    return dict(filecache.cached(("install", str(path)), [path], read))


def spec_for(tool: Tool, specs: dict[str, dict] | None = None) -> dict:
    if getattr(tool, "install", None):
        return tool.install
    return (specs if specs is not None else load_specs()).get(tool.needs, {})


def methods_for(tool: Tool, specs: dict[str, dict] | None = None) -> list[dict]:
    """
    Méthodes d'installation du binaire de l'outil, de la plus pratique à la moins pratique.

    `available` : la méthode peut marcher ici ; sinon `reason` dit pourquoi, et `missing` nomme ce qui manque.
    `run` : un clic suffit, ChocoScan peut la lancer lui-même.
    """
    if not tool.needs:
        return []
    spec = spec_for(tool, specs)
    out = []
    win = winsupport.WINDOWS
    for kind in KINDS:
        value = spec.get(kind)
        if not value or (kind == "winget" and not win) or (win and kind in ("gem", "git")):
            continue
        if win and kind == "pipx" and (tool.needs in KALI_ONLY_PIPX or tool.needs.startswith("impacket-")):
            continue
        if kind == "apt":
            out.append(apt_method(value))
            continue
        if kind == "winget":
            argv, need = ["winget", "install", "-e", "--id", value,
                          "--accept-source-agreements", "--accept-package-agreements"], "winget"
        elif kind == "pipx":
            argv, need = ["pipx", "install", value], "pipx"
        elif kind == "go":
            argv, need = ["go", "install", value], "go"
        elif kind == "gem":
            argv, need = ["gem", "install", "--user-install", "--no-document", "--bindir", str(bin_dir()), value], "gem"
        elif kind == "git":
            argv, need = [sys.executable, "-m", "chocoscan.installer", "git", value, tool.needs], "git"
        elif kind == "github":
            argv, need = [sys.executable, "-m", "chocoscan.installer", "latest", value, tool.needs], ""
        else:
            argv, need = [], ""
        available = not need or shutil.which(need, path=extra_path()) is not None
        out.append({"kind": kind, "label": LABELS[kind], "package": value, "argv": argv,
                    "command": shlex.join(argv), "sudo": False, "available": available,
                    "run": available and bool(argv), "missing": "" if available else need,
                    "reason": "" if available else f"{need} n'est pas installé"})
    return out


def apt_method(package: str) -> dict:
    """Paquet apt de la machine ; sous Windows, celui de Kali (WSL2), à coller dans PowerShell."""
    missing = reason = ""
    if winsupport.WINDOWS:
        if not winsupport.distro_installed():
            missing = f"Kali (WSL2) : {winsupport.INSTALL_CMD}"
            reason = f"Kali n'est pas installé dans WSL2 (dans PowerShell : {winsupport.INSTALL_CMD})"
    elif shutil.which("apt-get") is None:
        missing = "apt-get"
        reason = "apt-get n'est pas installé"
    if not missing and apt_known([package])[package] is False:
        reason = f"« {package} » n'existe pas dans les dépôts de ta distribution (souvent un paquet propre à Kali)"
    argv = [] if reason else apt_argv([package])
    return {"kind": "apt", "label": "Kali Linux dans WSL2 (apt)" if winsupport.WINDOWS else LABELS["apt"],
            "package": package, "argv": argv, "command": apt_command([package]), "sudo": True,
            "available": not reason, "run": bool(argv), "missing": missing, "reason": reason}


def apt_batch(packages) -> dict | None:
    """Plusieurs paquets en une commande, sans ceux que apt ne connaît pas (`skipped`). None s'il ne reste rien."""
    known = apt_known(packages)
    keep = sorted(p for p, k in known.items() if k is not False)
    if not keep:
        return None
    argv = apt_argv(keep)
    return {"packages": keep, "skipped": sorted(p for p, k in known.items() if k is False),
            "command": apt_command(keep), "argv": argv, "run": bool(argv)}


def missing_batch(tools, specs: dict[str, dict] | None = None) -> dict | None:
    """Tous les paquets apt des outils absents, plus pipx s'il manque alors qu'un de ces outils en a besoin."""
    specs = specs if specs is not None else load_specs()
    wanted = [spec_for(t, specs) for t in tools if t.needs and not t.installed]
    packages = {s["apt"] for s in wanted if s.get("apt")}
    if not winsupport.WINDOWS and any(s.get("pipx") for s in wanted) and not shutil.which("pipx", path=extra_path()):
        packages.add("pipx")
    return apt_batch(packages)


def prereq_batches(tools, specs: dict[str, dict] | None = None, methods: list[dict] | None = None) -> dict[str, dict]:
    """Installateurs absents (pipx, gem…) dont un outil absent a besoin -> comment les installer.
    `methods` : les méthodes de ces outils, si elles sont déjà calculées."""
    if winsupport.WINDOWS:
        return {}
    if methods is None:
        methods = [m for t in tools if not t.installed for m in methods_for(t, specs)]
    out = {}
    for kind in {m["missing"] for m in methods} & set(PREREQ):
        batch = apt_batch(PREREQ[kind])
        if batch:
            out[kind] = batch
    return out
