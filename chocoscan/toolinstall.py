"""
Bouton « Installer » des outils absents.

Pour chaque binaire manquant, propose les méthodes connues (install.yaml, ou le
champ « install » d'un outil perso) :

    pipx / go / github   lancées depuis l'interface comme un job, sans sudo ;
    apt                  commande « sudo apt install » affichée, à coller dans
                         ton terminal (ChocoScan ne lance jamais sudo).

Sous Windows :
    winget               lancé depuis l'interface (Windows peut demander l'accord admin) ;
    pipx / go / github   pareil que sous Linux (binaire Windows de la release) ;
    apt                  devient « Kali dans WSL2 » : commande à coller dans PowerShell.
"""

from __future__ import annotations

import re
import shlex
import shutil
import sys
from pathlib import Path

from chocoscan import filecache, winsupport
from chocoscan.installer import REPO_RE
from chocoscan.registry import Tool, extra_path

SPEC_FILE = Path(__file__).with_name("install.yaml")
KINDS = ("winget", "pipx", "go", "github", "apt")
APT_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{1,60}$")
PIPX_RE = re.compile(r"^(git\+https://github\.com/[\w.-]+/[\w.-]+?(\.git)?|[A-Za-z0-9][A-Za-z0-9_.-]{0,60})$")
WINGET_RE = re.compile(r"^[A-Za-z0-9][\w.+-]{1,80}$")       # Insecure.Nmap
GO_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}(/[\w.~-]+)+@[\w.+-]+$")
# Paquet pipx qui s'installe sous Windows mais n'y fonctionne pas : Kali seulement
KALI_ONLY_PIPX = {"sshuttle"}
LABELS = {"winget": "Paquet Windows (winget)", "pipx": "Paquet Python (pipx)", "go": "Module Go (go install)",
          "github": "Binaire de la dernière release GitHub", "apt": "Paquet Debian / Kali (apt)"}


def validate_spec(spec: dict) -> dict:
    if not isinstance(spec, dict) or set(spec) - set(KINDS):
        raise ValueError(f"install : méthodes possibles {', '.join(KINDS)}")
    checks = {"winget": WINGET_RE, "apt": APT_RE, "pipx": PIPX_RE, "go": GO_RE, "github": REPO_RE}
    for kind, value in spec.items():
        if not isinstance(value, str) or not checks[kind].match(value):
            raise ValueError(f"install.{kind} invalide : {value!r}")
    return spec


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
    """Méthodes d'installation du binaire de l'outil, de la plus pratique à la moins pratique."""
    if not tool.needs:
        return []
    spec = spec_for(tool, specs)
    out = []
    win = winsupport.WINDOWS
    for kind in KINDS:
        value = spec.get(kind)
        if not value or (kind == "winget" and not win) or (win and kind == "pipx" and tool.needs in KALI_ONLY_PIPX):
            continue
        if kind == "apt" and win:
            out.append(kali_method(value))
            continue
        if kind == "winget":
            argv, need = ["winget", "install", "-e", "--id", value,
                          "--accept-source-agreements", "--accept-package-agreements"], "winget"
        elif kind == "pipx":
            argv, need = ["pipx", "install", value], "pipx"
        elif kind == "go":
            argv, need = ["go", "install", value], "go"
        elif kind == "github":
            argv, need = [sys.executable, "-m", "chocoscan.installer", "latest", value, tool.needs], ""
        else:
            argv, need = ["sudo", "apt", "install", "-y", value], "apt-get"
        available = not need or shutil.which(need, path=extra_path()) is not None
        out.append({"kind": kind, "label": LABELS[kind], "package": value, "argv": argv,
                    "command": shlex.join(argv), "sudo": kind == "apt", "available": available,
                    "missing": "" if available else need})
    return out


def kali_method(package: str) -> dict:
    """Windows : paquet apt installé dans Kali (WSL2), commande à coller dans PowerShell."""
    ready = winsupport.distro_installed()
    return {"kind": "apt", "label": "Kali Linux dans WSL2 (apt)", "package": package, "argv": [],
            "command": winsupport.apt_command([package]), "sudo": True, "available": ready,
            "missing": "" if ready else f"Kali (WSL2) : {winsupport.INSTALL_CMD}"}
