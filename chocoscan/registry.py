"""Chargement du registre d'outils (tools.yaml) et construction des commandes."""

from __future__ import annotations

import os
import re
import shlex
import shutil
from dataclasses import dataclass, field
from pathlib import Path

import yaml

TOOLS_FILE = Path(__file__).with_name("tools.yaml")
PLACEHOLDER = re.compile(r"\{(\w+)\}")

# Variables fournies par ChocoScan lui-même, jamais saisies par l'utilisateur.
AUTO_VARS = {"out"}


@dataclass
class Tool:
    id: str
    name: str
    phase: str
    cmd: str
    needs: str = ""
    help: str = ""
    parser: str | None = None
    root: bool = False
    variables: list[str] = field(default_factory=list)

    @property
    def installed(self) -> bool:
        return not self.needs or shutil.which(self.needs) is not None

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name, "phase": self.phase, "cmd": self.cmd,
            "needs": self.needs, "help": self.help, "parser": self.parser,
            "root": self.root, "installed": self.installed,
            "variables": [v for v in self.variables if v not in AUTO_VARS],
        }


@dataclass
class Registry:
    tools: dict[str, Tool]
    phases: dict[str, str]
    defaults: dict[str, str]

    def get(self, tool_id: str) -> Tool:
        if tool_id not in self.tools:
            raise KeyError(f"Outil inconnu : {tool_id}")
        return self.tools[tool_id]

    def to_dict(self) -> dict:
        return {
            "phases": self.phases,
            "defaults": self.defaults,
            "tools": [t.to_dict() for t in self.tools.values()],
        }


def load_registry(path: Path = TOOLS_FILE) -> Registry:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    phases = data.get("phases", {})
    tools: dict[str, Tool] = {}
    for raw in data.get("tools", []):
        tool = Tool(**raw)
        if tool.id in tools:
            raise ValueError(f"Outil en double dans tools.yaml : {tool.id}")
        if tool.phase not in phases:
            raise ValueError(f"{tool.id} : phase inconnue '{tool.phase}'")
        tool.variables = list(dict.fromkeys(PLACEHOLDER.findall(tool.cmd)))
        tools[tool.id] = tool
    defaults = {k: str(v) for k, v in (data.get("defaults") or {}).items()}
    return Registry(tools=tools, phases=phases, defaults=defaults)


def build_argv(tool: Tool, values: dict[str, str]) -> list[str]:
    """
    Découpe la commande comme un shell PUIS remplace les variables dans chaque
    argument. Une valeur ne peut donc jamais créer d'argument supplémentaire,
    ni de `;`, `|` ou `$( )` interprétés : pas de shell, pas d'injection.
    """
    missing = [v for v in tool.variables if v not in values]
    if missing:
        raise ValueError(f"Variables manquantes : {', '.join(missing)}")

    def fill(token: str) -> str:
        def sub(m: re.Match) -> str:
            val = str(values[m.group(1)])
            return os.path.expanduser(val) if val.startswith("~") else val
        return PLACEHOLDER.sub(sub, token)

    return [fill(tok) for tok in shlex.split(tool.cmd)]
