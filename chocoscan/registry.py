"""
Registre d'outils.

- Outils fournis : chocoscan/tools.yaml
- Tes outils perso : ~/.chocoscan/tools.d/*.yaml (un fichier par outil, ou une
  liste sous `tools:`). Ils survivent aux mises à jour et un outil perso qui
  reprend l'id d'un outil fourni le remplace.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from chocoscan.workspace import home_dir

TOOLS_FILE = Path(__file__).with_name("tools.yaml")
PLACEHOLDER = re.compile(r"\{(\w+)\}")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,48}$")
BIN_RE = re.compile(r"^[A-Za-z0-9_.+-]{1,64}$")
FIELDS = {"id", "name", "phase", "cmd", "needs", "help", "parser", "root", "highlight"}
PARSERS = {None, "nmap", "ffuf", "searchsploit"}

# Variables fournies par ChocoScan lui-même, jamais saisies par l'utilisateur.
AUTO_VARS = {"out"}


def user_tools_dir() -> Path:
    return home_dir() / "tools.d"


def bin_dir() -> Path:
    return home_dir() / "bin"


def extra_path() -> str:
    """PATH enrichi des dossiers où atterrissent les outils installés."""
    home = Path.home()
    dirs = [bin_dir(), home / ".local" / "bin", home / "go" / "bin", home / ".cargo" / "bin"]
    return os.pathsep.join([*map(str, dirs), os.environ.get("PATH", "")])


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
    custom: bool = False
    highlight: list[str] = field(default_factory=list)   # regex des lignes importantes
    variables: list[str] = field(default_factory=list)

    @property
    def installed(self) -> bool:
        return not self.needs or shutil.which(self.needs, path=extra_path()) is not None

    def definition(self) -> dict:
        d = {"id": self.id, "name": self.name, "phase": self.phase, "needs": self.needs,
             "cmd": self.cmd, "help": self.help}
        if self.parser:
            d["parser"] = self.parser
        if self.root:
            d["root"] = True
        if self.highlight:
            d["highlight"] = self.highlight
        return d

    def to_dict(self) -> dict:
        return {**self.definition(), "parser": self.parser, "root": self.root,
                "custom": self.custom, "installed": self.installed,
                "variables": [v for v in self.variables if v not in AUTO_VARS]}


@dataclass
class Registry:
    tools: dict[str, Tool]
    phases: dict[str, str]
    defaults: dict[str, str]
    playbooks: dict = field(default_factory=dict)

    def get(self, tool_id: str) -> Tool:
        if tool_id not in self.tools:
            raise KeyError(f"Outil inconnu : {tool_id}")
        return self.tools[tool_id]

    def to_dict(self) -> dict:
        return {
            "phases": self.phases,
            "defaults": self.defaults,
            "tools": [t.to_dict() for t in self.tools.values()],
            "playbooks": [pb.to_dict(self.tools) for pb in self.playbooks.values()],
        }


def validate_tool(raw: dict, phases: dict[str, str], custom: bool = False) -> Tool:
    """Vérifie une définition d'outil (fournie ou importée) et renvoie un Tool."""
    if not isinstance(raw, dict):
        raise ValueError("Une définition d'outil doit être un objet YAML")
    unknown = set(raw) - FIELDS
    if unknown:
        raise ValueError(f"Champs inconnus : {', '.join(sorted(unknown))}")
    raw = {k: v for k, v in raw.items() if v is not None}
    for key in ("id", "name", "phase", "cmd"):
        if not str(raw.get(key, "")).strip():
            raise ValueError(f"Champ obligatoire manquant : {key}")
    tool = Tool(
        id=str(raw["id"]).strip(), name=str(raw["name"]).strip(), phase=str(raw["phase"]),
        cmd=str(raw["cmd"]).strip(), needs=str(raw.get("needs", "")).strip(),
        help=str(raw.get("help", "")).strip(), parser=raw.get("parser") or None,
        root=bool(raw.get("root", False)), custom=custom,
        highlight=raw.get("highlight") or [],
    )
    if isinstance(tool.highlight, str):
        tool.highlight = [tool.highlight]
    if not isinstance(tool.highlight, list) or len(tool.highlight) > 20:
        raise ValueError("highlight doit être une liste de regex (20 max)")
    for pat in tool.highlight:
        try:
            re.compile(str(pat))
        except re.error as e:
            raise ValueError(f"Regex highlight invalide « {pat} » : {e}")
    tool.highlight = [str(x) for x in tool.highlight]
    if not ID_RE.match(tool.id):
        raise ValueError("id invalide : minuscules, chiffres, . _ - (ex : wpscan-enum)")
    if tool.phase not in phases:
        raise ValueError(f"Phase inconnue '{tool.phase}' (choix : {', '.join(phases)})")
    if tool.needs and not BIN_RE.match(tool.needs):
        raise ValueError("Le binaire requis doit être un simple nom (ex : nuclei)")
    if tool.parser not in PARSERS:
        raise ValueError(f"Parseur inconnu : {tool.parser}")
    try:
        argv = shlex.split(tool.cmd)
    except ValueError as e:
        raise ValueError(f"Commande invalide : {e}")
    if not argv or PLACEHOLDER.search(argv[0]):
        raise ValueError("La commande doit commencer par le nom d'un programme")
    tool.variables = list(dict.fromkeys(PLACEHOLDER.findall(tool.cmd)))
    return tool


def parse_definitions(text: str) -> list[dict]:
    """Accepte un outil seul, une liste d'outils, ou un document `tools: [...]`."""
    data = yaml.safe_load(text)
    if isinstance(data, dict) and "tools" in data:
        data = data["tools"]
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not data:
        raise ValueError("Aucune définition d'outil trouvée")
    return data


def load_registry(path: Path = TOOLS_FILE, user_dir: Path | None = None) -> Registry:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    phases = data.get("phases", {})
    tools: dict[str, Tool] = {}
    for raw in data.get("tools", []):
        tool = validate_tool(raw, phases)
        if tool.id in tools:
            raise ValueError(f"Outil en double dans tools.yaml : {tool.id}")
        tools[tool.id] = tool

    raw_playbooks = [(pb, False) for pb in data.get("playbooks", [])]
    udir = user_dir or user_tools_dir()
    if udir.exists():
        for f in sorted(udir.glob("*.yaml")):
            try:
                doc = yaml.safe_load(f.read_text(encoding="utf-8"))
                if isinstance(doc, dict) and "playbooks" in doc:
                    raw_playbooks += [(pb, True) for pb in doc.pop("playbooks") or []]
                    if not doc:
                        continue
                for raw in parse_definitions(yaml.safe_dump(doc)):
                    tool = validate_tool(raw, phases, custom=True)
                    tools[tool.id] = tool          # un outil perso peut remplacer un outil fourni
            except (ValueError, yaml.YAMLError) as e:
                print(f"[chocoscan] {f.name} ignoré : {e}")

    from chocoscan.playbooks import validate_playbook
    playbooks = {}
    for raw, custom in raw_playbooks:
        try:
            pb = validate_playbook(raw, phases, tools, custom=custom)
            playbooks[pb.id] = pb
        except ValueError as e:
            if not custom:
                raise ValueError(f"Playbook {raw.get('id', '?')} : {e}")
            print(f"[chocoscan] playbook {raw.get('id', '?')} ignoré : {e}")

    defaults = {k: str(v) for k, v in (data.get("defaults") or {}).items()}
    return Registry(tools=tools, phases=phases, defaults=defaults, playbooks=playbooks)


def save_user_tool(tool: Tool, user_dir: Path | None = None) -> Path:
    udir = user_dir or user_tools_dir()
    udir.mkdir(parents=True, exist_ok=True)
    path = udir / f"{tool.id}.yaml"
    path.write_text(yaml.safe_dump(tool.definition(), allow_unicode=True, sort_keys=False),
                    encoding="utf-8")
    return path


def delete_user_tool(tool_id: str, user_dir: Path | None = None) -> None:
    if not ID_RE.match(tool_id):
        raise KeyError(tool_id)
    path = (user_dir or user_tools_dir()) / f"{tool_id}.yaml"
    if not path.exists():
        raise KeyError(f"{tool_id} n'est pas un outil perso")
    path.unlink()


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
