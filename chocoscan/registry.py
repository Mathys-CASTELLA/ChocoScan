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
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from chocoscan import filecache, ratelimit, winsupport
from chocoscan.cloud import ACCESS    # badges 🌐 / 🔑 de l'onglet Cloud
from chocoscan.workspace import home_dir

TOOLS_FILE = Path(__file__).with_name("tools.yaml")
PLACEHOLDER = re.compile(r"\{(\w+)\}")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,48}$")
BIN_RE = re.compile(r"^[A-Za-z0-9_.+-]{1,64}$")
FIELDS = {"id", "name", "phase", "cmd", "needs", "help", "parser", "root", "highlight",
          "options", "modes", "noisy", "install", "header_flag", "hardware", "access", "nobounty", "pty", "rate"}
# Matériel conseillé, affiché en badge sur la carte de l'outil
HARDWARE = {
    "monitor": "📡 Carte Wi-Fi mode moniteur",
    "injection": "📡 Carte Wi-Fi avec injection",
    "laptop": "💻 PC portable recommandé",
    "gpu": "🎮 GPU recommandé",
    "none": "✅ Sans matériel spécial",
}
# CTF : rapide et bruyant ; réel : lent et discret ; bug bounty : lent, scope strict,
# en-tête imposé par le programme. Un outil sans réglage « bounty » prend celui du mode réel.
MODES = ("ctf", "reel", "bounty")
MODE_FALLBACK = {"bounty": "reel"}
MODE_LABEL = {"ctf": "CTF", "reel": "réel", "bounty": "bug bounty"}
SPECIAL = {"options", "mode", "header"}   # remplacés par plusieurs arguments (ou aucun)
FLAG_RE = re.compile(r"^-{1,2}[A-Za-z][A-Za-z-]{0,30}$")
KUBE_ANONYMOUS = "--username=anonyme"
NTLM_RE = re.compile(r"(?:(?:[0-9a-fA-F]{32})?:)?([0-9a-fA-F]{32})")
OPT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,24}$")
PARSERS = {None, "nmap", "ffuf", "searchsploit", "hashes", "secretsdump", "hashcat", "users",
           "subdomains", "httpx", "urls", "nuclei", "arjun", "takeover", "captures", "jsscan",
           "abcompare", "leadcheck", "webprobe", "airodump", "hcxcapture", "wpahash", "wifikey",
           "cloudrecon", "cloudenum", "cloudident", "prowler", "harvester", "osintmail", "holehe", "trufflehog",
           "osintip", "osintmeta", "crosslinked", "whatweb", "webver", "badsecrets",
           "gobuster", "feroxbuster", "nikto", "dalfox", "filecrack", "johncrack", "firefoxcrack", "responder", "wpscan", "dns", "gpp",
           "hydra", "defaultcreds", "bloodhound", "writable", "certipy", "certipy-auth", "delegation", "snmp", "showmount", "mongo",
           "rsync", "ssrf", "docker", "kubelet", "k8s", "etcd", "registry", "logins", "upload", "graphql", "pistes"}

# Variables fournies par ChocoScan lui-même, jamais saisies par l'utilisateur.
AUTO_VARS = {"out", "out_dir", "out_name", "subdomains_file", "urls_file", "ws_dir",
             "defaultcreds_ssh", "defaultcreds_ftp", "defaultcreds_mysql", "defaultcreds_postgres",
             "defaultcreds_mssql", "defaultcreds_vnc", "defaultcreds_redis"}
# Champs sans lesquels la commande n'a pas de sens. Les autres peuvent rester vides : session anonyme, tous les partages…
REQUIRED = {"target", "url", "form_url", "field", "module", "query", "net_iface", "wordlist_dirs", "wordlist_vhosts", "wordlist_users", "wordlist_passwords",
            "hash", "hash_mode", "hashfile", "jwt", "ssh_key", "loot_file", "sam_file", "system_file", "shadow_file",
            "systeminfo_file", "peas_file", "war_path", "capture", "ca_name", "template", "pfx_file", "ad_group", "ad_member"}


def quiet(mode: str) -> bool:
    """Modes où les outils bruyants demandent confirmation et sont sautés par les playbooks."""
    return mode in ("reel", "bounty")


# Même outil, autre nom selon la distribution (Kali : httpx-toolkit, getallurls)
BINARY_ALIASES = {"httpx": ("httpx", "httpx-toolkit"), "gau": ("gau", "getallurls"),
                  "bloodyAD": ("bloodyAD", "bloodyad"),    # Kali : paquet bloodyad
                  "xfreerdp3": ("xfreerdp3", "xfreerdp")}  # FreeRDP 2.x plus ancien : binaire encore nommé xfreerdp
# Kali nomme les scripts d'impacket « impacket-GetNPUsers » ; pipx garde leur nom d'origine, GetNPUsers.py.
# De même, certipy-ad est le nom du paquet Kali de « certipy ».
BINARY_ALIASES |= {f"impacket-{s}": (f"impacket-{s}", f"{s}.py") for s in (
    "GetNPUsers", "GetUserSPNs", "secretsdump", "findDelegation", "ntlmrelayx", "mssqlclient",
    "getTGT", "psexec", "wmiexec", "smbexec", "smbserver")}
BINARY_ALIASES["certipy-ad"] = ("certipy-ad", "certipy")
# Windows : nmap fournit ncat, pas nc
if winsupport.WINDOWS:
    BINARY_ALIASES = {**BINARY_ALIASES, "nc": ("nc", "ncat")}
# Windows : on ne lance que des .exe (un .bat / .cmd repasse les arguments à cmd.exe,
# qui interprète & | > : une valeur pourrait y glisser une autre commande)
WIN_EXT = (".exe", ".com")
# Windows : où mettre les listes de mots quand l'outil tourne en natif (Kali garde les siennes)
WIN_PATHS = {"/usr/share/seclists": "~/tools/SecLists", "/usr/share/wordlists": "~/tools/wordlists"}
# hashcat 7 a renommé best64.rule en best66.rule : avec l'ancien nom, il s'arrête sans rien casser
HASHCAT_RULES = Path("/usr/share/hashcat/rules")
# Homonymes à ignorer : /usr/bin/httpx de Kali est le client HTTP Python (python3-httpx),
# pas le httpx de ProjectDiscovery.
PYTHON_IMPOSTORS = {"httpx"}


def _is_python_script(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(128)
    except OSError:
        return False
    return head.startswith(b"#!") and b"python" in head.split(b"\n", 1)[0]


_listed: dict[str, tuple[int, frozenset[str]]] = {}


def _maybe_in(directory: str, name: str) -> bool:
    """Faux si ce dossier du PATH n'a sûrement pas ce fichier. /api/tools pose la question près de 13 000 fois : on
    garde la liste du dossier tant que sa date ne bouge pas (elle change dès qu'un fichier y entre ou en sort)."""
    try:
        date = os.stat(directory).st_mtime_ns
        known = _listed.get(directory)
        if known is None or known[0] != date:
            known = date, frozenset(x.lower() for x in os.listdir(directory))
            if time.time_ns() - date > filecache.FRESH_NS:
                _listed[directory] = known
    except FileNotFoundError:
        return False
    except OSError:                    # dossier traversable mais pas lisible : au système de répondre
        return True
    return name.lower() in known[1]


def resolve_binary(name: str) -> str | None:
    """
    Chemin du binaire à lancer pour « needs », ou None s'il manque.
    Suit les alias (httpx-toolkit…) et saute les homonymes Python (client httpx).
    """
    if not name:
        return None
    if winsupport.WINDOWS and name in ("python3", "python"):
        return sys.executable          # pas l'alias du Microsoft Store (python3.exe qui ouvre le Store)
    dirs = extra_path().split(os.pathsep)
    for candidate in BINARY_ALIASES.get(name, (name,)):
        for d in dirs:
            path = shutil.which(candidate, path=d) if d and (winsupport.WINDOWS or _maybe_in(d, candidate)) else None
            if path and winsupport.WINDOWS and not path.lower().endswith(WIN_EXT):
                continue
            if path and not (name in PYTHON_IMPOSTORS and candidate == name and _is_python_script(path)):
                return path
    return None


def user_tools_dir() -> Path:
    return home_dir() / "tools.d"


def bin_dir() -> Path:
    return home_dir() / "bin"


def extra_path() -> str:
    """PATH enrichi des dossiers où atterrissent les outils installés."""
    home = os.path.expanduser("~")
    dirs = [str(bin_dir()), *(os.path.join(home, *d) for d in ((".local", "bin"), ("go", "bin"), (".cargo", "bin")))]
    return os.pathsep.join([*dirs, os.environ.get("PATH", "")])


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
    options: list[dict] = field(default_factory=list)    # cases à cocher : id, label, args, default, group
    modes: dict[str, str] = field(default_factory=dict)  # ctf / reel -> arguments de vitesse
    noisy: bool = False                                  # bruyant même en mode réel
    install: dict[str, str] = field(default_factory=dict)  # apt / pipx / go / github (voir install.yaml)
    header_flag: str = "-H"                              # option qui reçoit l'en-tête imposé ({header})
    hardware: list[str] = field(default_factory=list)    # matériel conseillé (clés de HARDWARE)
    access: str = ""                                     # onglet Cloud : identifiants nécessaires (clés de ACCESS)
    nobounty: bool = False                               # masqué et refusé en mode bug bounty
    pty: bool = False                                    # terminal interactif (PTY POSIX)
    rate: str = ""                                       # débit max : "free" / "none" (voir ratelimit.py)
    variables: list[str] = field(default_factory=list)

    @property
    def installed(self) -> bool:
        return not self.needs or resolve_binary(self.needs) is not None or self.via_wsl

    @property
    def via_wsl(self) -> bool:
        """Windows : binaire absent en natif mais présent dans Kali (WSL2)."""
        return (winsupport.WINDOWS and bool(self.needs) and resolve_binary(self.needs) is None
                and winsupport.has(self.needs))

    def definition(self) -> dict:
        d = {"id": self.id, "name": self.name, "phase": self.phase, "needs": self.needs,
             "cmd": self.cmd, "help": self.help}
        if self.parser:
            d["parser"] = self.parser
        if self.root:
            d["root"] = True
        if self.highlight:
            d["highlight"] = self.highlight
        if self.options:
            d["options"] = self.options
        if self.modes:
            d["modes"] = self.modes
        if self.noisy:
            d["noisy"] = True
        if self.install:
            d["install"] = self.install
        if self.header_flag != "-H":
            d["header_flag"] = self.header_flag
        if self.hardware:
            d["hardware"] = self.hardware
        if self.access:
            d["access"] = self.access
        if self.nobounty:
            d["nobounty"] = True
        if self.pty:
            d["pty"] = True
        if self.rate:
            d["rate"] = self.rate
        return d

    def to_dict(self) -> dict:
        return {**self.definition(), "parser": self.parser, "root": self.root,
                "custom": self.custom, "installed": self.installed, "via_wsl": self.via_wsl,
                "options": self.options, "modes": self.modes, "noisy": self.noisy,
                "hardware": [{"id": h, "label": HARDWARE[h]} for h in self.hardware],
                "access": {"id": self.access, "label": ACCESS[self.access]} if self.access else None,
                "nobounty": self.nobounty, "pty": self.pty,
                "variables": [v for v in self.variables if v not in AUTO_VARS | SPECIAL]}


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
    hw = raw.get("hardware") or []
    hw = [hw] if isinstance(hw, str) else hw
    if not isinstance(hw, list) or any(h not in HARDWARE for h in hw):
        raise ValueError(f"hardware : liste parmi {', '.join(HARDWARE)}")
    tool.hardware = list(dict.fromkeys(hw))
    access = raw.get("access") or ""
    if access and access not in ACCESS:
        raise ValueError(f"access : un parmi {', '.join(ACCESS)}")
    tool.access = access
    tool.nobounty = bool(raw.get("nobounty", False))
    tool.pty = bool(raw.get("pty", False))
    tool.rate = str(raw.get("rate") or "")
    if tool.rate and tool.rate not in ratelimit.RATE_KINDS:
        raise ValueError(f"rate : un parmi {', '.join(ratelimit.RATE_KINDS)}")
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
    for name in SPECIAL:
        if f"{{{name}}}" in tool.cmd and f"{{{name}}}" not in argv:
            raise ValueError(f"{{{name}}} doit être un argument à part entière (entouré d'espaces)")
    tool.options = _validate_options(raw.get("options") or [])
    tool.modes = _validate_modes(raw.get("modes") or {})
    tool.noisy = bool(raw.get("noisy", False))
    if raw.get("install"):
        from chocoscan.toolinstall import validate_spec
        tool.install = dict(validate_spec(raw["install"]))
    tool.header_flag = str(raw.get("header_flag", "-H")).strip()
    if not FLAG_RE.match(tool.header_flag):
        raise ValueError("header_flag doit être une option (ex : -H, --header)")
    if tool.options and "{options}" not in argv:
        raise ValueError("Des options sont définies : place {options} dans la commande")
    if tool.modes and "{mode}" not in argv:
        raise ValueError("Des modes sont définis : place {mode} dans la commande")
    tool.variables = list(dict.fromkeys(PLACEHOLDER.findall(tool.cmd)))
    return tool


def _fixed_args(text, what: str) -> str:
    """Arguments fixes d'une option ou d'un mode : découpables, sans variable."""
    text = str(text or "").strip()
    try:
        shlex.split(text)
    except ValueError as e:
        raise ValueError(f"{what} : {e}")
    if PLACEHOLDER.search(text):
        raise ValueError(f"{what} : pas de {{variable}} dans les arguments d'une option")
    return text


def _validate_options(raw) -> list[dict]:
    if not isinstance(raw, list) or len(raw) > 20:
        raise ValueError("options doit être une liste (20 max)")
    out, seen = [], set()
    for o in raw:
        if not isinstance(o, dict) or not OPT_ID_RE.match(str(o.get("id", ""))):
            raise ValueError("Chaque option a besoin d'un id (minuscules, chiffres, - _)")
        if o["id"] in seen:
            raise ValueError(f"Option en double : {o['id']}")
        seen.add(o["id"])
        extra = set(o) - {"id", "label", "args", "default", "group", "root"}
        if extra:
            raise ValueError(f"Option {o['id']} : champs inconnus {', '.join(sorted(extra))}")
        opt = {"id": o["id"], "label": str(o.get("label") or o["id"]),
               "args": _fixed_args(o.get("args"), f"option {o['id']}"),
               "default": bool(o.get("default", False))}
        if o.get("group"):
            opt["group"] = str(o["group"])
        if o.get("root"):
            opt["root"] = True
        out.append(opt)
    for g in {o["group"] for o in out if "group" in o}:
        if sum(o["default"] for o in out if o.get("group") == g) > 1:
            raise ValueError(f"Groupe {g} : une seule option cochée par défaut")
    return out


def _validate_modes(raw) -> dict[str, str]:
    if not isinstance(raw, dict) or set(raw) - set(MODES):
        raise ValueError(f"modes : clés possibles {', '.join(MODES)}")
    return {k: _fixed_args(v, f"mode {k}") for k, v in raw.items()}


def parse_definitions(text: str) -> list[dict]:
    """Accepte un outil seul, une liste d'outils, ou un document `tools: [...]`."""
    data = filecache.parse_yaml(text)
    if isinstance(data, dict) and "tools" in data:
        data = data["tools"]
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not data:
        raise ValueError("Aucune définition d'outil trouvée")
    return data


def load_registry(path: Path = TOOLS_FILE, user_dir: Path | None = None) -> Registry:
    """Outils et playbooks, fournis et perso. Relus seulement si un des fichiers YAML a changé."""
    udir = user_dir or user_tools_dir()
    files = sorted(udir.glob("*.yaml")) if udir.exists() else []
    reg = filecache.cached(("registry", str(path), str(udir)), [Path(path), *files], lambda: _read_registry(path, files))
    # Dictionnaires copiés : ajouter ou retirer une entrée ne touche jamais le cache
    return Registry(tools=dict(reg.tools), phases=dict(reg.phases), defaults=dict(reg.defaults),
                    playbooks=dict(reg.playbooks))


def _read_registry(path: Path, user_files: list[Path]) -> Registry:
    data = filecache.parse_yaml(Path(path).read_text(encoding="utf-8"))
    phases = data.get("phases", {})
    tools: dict[str, Tool] = {}
    for raw in data.get("tools", []):
        tool = validate_tool(raw, phases)
        if tool.id in tools:
            raise ValueError(f"Outil en double dans tools.yaml : {tool.id}")
        tools[tool.id] = tool

    raw_playbooks = [(pb, False) for pb in data.get("playbooks", [])]
    for f in user_files:
        try:
            doc = filecache.parse_yaml(f.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and "playbooks" in doc:
                pbs = doc.pop("playbooks")
                if pbs is not None:
                    if not isinstance(pbs, list):
                        raise ValueError("playbooks doit être une liste")
                    raw_playbooks += [(pb, True) for pb in pbs]
                if not doc:
                    continue
            for raw in parse_definitions(yaml.safe_dump(doc)):
                tool = validate_tool(raw, phases, custom=True)
                tools[tool.id] = tool          # un outil perso peut remplacer un outil fourni
        except (OSError, ValueError, TypeError, yaml.YAMLError) as e:
            print(f"[chocoscan] {f.name} ignoré : {e}")

    from chocoscan.playbooks import validate_playbook
    playbooks = {}
    for raw, custom in raw_playbooks:
        pid = raw.get("id", "?") if isinstance(raw, dict) else "?"
        try:
            if not isinstance(raw, dict):
                raise ValueError("un playbook doit être un dictionnaire YAML")
            pb = validate_playbook(raw, phases, tools, custom=custom)
            playbooks[pb.id] = pb
        except (ValueError, TypeError) as e:
            if not custom:
                raise ValueError(f"Playbook {pid} : {e}")
            print(f"[chocoscan] playbook {pid} ignoré : {e}")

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


def selected_options(tool: Tool, chosen: list[str] | None) -> list[dict]:
    """Options retenues : celles demandées (ou les défauts), une seule par groupe."""
    if chosen is None:
        return [o for o in tool.options if o["default"]]
    known = {o["id"]: o for o in tool.options}
    unknown = [c for c in chosen if c not in known]
    if unknown:
        raise ValueError(f"Option inconnue pour {tool.name} : {', '.join(unknown)}")
    picked, groups = [], set()
    for o in tool.options:                       # ordre du YAML, pas celui du clic
        if o["id"] in chosen:
            g = o.get("group")
            if g and g in groups:
                raise ValueError(f"Options incompatibles (groupe {g})")
            groups.add(g) if g else None
            picked.append(o)
    return picked


def mode_args(tool: Tool, mode: str) -> str:
    if mode in tool.modes:
        return tool.modes[mode]
    return tool.modes.get(MODE_FALLBACK.get(mode, ""), "")


def _hashcat_rule(arg: str) -> str:
    if arg == "/usr/share/hashcat/rules/best64.rule" and not (HASHCAT_RULES / "best64.rule").exists() \
            and (HASHCAT_RULES / "best66.rule").exists():
        return str(HASHCAT_RULES / "best66.rule")
    return arg


def account_values(tool: Tool, values: dict[str, str]) -> dict[str, str]:
    """
    Compte écrit avec son domaine : « active.htb\\SVC_TGS » lu dans un fichier GPP, « jdoe@corp.local »…
    Un outil qui reçoit le domaine à part n'attend que le compte, sinon il cherche un compte de ce nom complet.
    impacket veut « DOMAINE/compte » pour se connecter à une machine : là, c'est le domaine du compte qui compte
    (« BOX\\administrateur » est un compte local, pas un compte du domaine de la fiche).
    """
    user = str(values.get("user") or "")
    domain, sep, name = user.partition("\\")
    if not sep:
        name, _, domain = user.partition("@")
    if not (domain and name):
        return values
    connects = tool.needs.startswith("impacket-") and "@{target}" in tool.cmd
    if "{domain}" in tool.cmd:
        return {**values, "user": name, "domain": domain if connects else values.get("domain") or domain}
    return {**values, "user": f"{domain}/{name}"} if connects else values


def empty_fields(tool: Tool, values: dict[str, str]) -> list[str]:
    """Champs à remplir avant de lancer l'outil, dans l'ordre de la commande."""
    # Sans domaine, impacket prend un compte local de la machine ; les autres outils n'ont rien à chercher
    local = tool.custom or (tool.needs.startswith("impacket-") and "@{target}" in tool.cmd)
    needed = REQUIRED if local else REQUIRED | {"domain"}
    return [v for v in tool.variables if v in needed and not str(values.get(v) or "").strip()]


def ntlm_values(tool: Tool, values: dict[str, str]) -> dict[str, str]:
    """
    Un hash NTLM s'écrit « LM:NT », « :NT » ou juste « NT », comme dans Identifiants. impacket plante sans
    le « : », evil-winrm refuse tout ce qui n'est pas le NT seul.
    """
    m = NTLM_RE.fullmatch(str(values.get("hash") or "").strip())
    if not m:
        return values
    given, nt = m.group(0), m.group(1)
    if tool.needs == "evil-winrm":
        given = nt
    elif tool.needs.startswith("impacket-") and ":" not in given:
        given = f":{nt}"
    return {**values, "hash": given}


def build_argv(tool: Tool, values: dict[str, str], options: list[str] | None = None,
               mode: str = "ctf", header: str = "", rate: float = 0, force_rate: bool = False) -> list[str]:
    """
    Découpe la commande comme un shell PUIS remplace les variables dans chaque
    argument. Une valeur ne peut donc jamais créer d'argument supplémentaire,
    ni de `;`, `|` ou `$( )` interprétés : pas de shell, pas d'injection.

    {options} et {mode} sont les seules exceptions : ils deviennent plusieurs
    arguments, mais ceux-ci viennent de la définition de l'outil (fixes,
    sans variable), jamais de ce qui est saisi. {header} devient l'option de
    l'outil suivie de l'en-tête imposé (validé, un seul argument), ou rien.

    `rate` (débit max du programme) ralentit l'outil en mode bug bounty, ou dans tous les
    modes avec `force_rate` (workspace en bug bounty, autre mode choisi pour ce lancement).
    """
    if mode not in MODES:
        raise ValueError(f"Mode inconnu : {mode}")
    if header:
        from chocoscan.workspace import validate_header
        header = validate_header(header)
    special = {
        "{options}": [_hashcat_rule(a) for o in selected_options(tool, options) for a in shlex.split(o["args"])],
        "{mode}": ratelimit.limit(tool, shlex.split(mode_args(tool, mode)),
                                  rate if force_rate or mode == "bounty" else 0),
        "{header}": [tool.header_flag, header] if header else [],
    }
    missing = [v for v in tool.variables if v not in values and v not in SPECIAL]
    if missing:
        raise ValueError(f"Variables manquantes : {', '.join(missing)}")
    values = ntlm_values(tool, account_values(tool, values))

    def fill(token: str) -> str:
        def sub(m: re.Match) -> str:
            val = str(values[m.group(1)])
            if not val.startswith("~"):
                return val
            val = os.path.expanduser(val)
            return os.path.normpath(val) if winsupport.WINDOWS else val   # Windows : séparateurs homogènes
        return PLACEHOLDER.sub(sub, token)

    argv: list[str] = []
    for tok in shlex.split(tool.cmd):
        argv += special[tok] if tok in special else [fill(tok)]
    if tool.needs == "kubectl" and "--token=" in argv:
        # Sans aucun identifiant, kubectl demande un nom et attend. L'API ignore ce nom-là et répond comme à un anonyme.
        argv[argv.index("--token=")] = KUBE_ANONYMOUS
    # Outils intégrés (chocoscan js, chocoscan burp) : le ChocoScan en cours, même sans le binaire
    # (même Python que le serveur : jamais un autre ChocoScan plus ancien trouvé dans le PATH)
    is_builtin = bool(argv and argv[0] == "chocoscan")
    if is_builtin:
        argv[:1] = [sys.executable, "-m", "chocoscan"]
    # Alias ou homonyme plus tôt dans le PATH : on lance le bon binaire, par son chemin
    if tool.needs and argv and argv[0] == tool.needs and (
            tool.needs in BINARY_ALIASES or tool.needs in PYTHON_IMPOSTORS or winsupport.WINDOWS):
        path = resolve_binary(tool.needs)
        if winsupport.WINDOWS:
            sys_bin = shutil.which(tool.needs) or ""
            if path and os.path.normcase(path) != os.path.normcase(sys_bin):
                argv[0] = path
        elif path and path != shutil.which(tool.needs, path=extra_path()):
            argv[0] = path
    if winsupport.WINDOWS:
        if tool.via_wsl and not is_builtin:
            return winsupport.wrap(argv)                    # Kali : chemins Linux d'origine
        argv = [windows_path(a) for a in argv]
    return argv


def windows_path(arg: str) -> str:
    """Outil natif sous Windows : /usr/share/seclists/… -> ~/tools/SecLists/… et /dev/null -> NUL."""
    if arg == "/dev/null":
        return "NUL"
    if arg.endswith("=/dev/null"):
        return arg[:-len("/dev/null")] + "NUL"
    for linux, win in WIN_PATHS.items():
        if arg == linux or arg.startswith(linux + "/"):
            return os.path.normpath(os.path.expanduser(win + arg[len(linux):]))
    return arg
