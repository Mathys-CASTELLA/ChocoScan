"""
Workspace = un dossier par cible :

    ~/.chocoscan/workspaces/<nom>/
        state.json      cible, scope, services, URLs, findings, notes
        jobs/           sortie brute de chaque outil lancé
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$")


def home_dir() -> Path:
    return Path(os.environ.get("CHOCOSCAN_HOME", Path.home() / ".chocoscan"))


@dataclass
class Service:
    host: str
    port: int
    protocol: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    cpe: list[str] = field(default_factory=list)   # CPE donnés par nmap (cpe:/a:apache:http_server:2.4.49)

    @property
    def key(self) -> tuple:
        return (self.host, self.port, self.protocol)


@dataclass
class Finding:
    source: str
    title: str
    detail: str = ""
    url: str = ""
    status: int | None = None   # code HTTP (ffuf)
    size: int | None = None     # taille de la réponse (ffuf)
    cve: str = ""               # CVE-AAAA-NNNN (source "cve")
    confidence: str = ""        # confirmé | probable | à vérifier | écarté
    host: str = ""
    port: int | None = None
    checkable: bool = False     # une commande de vérification existe
    score: float | None = None  # CVSS (source "cve")
    kev: bool = False           # exploitée dans la nature (catalogue CISA KEV)
    exploit: str = ""           # lien vers un exploit public (référence NVD « Exploit »)


@dataclass
class Cred:
    id: str
    user: str = ""
    secret: str = ""
    kind: str = "mot de passe"   # mot de passe | hash NTLM | hash | clé SSH | token | autre
    service: str = ""            # où il marche (ssh, smb, web…)
    source: str = ""             # où il a été trouvé
    valid: bool | None = None    # testé et valide / invalide / pas encore testé
    note: str = ""


@dataclass
class DomUser:
    name: str
    source: str = ""             # outil qui l'a trouvé (kerbrute, rpcclient…) ou « manuel »
    desc: str = ""               # description AD (contient parfois un mot de passe !)


@dataclass
class HostName:
    """Nom d'hôte trouvé pendant les scans (à mettre dans /etc/hosts)."""
    name: str
    ip: str
    source: str = ""             # d'où il vient (redirection HTTP port 80, LDAP, vhost…)
    kind: str = "host"           # domain (domaine du site ou de l'AD) | host (machine, vhost)


@dataclass
class Entry:
    """Une ligne du journal de bord (horodatée)."""
    id: str
    ts: float
    kind: str                    # start | job | port | cred | cracked | user | vuln | pin | note | foothold | privesc | flag
    text: str
    detail: str = ""             # extrait de console épinglé, valeur du flag, explication…
    phase: str = ""              # recon | enum | exploits | access | post
    job: str = ""                # job d'origine
    command: str = ""            # commande exacte (pour le writeup)
    status: str = ""             # statut du job (done, failed, cancelled)


SUSPICIOUS_DESC = re.compile(r"pass|pwd|mdp|mot de passe|temp|initial|default|\bpw\b", re.I)


@dataclass
class State:
    name: str
    target: str
    domain: str = ""
    scope: list[str] = field(default_factory=list)
    lhost: str = ""
    mode: str = "ctf"             # ctf (rapide, bruyant) | reel (lent, discret)
    services: list[Service] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: str = ""
    creds: list[Cred] = field(default_factory=list)
    checklist: dict[str, list[str]] = field(default_factory=dict)   # doc -> cases cochées
    users: list[DomUser] = field(default_factory=list)             # comptes trouvés (kerbrute, rpcclient…)
    cve_lookup: dict = field(default_factory=dict)                 # état de la recherche NVD
    journal: list[Entry] = field(default_factory=list)             # journal de bord horodaté
    hostnames: list[HostName] = field(default_factory=list)        # noms trouvés (domaine, DC, vhosts)

    @classmethod
    def from_dict(cls, d: dict) -> "State":
        d = dict(d)
        d["services"] = [Service(**s) for s in d.get("services", [])]
        d["findings"] = [Finding(**f) for f in d.get("findings", [])]
        d["creds"] = [Cred(**c) for c in d.get("creds", [])]
        d["users"] = [DomUser(**u) for u in d.get("users", [])]
        d["journal"] = [Entry(**e) for e in d.get("journal", [])]
        d["hostnames"] = [HostName(**x) for x in d.get("hostnames", [])]
        return cls(**d)


# ── Scope ─────────────────────────────────────────────────────────────────────

def validate_host(value: str) -> str:
    value = value.strip()
    try:
        ipaddress.ip_network(value, strict=False)
        return value
    except ValueError:
        pass
    if not HOST_RE.match(value):
        raise ValueError(f"Cible invalide : {value!r}")
    return value.lower()


def host_in_scope(host: str, scope: list[str]) -> bool:
    host = host.lower().strip("[]")
    try:
        net_or_ip = ipaddress.ip_network(host, strict=False)
    except ValueError:
        net_or_ip = None
    for entry in scope:
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            net = None
        if net is not None and net_or_ip is not None:
            if net_or_ip.version == net.version and net_or_ip.subnet_of(net):
                return True
        elif net is None and net_or_ip is None:
            entry = entry.lower()
            if host == entry or host.endswith("." + entry):
                return True
    return False


def check_scope(values: dict[str, str], scope: list[str]) -> None:
    """Refuse de lancer un outil sur une cible hors scope."""
    for key in ("target", "domain"):
        if values.get(key) and not host_in_scope(values[key], scope):
            raise PermissionError(f"{values[key]} est hors du scope du workspace")
    if values.get("url"):
        host = urlsplit(values["url"]).hostname or ""
        if not host or not host_in_scope(host, scope):
            raise PermissionError(f"{values['url']} est hors du scope du workspace")
    for key in ("target", "domain", "url", "query"):
        if str(values.get(key, "")).startswith("-"):
            raise ValueError(f"{key} ne peut pas commencer par '-'")


# ── Stockage ──────────────────────────────────────────────────────────────────

class Workspace:
    _locks: dict[str, threading.Lock] = {}

    def __init__(self, name: str, root: Path | None = None):
        if not NAME_RE.match(name):
            raise ValueError("Nom de workspace invalide (lettres, chiffres, . _ -)")
        self.name = name
        self.dir = (root or home_dir() / "workspaces") / name
        self.jobs_dir = self.dir / "jobs"
        self._lock = Workspace._locks.setdefault(str(self.dir), threading.Lock())

    @property
    def state_file(self) -> Path:
        return self.dir / "state.json"

    def exists(self) -> bool:
        return self.state_file.exists()

    def create(self, target: str, domain: str = "", scope: list[str] | None = None,
               mode: str = "ctf") -> State:
        target = validate_host(target)
        scope = [validate_host(s) for s in (scope or [])] or [target]
        if domain:
            domain = validate_host(domain)
            if domain not in scope:
                scope.append(domain)
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        if mode not in ("ctf", "reel"):
            raise ValueError("Mode : ctf ou reel")
        state = State(name=self.name, target=target, domain=domain, scope=scope, mode=mode)
        from chocoscan.journal import add_entry
        add_entry(state, "start", f"Cible créée : {target}" + (f" ({domain})" if domain else ""),
                  detail=f"Mode {'CTF' if mode == 'ctf' else 'réel'}, scope : {', '.join(scope)}")
        self.save(state)
        return state

    def load(self) -> State:
        return State.from_dict(json.loads(self.state_file.read_text(encoding="utf-8")))

    @property
    def users_file(self) -> Path:
        return self.dir / "users.txt"

    def save(self, state: State) -> None:
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(state), indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.state_file)
        # users.txt toujours à jour : prêt pour AS-REP roasting, kerbrute, sprays…
        names = all_users(state)
        if names or self.users_file.exists():
            self.users_file.write_text("\n".join(names) + ("\n" if names else ""), encoding="utf-8")

    def update(self, fn) -> State:
        """Modifie l'état de façon atomique : fn(state) -> None."""
        with self._lock:
            state = self.load()
            fn(state)
            self.save(state)
            return state

    @staticmethod
    def list_all(root: Path | None = None) -> list[str]:
        base = root or home_dir() / "workspaces"
        if not base.exists():
            return []
        return sorted(p.name for p in base.iterdir() if (p / "state.json").exists())


# ── Fusion des résultats de parseurs ──────────────────────────────────────────

def all_users(state: State) -> list[str]:
    """Utilisateurs trouvés + ceux des identifiants, sans doublon ni compte machine (nom$)."""
    seen, out = set(), []
    for name in [u.name for u in state.users] + [c.user.split("\\")[-1] for c in state.creds]:
        name = name.strip()
        if name and not name.endswith("$") and name.lower() not in seen:
            seen.add(name.lower())
            out.append(name)
    return out


def merge_users(state: State, users: list[DomUser]) -> int:
    """Ajoute les comptes absents (insensible à la casse) ; complète la description si besoin."""
    index = {u.name.lower(): u for u in state.users}
    added = 0
    for u in users:
        name = u.name.strip()
        if not name or len(name) > 128 or any(ch in name for ch in "\n\r\t "):
            continue
        cur = index.get(name.lower())
        if cur is None:
            cur = DomUser(name=name, source=u.source, desc=u.desc[:300])
            state.users.append(cur)
            index[name.lower()] = cur
            added += 1
        elif u.desc and not cur.desc:
            cur.desc = u.desc[:300]
    return added


def apply_domain(state: State, domain: str) -> None:
    """Définit le domaine : il entre dans le scope et les URLs web passent sur le nom."""
    from chocoscan.parsers.nmap import is_http, service_url
    state.domain = domain
    if domain and domain not in state.scope:
        state.scope.append(domain)
    if domain:
        state.urls = list(dict.fromkeys(
            [service_url(s, domain) for s in state.services if is_http(s)] + state.urls))


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def merge_hostnames(state: State, names) -> int:
    """Ajoute les noms d'hôte inconnus ; un domaine trouvé plus tard garde le type « domain »."""
    index = {(x.name, x.ip): x for x in state.hostnames}
    added = 0
    for n in names:
        name = n.name.strip().rstrip(".").lower()
        if (not name or not HOST_RE.match(name) or "." not in name or name.startswith("*")
                or name == "localhost" or name.endswith(".localdomain") or _is_ip(name)
                or not _is_ip(n.ip)):
            continue
        cur = index.get((name, n.ip))
        if cur is None:
            cur = HostName(name=name, ip=n.ip, source=n.source, kind=n.kind)
            state.hostnames.append(cur)
            index[(name, n.ip)] = cur
            added += 1
        elif n.kind == "domain" and cur.kind != "domain":
            cur.kind, cur.source = "domain", n.source
    return added


def merge_results(state: State, services=(), urls=(), findings=()) -> None:
    known = {s.key: i for i, s in enumerate(state.services)}
    for svc in services:
        if svc.key in known:
            old = state.services[known[svc.key]]
            # On garde l'info la plus riche
            for attr in ("name", "product", "version", "extrainfo", "cpe"):
                if getattr(svc, attr):
                    setattr(old, attr, getattr(svc, attr))
        else:
            known[svc.key] = len(state.services)
            state.services.append(svc)
    state.services.sort(key=lambda s: (s.host, s.protocol, s.port))

    for url in urls:
        if url not in state.urls:
            state.urls.append(url)

    seen = {(f.source, f.title, f.url) for f in state.findings}
    for f in findings:
        if (f.source, f.title, f.url) not in seen:
            seen.add((f.source, f.title, f.url))
            state.findings.append(f)
