"""
Workspace = un dossier par cible :

    ~/.chocoscan/workspaces/<nom>/
        state.json      cible, scope, services, URLs, findings, notes
        jobs/           sortie brute de chaque outil lancé
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import ipaddress
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field, fields, is_dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from chocoscan import filecache

NAME_RE = re.compile(r"^(?!\.{1,2}\Z)[A-Za-z0-9_.-]{1,64}\Z")
RESERVED_NAMES = {"_install"}               # dossier des installations d'outils
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$")
# En-tête imposé par un programme de bug bounty (ex : « X-Bug-Bounty: pseudo »)
HEADER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}: ?[^\r\n\x00]{1,256}$")
MAX_SUBDOMAINS = 5000
MAX_ENDPOINTS = 100_000
DISK_FULL = "Disque plein : ChocoScan ne peut plus rien enregistrer. Fais de la place, puis recommence."


# Un nom de fichier qui n'est pas en UTF-8 (partage Windows, archive, FTP) porte ses octets bruts,
# que le JSON et les .zip refusent : on les montre comme du latin-1, « Réseau » et pas « R\xe9seau ».
_RAW_BYTES = {0xDC00 + byte: chr(byte) for byte in range(0x80, 0x100)}


def home_dir() -> Path:
    return Path(os.environ.get("CHOCOSCAN_HOME", Path.home() / ".chocoscan"))


def private_home() -> Path:
    """Le dossier de ChocoScan, fermé aux autres comptes de la machine : les fiches contiennent des mots de passe
    en clair. Un dossier choisi avec CHOCOSCAN_HOME garde ses droits s'il existait déjà."""
    home = home_dir()
    try:
        home.mkdir(mode=0o700, parents=True)
    except FileExistsError:
        if os.name != "nt" and "CHOCOSCAN_HOME" not in os.environ and home.stat().st_mode & 0o077:
            with contextlib.suppress(OSError):
                home.chmod(0o700)
    return home


def disk_full(exc: BaseException) -> bool:
    """Plus de place sur le disque, ou quota atteint."""
    return isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC))


def error_text(exc: BaseException) -> str:
    """Une erreur, dite à l'utilisateur : « [Errno 28] No space left on device » n'aide pas à comprendre."""
    return DISK_FULL if disk_full(exc) else str(exc)


def natural(name: str) -> list:
    """Clé de tri : dante-3 avant dante-20 et dante-100."""
    return [int(x) if i % 2 else x for i, x in enumerate(re.split("([0-9]+)", name))]


def shown_name(name: str) -> str:
    """Nom de fichier tel qu'on peut l'afficher, l'envoyer en JSON ou le ranger dans un .zip."""
    return name.translate(_RAW_BYTES)


def file_shown_as(folder: Path, name: str) -> Path | None:
    """Fichier de `folder` affiché sous ce nom, alors que son vrai nom n'est pas en UTF-8."""
    for path in folder.rglob("*"):
        real = path.relative_to(folder).as_posix()
        if real != name and shown_name(real) == name and path.is_file() and not path.is_symlink():
            return path
    return None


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
    severity: str = ""          # info | low | medium | high | critical (nuclei)
    # Détails du NVD (source "cve")
    description: str = ""       # description complète
    cvss_vector: str = ""       # CVSS:3.1/AV:N/AC:L/…
    cwes: list[str] = field(default_factory=list)
    refs: list[dict] = field(default_factory=list)      # {"url", "tags"} : avis, correctifs, exploits
    target: str = ""            # ce qui est touché : « 10.10.11.5:80 nginx 1.18.0 » ou l'URL de l'appli web
    kev_recent: str = ""        # CVE KEV récente reliée à la techno, sans version précise : date d'ajout au KEV
    job: str = ""               # job qui l'a trouvé en premier
    proofs: list[dict] = field(default_factory=list)    # preuves liées, copiées (proofs.py)
    edb_id: str = ""            # identifiant Exploit-DB (source "searchsploit")
    poc_path: str = ""          # chemin local du PoC dans la base exploitdb (source "searchsploit")
    request: dict = field(default_factory=dict)         # requête à rejouer au Repeater (tests web guidés)


@dataclass
class WebApp:
    """Application web reconnue avec sa version (WhatWeb, httpx, chocoscan webver) : on cherche ses CVE."""
    url: str
    host: str
    port: int
    name: str                   # nom lisible : Langflow, LiteLLM, WordPress…
    version: str
    cpe: str                    # cpe:/a:langflow:langflow (éditeur:produit du NVD)
    source: str = ""            # whatweb | httpx | webver
    extra: str = ""             # (Ubuntu), indice de paquet de distribution


@dataclass
class Cred:
    id: str
    user: str = ""
    secret: str = ""
    kind: str = "mot de passe"   # mot de passe | hash NTLM | hash | clé SSH | clé AWS | token | autre
    service: str = ""            # où il marche (ssh, smb, web…)
    source: str = ""             # où il a été trouvé
    valid: bool | None = None    # testé et valide / invalide / pas encore testé
    note: str = ""
    access: dict[str, str] = field(default_factory=dict)    # service -> admin | ok | partial | change | no | locked (logins.py)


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
    single: bool = False         # nom sans point accepté (NTLM / certificat d'une machine hors domaine)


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
    ref: str = ""                # origine d'une preuve : « repeater:<id> »


SUSPICIOUS_DESC = re.compile(r"pass|pwd|mdp|mot de passe|temp|initial|default|\bpw\b", re.I)


@lru_cache(maxsize=None)
def _field_names(kind) -> frozenset:
    return frozenset(f.name for f in fields(kind))


@dataclass
class State:
    name: str
    target: str
    domain: str = ""
    scope: list[str] = field(default_factory=list)
    lhost: str = ""
    mode: str = "ctf"             # ctf (rapide, bruyant) | reel (lent, discret) | bounty (bug bounty)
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
    webapps: list[WebApp] = field(default_factory=list)            # applis web avec version (CVE du NVD)
    exclude: list[str] = field(default_factory=list)               # hors scope malgré le scope (règles du programme)
    header: str = ""                                               # en-tête ajouté aux requêtes web
    subdomains: list[str] = field(default_factory=list)            # sous-domaines trouvés (subfinder…)
    captures: list[dict] = field(default_factory=list)             # captures d'écran : url, file, status, title, ts
    seen_ts: float = 0.0                                           # « nouveautés » vues jusqu'à cette date
    rate_limit: float = 0.0                                        # débit max du programme (requêtes/s), 0 = aucun
    recon_every_days: int = 0                                      # recon relancée seule tous les N jours (0 = non)
    accounts: dict = field(default_factory=dict)                   # comparateur A/B : a_headers, a_marker, b_headers, b_marker
    ab_requests: list[str] = field(default_factory=list)           # requêtes du compte A à rejouer (« GET url »)
    submissions: list[dict] = field(default_factory=list)          # rapports envoyés : titre, statut, prime…
    ai_mode: bool = False                                          # mode IA activé pour cette cible
    ai_notes: list[dict] = field(default_factory=list)             # réponses de l'IA : kind, title, text, model…
    ai_objective: str = ""                                         # objectif donné à l'IA (« obtenir un shell »…)
    ai_steps: list[dict] = field(default_factory=list)             # pas à pas guidé : n, text, outcome, ts
    wifi_scope: list[str] = field(default_factory=list)            # BSSID / ESSID autorisés (onglet Wi-Fi)
    wifi_networks: list[dict] = field(default_factory=list)        # réseaux vus par airodump-ng (et leurs clients)
    wifi_captures: list[str] = field(default_factory=list)         # captures (.cap / .pcapng), la plus récente en dernier
    wifi_target: dict = field(default_factory=dict)                # réseau visé : bssid, channel, essid
    cloud_scope: list[str] = field(default_factory=list)           # comptes AWS, tenants, domaines, mots-clés autorisés
    cloud_identity: dict = field(default_factory=dict)             # « Qui suis-je » : aws -> profil -> compte ; azure -> tenant
    cloud_tenants: list[dict] = field(default_factory=list)        # tenants Microsoft 365 / Entra ID trouvés (cloud-recon)
    cloud_assets: list[dict] = field(default_factory=list)         # buckets / stockages trouvés (cloud_enum)
    osint_scope: list[str] = field(default_factory=list)           # domaines et organisations GitHub (onglet OSINT)
    osint_emails: list[dict] = field(default_factory=list)         # adresses de l'organisation : email, source
    osint_mail: dict = field(default_factory=dict)                 # domaine -> MX / SPF / DMARC (osint-mail)
    osint_infra: dict = field(default_factory=dict)                # IP du client -> pays, ville, fournisseur, ports Shodan
    osint_names: list[dict] = field(default_factory=list)          # noms d'employés (CrossLinked, métadonnées) : name, source
    osint_meta: dict = field(default_factory=dict)                 # dernier résumé des métadonnées de documents
    mission: str = ""                                              # engagement commun à plusieurs cibles (mission.py)
    via: str = ""                                                  # cible par laquelle on atteint celle-ci (pivot)
    privesc: dict = field(default_factory=dict)                   # dernière sonde PrivEsc : findings, raw, os, ts (quests.py)
    quest_done: list[str] = field(default_factory=list)           # quêtes secondaires cochées à la main
    quest_hidden: list[str] = field(default_factory=list)         # quêtes secondaires masquées
    quests_on: bool = True                                        # mode quête affiché (bouton en haut)
    lesson: str = ""                                              # « À retenir », pour le carnet (carnet.py)

    def to_dict(self) -> dict:
        """Comme dataclasses.asdict, sans recopier chaque valeur (long avec des milliers de résultats) :
        à écrire en JSON, pas à modifier."""
        return {k: [dict(vars(x)) if is_dataclass(x) else x for x in v] if isinstance(v, list) else v
                for k, v in vars(self).items()}

    @classmethod
    def from_dict(cls, d: dict) -> "State":
        # Champs inconnus ignorés : un state.json écrit par une autre version de ChocoScan
        # (branche plus récente, retour en arrière) reste lisible au lieu de bloquer la cible.
        def build(kind, x):
            names = _field_names(kind)
            if x.keys() == names:              # cas courant, sur des milliers de lignes : sans passer par __init__
                item = kind.__new__(kind)
                item.__dict__.update(x)
                return item
            return kind(**{k: v for k, v in x.items() if k in names})
        d = {k: v for k, v in d.items() if k in _field_names(cls)}
        # Une URL qu'urlsplit() refuse (crochet IPv6 non fermé…) venue d'un state.json restauré
        # ou d'une autre version casserait tout ce qui relit les URLs (save, rapport, captures) :
        # on la jette ici, à la frontière, pour qu'elle n'entre jamais dans l'état.
        if "urls" in d:
            d["urls"] = [u for u in d["urls"] if _url_lisible(u)]
        d["services"] = [build(Service, s) for s in d.get("services", [])]
        d["findings"] = [build(Finding, f) for f in d.get("findings", [])]
        d["creds"] = [build(Cred, c) for c in d.get("creds", [])]
        d["users"] = [build(DomUser, u) for u in d.get("users", [])]
        d["journal"] = [build(Entry, e) for e in d.get("journal", [])]
        d["hostnames"] = [build(HostName, x) for x in d.get("hostnames", [])]
        d["webapps"] = [build(WebApp, x) for x in d.get("webapps", [])]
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


def validate_scope_entry(value: str) -> str:
    """Comme validate_host, en acceptant « *.site.com » (un domaine couvre déjà ses sous-domaines)."""
    value = value.strip()
    if value.startswith("*."):
        value = value[2:]
    return validate_host(value)


# En-têtes qui changent la cible ou le découpage de la requête : jamais imposés à tous les outils
FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "x-forwarded-host"}


def validate_header(value: str) -> str:
    value = value.strip()
    if value and not HEADER_RE.match(value):
        raise ValueError("En-tête invalide : écris-le comme « X-Bug-Bounty: ton_pseudo »")
    if value and value.split(":", 1)[0].strip().lower() in FORBIDDEN_HEADERS:
        raise ValueError(f"L'en-tête {value.split(':', 1)[0]} ne peut pas être imposé à tous les outils")
    return value


SESSION_HEADER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}: ?[^\r\n\x00]{1,8192}$")


def validate_session_headers(text: str) -> str:
    """En-têtes d'une session (Cookie, Authorization…), un par ligne, pour le comparateur A/B."""
    lines = [l.strip() for l in (text or "").splitlines() if l.strip()]
    if len(lines) > 12:
        raise ValueError("12 en-têtes maximum par compte")
    out = []
    for l in lines:
        if not SESSION_HEADER_RE.match(l) or l.split(":", 1)[0].strip().lower() in FORBIDDEN_HEADERS:
            raise ValueError(f"En-tête de session invalide : {l[:60]} (écris « Cookie: session=… »)")
        out.append(l)
    return "\n".join(out)


AB_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")


def parse_ab_request(line: str) -> tuple[str, str, str]:
    """« GET https://… », « POST https://… {json} » ou une URL seule -> (méthode, url, corps)."""
    parts = line.strip().split(None, 2)
    if not parts:
        raise ValueError("Requête vide")
    if parts[0].upper() in AB_METHODS and len(parts) >= 2:
        method, url, body = parts[0].upper(), parts[1], parts[2] if len(parts) > 2 else ""
    else:
        method, url, body = "GET", parts[0], " ".join(parts[1:])
    if not url.startswith(("http://", "https://")) or not urlsplit(url).hostname:
        raise ValueError(f"URL invalide : {url}")
    if method in ("GET", "HEAD") and body:
        raise ValueError(f"Pas de corps pour {method} : {line[:80]}")
    return method, url, body


def check_target_not_excluded(target: str, exclude) -> None:
    if exclude and _matches(target, exclude):
        raise ValueError(f"La cible {target} est elle-même dans les exclusions")


def host_in_scope(host: str, scope: list[str], exclude=()) -> bool:
    """Dans le scope (égal, sous-domaine ou dans le réseau) et pas dans les exclusions."""
    return _matches(host, scope) and not (exclude and _matches(host, exclude))


@lru_cache(maxsize=8192)
def _network(value: str):
    """Le réseau (ou l'IP seule) décrit par `value`, None si c'est un nom. Les mêmes valeurs reviennent
    des milliers de fois quand on filtre une longue liste d'URLs par le scope."""
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


# Un nom lu dans une page de la cible finit dans des commandes : « x;id;.box.htb » n'est pas un sous-domaine
_NAME = re.compile(r"[\w.-]+")


def _matches(host: str, scope) -> bool:
    host = host.lower().strip("[]")
    net_or_ip = _network(host)
    for entry in scope:
        net = _network(entry)
        if net is not None and net_or_ip is not None:
            if net_or_ip.version == net.version and net_or_ip.subnet_of(net):
                return True
        elif net is None and net_or_ip is None:
            entry = entry.lower()
            if host == entry or (host.endswith("." + entry) and _NAME.fullmatch(host)):
                return True
    return False


# Début d'URL sans rien d'ambigu (ni identifiants, ni crochets, ni espace) : l'hôte ne dépend que de lui
_URL_START = re.compile(r"https?://[A-Za-z0-9._:-]+(?=[/?#]|\Z)", re.I)


@lru_cache(maxsize=8192)
def _start_host(start: str) -> str | None:
    return urlsplit(start).hostname


def url_host(url: str) -> str | None:
    """urlsplit(url).hostname, sans redécouper les milliers d'URLs d'un même site.
    None si l'URL est trop mal formée pour urlsplit (crochet IPv6 non fermé…) : un state.json
    restauré ou écrit par une autre version peut en contenir, et il ne doit rien faire planter."""
    try:
        m = _URL_START.match(url)
        return _start_host(m.group()) if m else urlsplit(url).hostname
    except ValueError:
        return None


def _url_lisible(url) -> bool:
    """urlsplit() accepte-t-il cette entrée ? Une URL sans nom d'hôte est lisible."""
    if not isinstance(url, str):
        return False
    if _URL_START.match(url):          # début sans ambiguïté : rien à découper
        return True
    try:
        urlsplit(url)
    except ValueError:
        return False
    return True


def _out_of_scope(value: str, host: str, scope, exclude) -> None:
    if not host or not _matches(host, scope):
        raise PermissionError(f"{value} est hors du scope du workspace")
    if exclude and _matches(host, exclude):
        raise PermissionError(f"{value} est exclu du scope (règles du programme)")


def check_scope(values: dict[str, str], scope: list[str], exclude=()) -> None:
    """Refuse de lancer un outil sur une cible hors scope ou exclue."""
    for key in ("target", "domain"):
        if values.get(key):
            _out_of_scope(values[key], values[key], scope, exclude)
    if values.get("url"):
        _out_of_scope(values["url"], urlsplit(values["url"]).hostname or "", scope, exclude)
    for key in ("target", "domain", "url", "query"):
        if str(values.get(key, "")).startswith("-"):
            raise ValueError(f"{key} ne peut pas commencer par '-'")
    for key in ("docker_port", "k8s_port", "registry_port"):    # API Docker / Kubernetes / registre exposées
        if key in values and not (str(values[key]).isdigit() and 0 < int(values[key]) < 65536):
            raise ValueError(f"{key} : un numéro de port (1 à 65535)")
    if "k8s_token" in values and not re.fullmatch(r"[A-Za-z0-9._-]{0,4096}", str(values["k8s_token"])):
        raise ValueError("Jeton Kubernetes invalide (un JWT : lettres, chiffres, . _ -)")


# ── Stockage ──────────────────────────────────────────────────────────────────

def check_new_name(name: str) -> str:
    """Nom d'une cible : un nom en « . » est réservé aux dossiers de passage, que la liste cache."""
    if not NAME_RE.match(name or "") or name.startswith(".") or name in RESERVED_NAMES:
        raise ValueError("Nom de cible invalide (lettres, chiffres, . _ -, sans point au début)")
    return name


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
               mode: str = "ctf", exclude: list[str] | None = None, header: str = "") -> State:
        check_new_name(self.name)
        target = validate_scope_entry(target)
        scope = [validate_scope_entry(s) for s in (scope or [])] or [target]
        exclude = [validate_scope_entry(s) for s in (exclude or [])]
        header = validate_header(header)
        check_target_not_excluded(target, exclude)
        if domain:
            domain = validate_host(domain)
            if domain not in scope:
                scope.append(domain)
        private_home()
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        from chocoscan.registry import MODE_LABEL
        if mode not in MODE_LABEL:
            raise ValueError("Mode : ctf, reel ou bounty")
        state = State(name=self.name, target=target, domain=domain, scope=scope, mode=mode,
                      exclude=exclude, header=header)
        from chocoscan.journal import add_entry
        add_entry(state, "start", f"Cible créée : {target}" + (f" ({domain})" if domain else ""),
                  detail=f"Mode {MODE_LABEL[mode]}, scope : {', '.join(scope)}"
                  + (f", exclus : {', '.join(exclude)}" if exclude else ""))
        self.save(state)
        return state

    def load(self) -> State:
        return State.from_dict(json.loads(filecache.read_text(self.state_file, encoding="utf-8")))

    @property
    def users_file(self) -> Path:
        return self.dir / "users.txt"

    @property
    def osint_passwords_file(self) -> Path:
        """Mots de passe candidats générés à la demande (nom de la box/société, employés trouvés) :
        pas réécrit à chaque save() comme users.txt, puisque ce n'est qu'une proposition."""
        return self.dir / "osint-passwords.txt"

    @property
    def subdomains_file(self) -> Path:
        """Hôtes à sonder (httpx) : la cible si c'est un nom, puis les sous-domaines trouvés."""
        return self.dir / "subdomains.txt"

    @property
    def urls_file(self) -> Path:
        """URLs web vivantes (nuclei -l)."""
        return self.dir / "urls.txt"

    @property
    def endpoints_file(self) -> Path:
        """Toutes les URLs collectées (gau, katana) : trop nombreuses pour state.json."""
        return self.dir / "endpoints.txt"

    def endpoints(self) -> list[str]:
        if not self.endpoints_file.exists():
            return []
        return self.endpoints_file.read_text(encoding="utf-8", errors="replace").splitlines()

    def endpoint_count(self) -> int:
        """Nombre d'URLs collectées, recompté seulement si endpoints.txt a changé."""
        return filecache.cached(("endpoint_count", str(self.dir)), [self.endpoints_file], lambda: len(self.endpoints()))

    def retarget_endpoints(self, old: str, new: str) -> None:
        with self._lock:
            known = self.endpoints()
            if known:
                swap = address_swapper(old, new)
                self.endpoints_file.write_text("\n".join(dict.fromkeys(map(swap, known))) + "\n", encoding="utf-8")

    def add_endpoints(self, urls) -> int:
        """Ajoute les URLs nouvelles à endpoints.txt ; renvoie combien sont nouvelles."""
        with self._lock:
            known = self.endpoints()
            seen = set(known)
            new = [u for u in dict.fromkeys(urls) if u not in seen][: max(0, MAX_ENDPOINTS - len(known))]
            if new:
                self.dir.mkdir(parents=True, exist_ok=True)
                with self.endpoints_file.open("a", encoding="utf-8") as f:
                    f.write("\n".join(new) + "\n")
        self.record_new("url", new)
        return len(new)

    # ── Surveillance : ce qui apparaît d'une recon à l'autre ──────────────────
    @property
    def news_file(self) -> Path:
        return self.dir / "nouveautes.jsonl"

    def record_new(self, kind: str, items, ts: float | None = None) -> None:
        """Note chaque sous-domaine, site ou URL vu pour la première fois (avec la date)."""
        items = list(items)
        if not items:
            return
        ts = ts or time.time()
        with self._lock, self.news_file.open("a", encoding="utf-8") as f:
            for it in items:
                f.write(json.dumps({"ts": ts, "kind": kind, "item": it}, ensure_ascii=False) + "\n")

    def news(self, since: float = 0.0, limit: int = 1000) -> dict:
        """Nouveautés depuis `since` : par type, les plus récentes d'abord."""
        out: dict[str, list] = {"subdomain": [], "site": [], "url": []}
        if self.news_file.exists():
            for line in self.news_file.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("ts", 0) > since and e.get("kind") in out:
                    out[e["kind"]].append(e)
        counts = {k: len(v) for k, v in out.items()}
        return {"since": since, "counts": counts,
                "items": {k: sorted(v, key=lambda e: -e["ts"])[:limit] for k, v in out.items()}}

    def news_in_scope(self, state: State, limit: int = 5000) -> dict:
        """Nouveautés depuis la dernière visite, filtrées par le scope ; recalculées seulement si elles,
        le scope ou la date de dernière visite ont changé."""
        def build() -> dict:
            hosts: dict = {}                      # les mêmes hôtes reviennent sur des milliers d'URLs

            def keep(e) -> bool:
                host = url_host(e["item"]) if "://" in e["item"] else e["item"]
                if host not in hosts:
                    hosts[host] = bool(host) and host_in_scope(host, state.scope, state.exclude)
                return hosts[host]
            items = {k: [e for e in v if keep(e)] for k, v in self.news(state.seen_ts, limit=100_000)["items"].items()}
            return {"counts": {k: len(v) for k, v in items.items()}, "items": {k: v[:5000] for k, v in items.items()}}
        found = filecache.cached(("news", str(self.dir)), [self.news_file], build,
                                 depends=(state.seen_ts, tuple(state.scope), tuple(state.exclude)))
        return {"since": state.seen_ts, "counts": dict(found["counts"]),
                "items": {k: v[:limit] for k, v in found["items"].items()}}

    def save(self, state: State) -> None:
        text = json.dumps(state.to_dict(), indent=2, ensure_ascii=False)
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        try:
            filecache.swap(tmp, self.state_file)
        except PermissionError:          # Windows : un autre fil lit la fiche ; on écrit en place plutôt que perdre le job
            tmp.unlink(missing_ok=True)
            self.state_file.write_text(text, encoding="utf-8")
        # users.txt toujours à jour : prêt pour AS-REP roasting, kerbrute, sprays…
        names = all_users(state)
        if names or self.users_file.exists():
            self._save_list(self.users_file, names)
        # Listes prêtes pour httpx -l et nuclei -l (toujours dans le scope)
        hosts = [state.target, state.domain, *(h.name for h in state.hostnames), *state.subdomains]
        hosts = [h for h in dict.fromkeys(hosts) if h and host_in_scope(h, state.scope, state.exclude)]
        self._save_list(self.subdomains_file, hosts)
        self._save_list(self.urls_file, [u for u in state.urls
                                         if host_in_scope(url_host(u) or "", state.scope, state.exclude)])

    @staticmethod
    def _save_list(path: Path, lines: list[str]) -> None:
        """Liste donnée aux outils : réécrite seulement si elle change, et d'un coup, car un outil peut être en train de la lire."""
        text = "\n".join(lines) + ("\n" if lines else "")
        with contextlib.suppress(OSError, ValueError):
            if path.read_text(encoding="utf-8") == text:
                return
        tmp = path.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        try:
            filecache.swap(tmp, path)
        except PermissionError:                  # Windows : un outil garde la liste ouverte
            tmp.unlink(missing_ok=True)
            path.write_text(text, encoding="utf-8")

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
        # « .restauration-… » / « .ancien-… » : dossiers de passage d'une restauration de session
        return sorted((p.name for p in base.iterdir() if not p.name.startswith(".") and (p / "state.json").exists()),
                      key=natural)


# ── La box a une nouvelle adresse ─────────────────────────────────────────────

# Ce qui raconte le passé garde l'ancienne adresse
_PAST_FIELDS = {"journal", "notes", "ai_notes", "ai_steps", "privesc", "proofs", "lesson"}


def address_swapper(old: str, new: str):
    """Remplace l'adresse entière seulement : 10.10.10.5 ne touche ni 10.10.10.50 ni admin.box.htb."""
    pattern = re.compile(rf"(?<![\w.-]){re.escape(old)}(?![\w-]|\.[\w-])", re.I)
    return lambda text: pattern.sub(lambda _m: new, text)


def retarget(state: State, new: str) -> None:
    """Passe tout ce qui vise la cible (services, résultats, URLs, scope, quêtes cochées) à `new`."""
    swap_text = address_swapper(state.target, new)

    def swap(value):
        if isinstance(value, str):
            return swap_text(value)
        if isinstance(value, list):
            return [swap(x) for x in value]
        if isinstance(value, dict):
            return {swap(k): v if k in _PAST_FIELDS else swap(v) for k, v in value.items()}
        if is_dataclass(value):
            for name in _field_names(type(value)) - _PAST_FIELDS:
                setattr(value, name, swap(getattr(value, name)))
        return value

    for name in _field_names(State) - _PAST_FIELDS - {"name", "mission", "via"}:
        setattr(state, name, swap(getattr(state, name)))
    state.target = new
    if not host_in_scope(new, state.scope):
        state.scope.append(new)
    state.scope = list(dict.fromkeys(state.scope))


# ── Envoi à l'interface ───────────────────────────────────────────────────────

def only_new_findings(findings: list[dict], known: str = "") -> dict:
    """
    Résultats à envoyer. `known` est l'étiquette (findings_tag) de la liste que l'interface a déjà :
    si elle est toujours le début de la liste, seule la suite part, avec sa position (findings_from).
    Au moindre changement dans les anciens résultats, tout repart.
    """
    count = known.split("-", 1)[0]
    n = int(count) if count.isascii() and count.isdigit() and len(count) < 10 else 0
    n = n if n <= len(findings) else 0
    head, tail = findings[:n], findings[n:]
    digest = hashlib.sha256(json.dumps(head)[1:-1].encode())
    same = n > 0 and known == f"{n}-{digest.hexdigest()}"
    # La même étiquette que si toute la liste était écrite d'un coup, sans la relire deux fois
    digest.update(((", " if head and tail else "") + json.dumps(tail)[1:-1]).encode())
    out = {"findings": tail if same else findings, "findings_tag": f"{len(findings)}-{digest.hexdigest()}"}
    return {**out, "findings_from": n} if same else out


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


# Ce que nmap écrit d'un service quand il reconnaît le système : « Ubuntu Linux », « for_Windows »…
LINUX_RE = re.compile(r"linux|ubuntu|debian|raspbian|centos|red ?hat|fedora|alpine|\bsamba\b", re.I)
WINDOWS_RE = re.compile(r"windows|microsoft", re.I)
# Kerberos, catalogue global, RPC Windows, WinRM : un Windows, ou un domaine (même servi par Samba)
WINDOWS_PORTS = {88, 135, 464, 593, 3268, 3269, 5985, 5986}


def linux_only(state: State) -> bool:
    """
    Vrai si la cible est reconnue comme Linux : l'Active Directory n'a alors rien à faire dans sa
    progression. Au moindre signe de Windows ou de domaine, ou si une des machines d'une cible
    réseau n'est pas identifiée, la réponse est non.
    """
    marks: dict[str, str] = {}
    for s in state.services:
        if s.port in WINDOWS_PORTS:
            return False
        marks[s.host] = " ".join([marks.get(s.host, ""), s.product, s.version, s.extrainfo, *s.cpe])
    return bool(marks) and all(LINUX_RE.search(m) and not WINDOWS_RE.search(m) for m in marks.values())


def serves_domain(state: State, ip: str, domain: str = "") -> bool:
    """
    Vrai si le domaine désigne cette machine : ses URLs passent alors sur le nom. Sur une cible
    réseau (10.0.0.0/24), une seule machine le porte ; les autres gardent leur IP, sinon tous les
    sites auraient la même URL.
    """
    domain = (domain or state.domain).lower()
    if not domain:
        return False
    target = _network(state.target)
    if target is None or target.num_addresses == 1:
        return target is None or _network(ip) == target
    owner = next((h.ip for h in state.hostnames if h.name.lower() == domain), None)
    if owner is not None:
        return ip == owner
    return {s.host for s in state.services} == {ip}        # une seule machine connue : c'est elle


def apply_domain(state: State, domain: str) -> None:
    """Définit le domaine : il entre dans le scope et les URLs web passent sur le nom."""
    from chocoscan.parsers.nmap import is_http, service_url
    state.domain = domain
    if domain and domain not in state.scope:
        state.scope.append(domain)
    if domain:
        state.urls = list(dict.fromkeys(
            [service_url(s, domain) for s in state.services if is_http(s) and serves_domain(state, s.host)]
            + state.urls))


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
        if (not name or not HOST_RE.match(name) or ("." not in name and not n.single) or name.startswith("*")
                or name == "localhost" or name.endswith(".localdomain") or _is_ip(name)
                or not _is_ip(n.ip)):
            continue
        cur = index.get((name, n.ip))
        if cur is None:
            cur = HostName(name=name, ip=n.ip, source=n.source, kind=n.kind, single="." not in name)
            state.hostnames.append(cur)
            index[(name, n.ip)] = cur
            added += 1
        elif n.kind == "domain" and cur.kind != "domain":
            cur.kind, cur.source = "domain", n.source
        elif n.source.startswith("redirection") and n.source not in cur.source.split(", "):
            cur.source += f", {n.source}"        # nom déjà connu (LDAP…) : le port qui y renvoie compte aussi
    return added


def merge_subdomains(state: State, names) -> int:
    """Ajoute les sous-domaines dans le scope (et pas exclus) ; renvoie combien sont nouveaux."""
    known = set(state.subdomains)
    added = 0
    for n in names:
        name = str(n).strip().rstrip(".").lower()
        if (not name or name in known or not HOST_RE.match(name) or "." not in name or _is_ip(name)
                or not host_in_scope(name, state.scope, state.exclude) or len(state.subdomains) >= MAX_SUBDOMAINS):
            continue
        known.add(name)
        state.subdomains.append(name)
        added += 1
    state.subdomains.sort()
    return added


# Fuzzing de répertoires : la même page vue par deux de ces outils est un seul résultat
FUZZ_SOURCES = ("ffuf", "gobuster", "feroxbuster")


def _finding_key(f: Finding) -> tuple:
    if f.source in FUZZ_SOURCES:
        return ("fuzz", f.title, f.url)
    if f.source == "dalfox":            # la preuve porte un marqueur aléatoire, différent à chaque scan
        return ("dalfox", f.title)
    # Hôte et port : sur un réseau, « http-vuln-x sur le port 80 » peut toucher plusieurs machines
    return (f.source, f.title, f.url, f.host, f.port)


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

    known_urls = set(state.urls)
    state.urls += [u for u in dict.fromkeys(urls) if u not in known_urls]

    seen = {_finding_key(f): f for f in state.findings}
    for f in findings:
        old = seen.setdefault(_finding_key(f), f)
        if old is f:
            state.findings.append(f)
        else:                                 # déjà connu : on complète seulement ce qui manquait
            old.job = old.job or f.job
            old.proofs = old.proofs or f.proofs


MAX_WEBAPPS = 300


def merge_webapps(state: State, apps) -> int:
    """Ajoute les applis web reconnues (clé : hôte, port, produit NVD). Renvoie le nombre de nouvelles
    ou dont la version a changé (une nouvelle version mérite une nouvelle recherche de CVE)."""
    index = {(a.host, a.port, a.cpe): a for a in state.webapps}
    changed = 0
    for app in apps:
        old = index.get((app.host, app.port, app.cpe))
        if old is None:
            if len(state.webapps) >= MAX_WEBAPPS:
                continue
            index[(app.host, app.port, app.cpe)] = app
            state.webapps.append(app)
            changed += 1
        elif app.version and app.version != old.version:
            # webver interroge l'appli elle-même : plus fiable qu'une bannière
            if old.source == "webver" and app.source != "webver":
                continue
            old.version, old.source, old.url, old.extra = app.version, app.source, app.url, app.extra or old.extra
            changed += 1
    state.webapps.sort(key=lambda a: (a.host, a.port, a.name.lower()))
    return changed
