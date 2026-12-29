"""
Wordlists : savoir lesquelles sont sur la machine, et télécharger celles qui manquent.

Kali les a dans /usr/share/seclists et /usr/share/wordlists ; une autre
distribution, Windows ou une installation neuve n'en a souvent aucune. Les
listes connues (SecLists, rockyou, statistically-likely-usernames) se
téléchargent dans ~/.chocoscan/wordlists, sans sudo, et deviennent la valeur
par défaut des outils quand la liste configurée est absente.

Le téléchargement tourne comme un job (sortie dans la console) :
    python -m chocoscan.wordlists download <id> [<id>…]
"""

from __future__ import annotations

import gzip
import os
import shutil
import signal
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

from chocoscan import winsupport
from chocoscan.workspace import home_dir

SECLISTS = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
SOURCES = ("https://raw.githubusercontent.com/danielmiessler/SecLists/",
           "https://raw.githubusercontent.com/insidetrust/statistically-likely-usernames/")
MAX_DOWNLOAD = 300_000_000

KINDS = {
    "dirs": "Répertoires et fichiers web",
    "vhosts": "Sous-domaines et vhosts",
    "users": "Noms d'utilisateur",
    "passwords": "Mots de passe",
}
# Variable des outils (tools.yaml) -> type de liste
VARIABLES = {"wordlist_dirs": "dirs", "wordlist_vhosts": "vhosts",
             "wordlist_users": "users", "wordlist_passwords": "passwords"}


def _sec(rel: str) -> dict:
    return {"url": SECLISTS + rel, "paths": ["/usr/share/seclists/" + rel]}


# Noms composés : les listes de sous-domaines courants ont « dev » et « portal », rarement « dev-portal »
_STAGES = ("dev develop staging stage stg test testing qa uat preprod prod beta demo old new backup internal int external "
           "ext admin legacy v1 v2").split()
_SERVICES = """
access accounts admin analytics api app apps assets auth backend backup billing blog board bot build cache calendar
careers catalog cdn chat ci client clients cloud cms code connect console content control crm customer customers dashboard
data db deploy desk dev devops docs download employee erp events exchange feedback files finance forms forum frontend
gateway git gitea gitlab grafana graphql health help helpdesk hr hub id identity images inventory intranet invoice jenkins
jira jobs kb kibana lab ldap learn login logs mail manage manager marketing media mobile monitor monitoring mysql news
notes office orders panel partner partners payment payments portal print project projects proxy public registry remote repo
report reports reviews sales search secure server service services sftp share shop site sso stats status storage store
support survey system teamcity ticket tickets time tools tracker training upload uploads user users vault vendor vpn web
webmail wiki work workspace
""".split()


def compound_names() -> bytes:
    """dev-portal, portal-dev… : chaque service avec chaque environnement, dans les deux sens."""
    pairs = ((a, b) for service in _SERVICES for stage in _STAGES if service != stage
             for a, b in ((stage, service), (service, stage)))
    return "".join(f"{name}\n" for name in dict.fromkeys(f"{a}-{b}" for a, b in pairs)).encode()


CATALOG: list[dict] = [
    # ── Répertoires web ──
    {"id": "raft-medium-directories", "kind": "dirs", "file": "raft-medium-directories.txt", "size": 250_427,
     "label": "raft-medium-directories", "desc": "30 000 répertoires : le bon compromis, par défaut",
     **_sec("Discovery/Web-Content/raft-medium-directories.txt")},
    {"id": "common", "kind": "dirs", "file": "common.txt", "size": 38_536,
     "label": "common.txt", "desc": "4 700 entrées : un premier passage en quelques secondes",
     **_sec("Discovery/Web-Content/common.txt")},
    {"id": "raft-small-words", "kind": "dirs", "file": "raft-small-words.txt", "size": 348_619,
     "label": "raft-small-words", "desc": "43 000 mots : fichiers et répertoires, avec des extensions (-x / -e)",
     **_sec("Discovery/Web-Content/raft-small-words.txt")},
    {"id": "raft-large-directories", "kind": "dirs", "file": "raft-large-directories.txt", "size": 541_998,
     "label": "raft-large-directories", "desc": "62 000 répertoires : quand la medium n'a rien donné",
     **_sec("Discovery/Web-Content/raft-large-directories.txt")},
    {"id": "directory-list-2.3-medium", "kind": "dirs", "file": "directory-list-2.3-medium.txt", "size": 1_979_956,
     "label": "directory-list-2.3-medium (DirBuster)", "desc": "220 000 entrées : longue, très utilisée sur HTB",
     "url": SECLISTS + "Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt",
     "paths": ["/usr/share/seclists/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt",
               "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
               "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
               "/usr/share/dirbuster/wordlists/directory-list-2.3-medium.txt"]},
    # ── Sous-domaines et vhosts ──
    {"id": "subdomains-5000", "kind": "vhosts", "file": "subdomains-top1million-5000.txt", "size": 30_075,
     "label": "subdomains-top1million-5000", "desc": "5 000 noms : suffit pour la plupart des box, par défaut",
     **_sec("Discovery/DNS/subdomains-top1million-5000.txt")},
    {"id": "subdomains-20000", "kind": "vhosts", "file": "subdomains-top1million-20000.txt", "size": 135_562,
     "label": "subdomains-top1million-20000", "desc": "20 000 noms",
     **_sec("Discovery/DNS/subdomains-top1million-20000.txt")},
    {"id": "subdomains-110000", "kind": "vhosts", "file": "subdomains-top1million-110000.txt", "size": 1_311_067,
     "label": "subdomains-top1million-110000", "desc": "110 000 noms : bug bounty, recherche large",
     **_sec("Discovery/DNS/subdomains-top1million-110000.txt")},
    {"id": "noms-composes", "kind": "vhosts", "file": "noms-composes.txt", "size": len(compound_names()),
     "label": "Noms composés", "desc": "dev-portal, api-staging… : absents des listes classiques, à passer juste après",
     "make": compound_names},          # fabriquée ici, rien à télécharger
    {"id": "n0kovo", "kind": "vhosts", "file": "n0kovo_subdomains.txt", "size": 51_558_245,
     "label": "n0kovo_subdomains", "desc": "3 millions de noms : très long, quand les autres listes n'ont rien donné",
     **_sec("Discovery/DNS/n0kovo_subdomains.txt")},
    # ── Utilisateurs ──
    {"id": "jsmith", "kind": "users", "file": "jsmith.txt", "size": 387_861,
     "label": "jsmith (statistically-likely)", "desc": "48 000 logins au format AD le plus courant (jsmith) : idéal pour kerbrute",
     "url": "https://raw.githubusercontent.com/insidetrust/statistically-likely-usernames/master/jsmith.txt",
     "paths": ["/usr/share/statistically-likely-usernames/jsmith.txt"]},
    {"id": "names", "kind": "users", "file": "names.txt", "size": 75_280,
     "label": "names.txt", "desc": "10 000 prénoms (logins du type « john »)",
     **_sec("Usernames/Names/names.txt")},
    {"id": "top-usernames", "kind": "users", "file": "top-usernames-shortlist.txt", "size": 112,
     "label": "top-usernames-shortlist", "desc": "17 comptes classiques (root, admin, test…)",
     **_sec("Usernames/top-usernames-shortlist.txt")},
    {"id": "xato-usernames", "kind": "users", "file": "xato-net-10-million-usernames.txt", "size": 85_241_890,
     "label": "xato-net-10-million-usernames", "desc": "8 millions de logins : très long, par défaut pour kerbrute",
     **_sec("Usernames/xato-net-10-million-usernames.txt")},
    # ── Mots de passe ──
    {"id": "rockyou", "kind": "passwords", "file": "rockyou.txt", "size": 53_291_283,
     "label": "rockyou.txt", "desc": "14 millions de mots de passe : la référence des CTF, par défaut (archive de 53 Mo, 134 Mo une fois extraite)",
     "url": SECLISTS + "Passwords/Leaked-Databases/rockyou.txt.tar.gz",
     "paths": ["/usr/share/wordlists/rockyou.txt", "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt"],
     # Kali livre rockyou compressé : on le décompresse plutôt que de le retélécharger
     "gz": ["/usr/share/wordlists/rockyou.txt.gz"]},
    {"id": "rockyou-75", "kind": "passwords", "file": "rockyou-75.txt", "size": 478_936,
     "label": "rockyou-75", "desc": "60 000 mots de passe tirés de rockyou : rapide",
     **_sec("Passwords/Leaked-Databases/rockyou-75.txt")},
    {"id": "10k-most-common", "kind": "passwords", "file": "10k-most-common.txt", "size": 73_026,
     "label": "10k-most-common", "desc": "10 000 mots de passe les plus courants : spraying, essais rapides",
     **_sec("Passwords/Common-Credentials/10k-most-common.txt")},
    {"id": "top-passwords", "kind": "passwords", "file": "top-passwords-shortlist.txt", "size": 194,
     "label": "top-passwords-shortlist", "desc": "25 mots de passe à tester en premier",
     **_sec("Passwords/Common-Credentials/top-passwords-shortlist.txt")},
]
BY_ID = {w["id"]: w for w in CATALOG}


def local_dir() -> Path:
    return home_dir() / "wordlists"


def _host_path(path: str) -> Path:
    """Sous Windows, /usr/share/seclists/… se cherche dans ~/tools/SecLists/… (comme pour les outils natifs)."""
    if winsupport.WINDOWS:
        from chocoscan.registry import windows_path
        return Path(windows_path(path))
    return Path(path)


def locate(entry: dict) -> str | None:
    """Chemin de la liste sur cette machine (paquet système, ~/tools sous Windows, ou copie téléchargée)."""
    for p in entry.get("paths", []):
        hp = _host_path(p)
        if hp.is_file():
            return str(hp)
    own = local_dir() / entry["file"]
    if make := entry.get("make"):
        try:
            if not own.is_file() or own.stat().st_size != entry["size"]:      # absente, ou d'une version d'avant
                own.parent.mkdir(parents=True, exist_ok=True)
                own.write_bytes(make())
        except OSError:
            return None
    return str(own) if own.is_file() else None


def gz_source(entry: dict) -> str | None:
    for p in entry.get("gz", []):
        hp = _host_path(p)
        if hp.is_file():
            return str(hp)
    return None


def entry_for_path(value: str) -> dict | None:
    """L'entrée du catalogue dont `value` est un des emplacements connus (même nom de fichier)."""
    name = Path(value.replace("\\", "/")).name
    for e in CATALOG:
        if name == e["file"] or any(Path(p).name == name for p in e.get("paths", [])):
            return e
    return None


def exists(value: str) -> bool:
    # « ~/listes/x.txt » tapé à la main : l'outil le reçoit déplié (build_argv), on vérifie pareil
    # /dev/null, un tube nommé, /dev/stdin : acceptés (pas un dossier, et ça existe)
    p = _host_path(os.path.expanduser(value)) if value else None
    return bool(p) and p.exists() and not p.is_dir()


def resolve(value: str) -> str:
    """
    Valeur d'une variable wordlist_* : si le fichier configuré n'existe pas mais que la
    même liste est ailleurs sur la machine (téléchargée par ChocoScan, ~/tools…), on prend
    celle-là. Sinon la valeur reste telle quelle (l'outil dira qu'elle manque).
    """
    if not value or exists(value):
        return value
    entry = entry_for_path(value)
    found = locate(entry) if entry else None
    return found or value


def resolve_defaults(defaults: dict[str, str]) -> dict[str, str]:
    return {k: resolve(v) if k in VARIABLES else v for k, v in defaults.items()}


def status(defaults: dict[str, str] | None = None) -> dict:
    items = []
    for e in CATALOG:
        path = locate(e)
        items.append({k: e[k] for k in ("id", "kind", "file", "size", "label", "desc")} | {
            "path": path, "present": bool(path), "gz": None if path else gz_source(e)})
    defaults = defaults or {}
    used = {}
    for var, kind in VARIABLES.items():
        value = defaults.get(var, "")
        entry = entry_for_path(value) if value else None
        used[var] = {"kind": kind, "value": resolve(value), "present": exists(resolve(value)),
                     "id": entry["id"] if entry else None}
    return {"dir": str(local_dir()), "kinds": KINDS, "variables": used, "items": items}


def check_values(values: dict[str, str]) -> list[str]:
    """Avertissements pour les wordlists absentes d'une commande (aperçu du lancement)."""
    out = []
    for var, value in values.items():
        if var in VARIABLES and value and not exists(value):
            entry = entry_for_path(value)
            here = locate(entry) if entry else None
            if here:
                hint = f". La même liste est sur ta machine : {here}"
            elif entry:
                hint = f". Télécharge « {entry['label']} » avec le bouton ⬇ à côté du champ."
            else:
                hint = ". Choisis-en une autre dans la liste du champ."
            out.append(f"Wordlist introuvable : {value}{hint}")
    return out


def check_or_refuse(values: dict[str, str]) -> None:
    """
    Avant de lancer : une wordlist absente fait sortir ffuf / gobuster avec leur aide
    (rc=1, message noyé). On refuse plutôt le job avec la raison et le bon chemin.
    """
    problems = check_values(values)
    if problems:
        raise ValueError(" ".join(problems))


# ── Téléchargement (exécuté comme un job) ─────────────────────────────────────

def _fmt(n: float) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f} Mo"
    return f"{n / 1000:.0f} Ko" if n >= 1000 else f"{n:.0f} o"


def _fetch(url: str, dest: Path) -> None:
    if not url.startswith(SOURCES):
        raise SystemExit("Source refusée")
    req = urllib.request.Request(url, headers={"User-Agent": "chocoscan"})
    with urllib.request.urlopen(req, timeout=60) as r:
        try:
            total = int(r.headers.get("Content-Length") or 0)
        except ValueError:
            total = 0
        if total > MAX_DOWNLOAD:
            raise SystemExit(f"Fichier trop gros ({_fmt(total)})")
        got, step = 0, 0
        with open(dest, "wb") as f:
            while chunk := r.read(1 << 16):
                got += len(chunk)
                if got > MAX_DOWNLOAD:
                    raise SystemExit("Téléchargement interrompu : fichier trop gros")
                f.write(chunk)
                pct = got * 100 // total if total else 0
                if total and pct >= step:
                    print(f"  {pct:3d} %  {_fmt(got)} / {_fmt(total)}", flush=True)
                    step = pct + 10
    if total and got != total:
        raise SystemExit(f"Téléchargement incomplet ({_fmt(got)} sur {_fmt(total)})")


def _extract_member(archive: Path, member: str, dest: Path) -> None:
    """Extrait UN fichier ordinaire d'une archive tar.gz, sans jamais écrire ailleurs que dest."""
    with tarfile.open(archive, "r:gz") as tar:
        m = next((m for m in tar.getmembers() if m.isfile() and Path(m.name).name == member), None)
        if m is None:
            raise SystemExit(f"{member} absent de l'archive")
        with tar.extractfile(m) as src, open(dest, "wb") as out:
            shutil.copyfileobj(src, out, 1 << 20)


def download(wid: str) -> Path:
    entry = BY_ID.get(wid)
    if entry is None:
        raise SystemExit(f"Wordlist inconnue : {wid} (connues : {', '.join(BY_ID)})")
    target = local_dir()
    target.mkdir(parents=True, exist_ok=True)
    dest = target / entry["file"]
    already = locate(entry)
    if already:
        print(f"Déjà présente : {already}", flush=True)
        return Path(already)
    with tempfile.TemporaryDirectory(dir=target) as tmpd:
        tmp = Path(tmpd) / "part"
        gz = gz_source(entry)
        if gz:
            print(f"Décompression de {gz} (déjà sur ta machine)", flush=True)
            with gzip.open(gz, "rb") as src, open(tmp, "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
        else:
            print(f"Téléchargement de {entry['label']} ({_fmt(entry['size'])})\n  {entry['url']}", flush=True)
            if entry["url"].endswith(".tar.gz"):
                arch = Path(tmpd) / "archive.tar.gz"
                _fetch(entry["url"], arch)
                print("Extraction de l'archive", flush=True)
                _extract_member(arch, entry["file"], tmp)
            else:
                _fetch(entry["url"], tmp)
        os.replace(tmp, dest)
    with open(dest, "rb") as f:
        lines = sum(1 for _ in f)
    print(f"✓ {dest} ({lines:,} lignes)".replace(",", " "), flush=True)
    return dest


def _stop(signum, frame):
    # « Arrêter » envoie SIGTERM : sans ça, Python quitte sans nettoyer le dossier
    # temporaire (jusqu'à 190 Mo à moitié téléchargés restaient dans ~/.chocoscan/wordlists).
    # KeyboardInterrupt, et pas SystemExit, pour ne pas passer à la liste suivante.
    raise KeyboardInterrupt


def _main(argv: list[str], handle_sigterm: bool = False) -> None:
    if handle_sigterm and hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _stop)
    if len(argv) >= 2 and argv[0] == "download":
        failed = []
        for wid in argv[1:]:
            try:
                download(wid)
            except (SystemExit, OSError, tarfile.TarError, EOFError, ValueError) as e:
                print(f"✗ {wid} : {e}", flush=True)
                failed.append(wid)
        if failed:
            raise SystemExit(1)
    else:
        raise SystemExit("usage : python -m chocoscan.wordlists download <id> [<id>…]")


if __name__ == "__main__":
    _main(sys.argv[1:], handle_sigterm=True)
