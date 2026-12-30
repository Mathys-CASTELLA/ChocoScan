"""
Installation d'outils depuis un lien GitHub.

`plan(url)` interroge l'API GitHub et propose les méthodes possibles, dans
l'ordre de préférence. Chaque méthode est une commande (argv) que l'interface
affiche AVANT de la lancer comme un job normal. Rien n'est exécuté sans clic,
rien ne passe par sudo.

Le téléchargement d'une release se fait par ce même module, lancé en
sous-processus :  python -m chocoscan.installer release <url_asset> <nom>
"""

from __future__ import annotations

import io
import json
import os
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path

from chocoscan import winsupport
from chocoscan.registry import bin_dir, extra_path
from chocoscan.workspace import home_dir

REPO_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
ASSET_HOSTS = ("https://github.com/", "https://objects.githubusercontent.com/")
API = "https://api.github.com"
MAX_DEF_SIZE = 100_000
SKIP_EXT = (".deb", ".rpm", ".apk", ".sha256", ".sha512", ".md5", ".sig", ".asc", ".pem",
            ".txt", ".json", ".sbom", ".msi", ".dmg", ".pkg", ".7z")
OS_WORDS = ("windows", "win64", "win32", "_win_", "-win-") if winsupport.WINDOWS else ("linux",)
SYSTEM = "Windows" if winsupport.WINDOWS else "Linux"


@dataclass
class Method:
    kind: str            # release | pipx | go | cargo | clone
    label: str
    argv: list[str]
    binary: str = ""     # nom probable du binaire une fois installé

    def to_dict(self) -> dict:
        import shlex
        return {**asdict(self), "command": shlex.join(self.argv),
                "available": shutil.which(self.argv[0], path=extra_path()) is not None}


def parse_repo(url: str) -> tuple[str, str]:
    m = REPO_RE.match(url.strip())
    if not m:
        raise ValueError("Lien invalide : seuls les dépôts https://github.com/<auteur>/<outil> sont acceptés")
    return m.group(1), m.group(2)


def _get(url: str, raw: bool = False, limit: int = 2_000_000):
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json", "User-Agent": "chocoscan"})
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith(API):
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise ValueError("Dépôt ou fichier introuvable sur GitHub") from e
        if e.code in (403, 429) and url.startswith(API):
            raise ValueError("GitHub a refusé la requête. C'est souvent la limite de 60 requêtes/heure "
                             "sans jeton : relance ChocoScan avec GITHUB_TOKEN=<ton token>.") from e
        raise
    if len(data) > limit:
        raise ValueError("Réponse trop volumineuse")
    return data if raw else json.loads(data)


def _arch_words() -> tuple[str, ...]:
    m = platform.machine().lower()
    if m in ("aarch64", "arm64"):
        return ("arm64", "aarch64")
    return ("amd64", "x86_64", "x64", "64bit", "linux64", "win64")


def pick_asset(assets: list[dict], prefer: str = "") -> dict | None:
    """Choisit l'archive du système (Linux ou Windows) qui correspond au processeur. `prefer` départage
    une release qui en a plusieurs (ligolo-ng : « agent » et « proxy »)."""
    arch = _arch_words()
    best = None
    for a in assets:
        name = a.get("name", "").lower()
        if name.endswith(SKIP_EXT) or not any(w in name for w in OS_WORDS):
            continue
        if name.endswith(".exe") and not winsupport.WINDOWS:
            continue
        if not any(w in name for w in arch):
            continue
        score = 2 if name.endswith((".tar.gz", ".tgz", ".zip")) else 1
        if "musl" in name:
            score += 0.5          # binaires statiques, plus portables
        if prefer and prefer in name:
            score += 4
        if best is None or score > best[0]:
            best = (score, a)
    return best[1] if best else None


def plan(url: str) -> dict:
    owner, repo = parse_repo(url)
    info = _get(f"{API}/repos/{owner}/{repo}")
    clean_url = info["html_url"]
    branch = info.get("default_branch", "main")
    files = {f["name"] for f in _get(f"{API}/repos/{owner}/{repo}/contents/") if isinstance(f, dict)}
    methods: list[Method] = []

    # 1. Release avec un binaire Linux : le plus simple et le plus rapide
    try:
        rel = _get(f"{API}/repos/{owner}/{repo}/releases/latest")
        asset = pick_asset(rel.get("assets", []))
        if asset:
            methods.append(Method(
                "release", f"Binaire de la release {rel.get('tag_name', '')} ({asset['name']})",
                [sys.executable, "-m", "chocoscan.installer", "release",
                 asset["browser_download_url"], repo.lower()], binary=repo.lower()))
    except Exception:
        pass  # pas de release

    # 2. Projet Python
    if {"pyproject.toml", "setup.py"} & files:
        methods.append(Method("pipx", "Paquet Python (pipx)",
                              ["pipx", "install", f"git+{clean_url}"], binary=repo.lower()))
    # 3. Projet Go
    if "go.mod" in files:
        try:
            gomod = _get(f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/go.mod",
                         raw=True, limit=MAX_DEF_SIZE).decode()
            module = re.search(r"^module\s+(\S+)", gomod, re.M).group(1)
            target = module
            if "cmd" in files and "main.go" not in files:
                subs = [d["name"] for d in _get(f"{API}/repos/{owner}/{repo}/contents/cmd")
                        if d.get("type") == "dir"]
                if subs:
                    pick = repo.lower() if repo.lower() in subs else subs[0]
                    target = f"{module}/cmd/{pick}"
            methods.append(Method("go", "Module Go (go install)",
                                  ["go", "install", f"{target}@latest"],
                                  binary=target.rsplit("/", 1)[-1]))
        except Exception:
            pass
    # 4. Projet Rust
    if "Cargo.toml" in files:
        methods.append(Method("cargo", "Crate Rust (cargo install)",
                              ["cargo", "install", "--git", clean_url], binary=repo.lower()))
    # 5. Toujours possible : cloner le dépôt (scripts, wordlists, outils à lancer à la main)
    dest = home_dir() / "opt" / repo
    methods.append(Method("clone", f"Cloner le dépôt dans {dest}",
                          ["git", "clone", "--depth", "1", clean_url, str(dest)]))

    # Bonus : le dépôt fournit sa propre définition ChocoScan
    definition = None
    for name in ("chocoscan.yaml", "chocoscan.yml"):
        if name in files:
            try:
                definition = _get(f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{name}",
                                  raw=True, limit=MAX_DEF_SIZE).decode()
            except Exception:
                pass
            break

    return {
        "repo": f"{owner}/{repo}", "url": clean_url,
        "description": info.get("description") or "", "stars": info.get("stargazers_count", 0),
        "updated": info.get("pushed_at", ""), "archived": info.get("archived", False),
        "methods": [m.to_dict() for m in methods], "definition": definition,
        "suggested_id": re.sub(r"[^a-z0-9_.-]", "-", repo.lower())[:48],
    }


def fetch_definition(url: str) -> str:
    """Récupère un fichier YAML de définition (lien github.com/.../blob/... ou raw)."""
    url = url.strip()
    m = re.match(r"^https://github\.com/([^/]+)/([^/]+)/blob/(.+)$", url)
    if m:
        url = f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}"
    if not re.match(r"^https://(raw\.githubusercontent\.com|gist\.githubusercontent\.com)/", url):
        raise ValueError("Lien invalide : donne un fichier GitHub (github.com/.../blob/... ou raw)")
    return _get(url, raw=True, limit=MAX_DEF_SIZE).decode("utf-8")


# ── Installation d'une release (exécuté comme un job) ──────────────────────────

def _is_executable_candidate(member_name: str, data_head: bytes) -> bool:
    """Garde les binaires ELF et les scripts (#!), ou les .exe sous Windows ; ignore README, LICENSE…"""
    if winsupport.WINDOWS:
        return data_head.startswith(b"MZ") and member_name.lower().endswith(".exe")
    return data_head.startswith(b"\x7fELF") or data_head.startswith(b"#!")


def install_release(asset_url: str, name: str, *, exact: bool = False) -> list[Path]:
    """Installe les exécutables d'une archive. `exact` : un binaire seul prend le nom `name`, celui que
    ChocoScan cherche, quel que soit son nom d'origine."""
    if not asset_url.startswith(ASSET_HOSTS):
        raise SystemExit("URL d'archive refusée (seul github.com est accepté)")
    print(f"Téléchargement de {asset_url}", flush=True)
    req = urllib.request.Request(asset_url, headers={"User-Agent": "chocoscan"})
    with urllib.request.urlopen(req, timeout=120) as r:
        payload = r.read(300_000_000)
    print(f"{len(payload) // 1024} Ko reçus", flush=True)

    found: dict[str, bytes] = {}
    lower = asset_url.lower()
    if lower.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".tar")):
        with tarfile.open(fileobj=io.BytesIO(payload)) as tar:
            for m in tar.getmembers():
                if m.isfile() and m.size > 0:
                    data = tar.extractfile(m).read()
                    if _is_executable_candidate(m.name, data[:4]):
                        found[Path(m.name).name] = data
    elif lower.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(payload)) as z:
            for info in z.infolist():
                if not info.is_dir():
                    data = z.read(info)
                    if _is_executable_candidate(info.filename, data[:4]):
                        found[Path(info.filename).name] = data
    elif lower.endswith(".gz"):
        import gzip
        found[name] = gzip.decompress(payload)
    else:
        found[name + (".exe" if winsupport.WINDOWS else "")] = payload

    if not found:
        raise SystemExit("Aucun exécutable trouvé dans l'archive")
    target_dir = bin_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for fname, data in found.items():
        # Nom sûr : pas de chemin, pas de fichier caché
        safe = re.sub(r"[^A-Za-z0-9_.+-]", "_", fname).lstrip(".") or name
        # Archive à un seul binaire nommé "outil_linux_amd64" -> on l'appelle "outil"
        if len(found) == 1 and (exact or re.search(r"linux|windows|amd64|x86_64|arm64|\d+\.\d+", safe.lower())):
            safe = name
        if winsupport.WINDOWS and not safe.lower().endswith(".exe"):
            safe += ".exe"                       # Windows ne lance que ce qu'il reconnaît
        dest = target_dir / safe
        with tempfile.NamedTemporaryFile(dir=target_dir, delete=False) as tmp:
            tmp.write(data)
        os.chmod(tmp.name, os.stat(tmp.name).st_mode | stat.S_IXUSR | stat.S_IXGRP)
        os.replace(tmp.name, dest)
        print(f"Installé : {dest}", flush=True)
        written.append(dest)
    print(f"\nAjoute {target_dir} à ton PATH pour l'utiliser hors de ChocoScan.", flush=True)
    return written


def install_latest(repo_url: str, name: str) -> list[Path]:
    """Binaire Linux (ou Windows) de la dernière release d'un dépôt GitHub -> ~/.chocoscan/bin/<nom>."""
    owner, repo = parse_repo(repo_url)
    print(f"Recherche de la dernière release de {owner}/{repo}", flush=True)
    try:
        rel = _get(f"{API}/repos/{owner}/{repo}/releases/latest")
    except ValueError as e:
        raise SystemExit(str(e))
    asset = pick_asset(rel.get("assets", []), prefer=name.rpartition("-")[2].lower() if "-" in name else "")
    if asset is None:
        raise SystemExit(f"Pas de binaire {SYSTEM} ({platform.machine()}) dans la release {rel.get('tag_name', '')}")
    print(f"Release {rel.get('tag_name', '')} : {asset['name']}", flush=True)
    return install_release(asset["browser_download_url"], name, exact=True)


def install_git(url: str, name: str) -> Path:
    """Clone un dépôt dans ~/.chocoscan/opt et rend son script `name` accessible depuis ~/.chocoscan/bin."""
    dest = home_dir() / "opt" / url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
    if (dest / ".git").is_dir():
        argv = ["git", "-C", str(dest), "pull", "--ff-only"]
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        argv = ["git", "clone", "--depth", "1", url, str(dest)]
    print(f"Récupération de {url} (ça peut prendre quelques minutes)", flush=True)
    if subprocess.run(argv).returncode:
        raise SystemExit("git a échoué : regarde le message ci-dessus")
    script = next((f for f in (dest / name, dest / f"{name}.py") if f.is_file()), None)
    if script is None:
        raise SystemExit(f"{name} est introuvable dans le dépôt")
    if name == "searchsploit":           # sa configuration cherche la base dans /opt/exploitdb
        rc = dest / ".searchsploit_rc"
        rc.write_text(rc.read_text(encoding="utf-8").replace('"/opt/exploitdb"', f'"{dest}"'), encoding="utf-8")
    bin_dir().mkdir(parents=True, exist_ok=True)
    link = bin_dir() / name
    link.unlink(missing_ok=True)
    if script.suffix == ".py":           # rien ne garantit son droit d'exécution ni sa première ligne #!
        link.write_text(f'#!/bin/sh\nexec python3 {shlex.quote(str(script))} "$@"\n', encoding="utf-8")
        link.chmod(0o755)
    else:
        link.symlink_to(script)
    print(f"Installé : {link}", flush=True)
    return link


def _main(argv: list[str]) -> None:
    if len(argv) == 3 and argv[0] == "release":
        install_release(argv[1], argv[2])
    elif len(argv) == 3 and argv[0] == "latest":
        install_latest(argv[1], argv[2])
    elif len(argv) == 3 and argv[0] == "git":
        install_git(argv[1], argv[2])
    else:
        raise SystemExit("usage : python -m chocoscan.installer release <url> <nom> | latest <dépôt> <nom> | git <dépôt> <nom>")


if __name__ == "__main__":
    _main(sys.argv[1:])
