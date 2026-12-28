"""« chocoscan update » : la dernière version depuis GitHub, réinstallée. Sans sudo, avec ou sans clone."""
from __future__ import annotations

import json
import shlex
import shutil
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import url2pathname

from chocoscan import installer, version
from chocoscan.winsupport import WINDOWS

PACKAGE = Path(__file__).resolve().parent
REPO = "Mathys-CASTELLA/ChocoScan"
ZIP = f"https://github.com/{REPO}/archive/refs/heads/main.zip"


def _installed_from() -> Path | None:
    """Le dossier donné à « pipx install . » (pip le note dans direct_url.json)."""
    try:
        url = json.loads(distribution("chocoscan").read_text("direct_url.json") or "{}").get("url", "")
    except (PackageNotFoundError, ValueError):
        return None
    return Path(url2pathname(urlparse(url).path)) if url.startswith("file:") else None


def source_dir(explicit: str = "") -> Path | None:
    """Le clone de ChocoScan à mettre à jour : --source, sinon celui de l'installation."""
    candidates = [Path(explicit).expanduser()] if explicit else [_installed_from(), PACKAGE.parent]
    for path in candidates:
        if path and (path / ".git").exists() and (path / "pyproject.toml").is_file() and (path / "chocoscan").is_dir():
            return path.resolve()
    return None


def reinstall_command(source: Path | None) -> list[str] | None:
    """Comment remettre l'installation à jour, depuis le clone ou sinon depuis GitHub.
    None si ChocoScan tourne depuis le clone sans y être installé."""
    if source and PACKAGE == source / "chocoscan":
        # « pip install -e . » : le code suit le clone, mais pas une dépendance ajoutée depuis
        return [sys.executable, "-m", "pip", "install", "-e", str(source)] if _installed_from() == source else None
    if (Path(sys.prefix) / "pipx_metadata.json").is_file():   # pipx signe ses environnements
        # Sans --force, pipx garde la version déjà installée, même avec un dossier tout neuf
        return ["pipx", "install", "--force", str(source or ZIP)]
    return [sys.executable, "-m", "pip", "install", "--force-reinstall", str(source or ZIP)]


def github_news(commit: str) -> list[str] | None:
    """Ce qui a changé sur GitHub depuis `commit`, du plus récent au plus ancien. None si GitHub ne sait pas le dire."""
    try:
        commits = installer._get(f"{installer.API}/repos/{REPO}/compare/{commit}...main", limit=50_000_000)["commits"]
    except (OSError, ValueError):                             # pas de réseau, limite de GitHub, commit inconnu
        return None
    return [c["commit"]["message"].splitlines()[0] for c in reversed(commits) if len(c["parents"]) < 2]


def _git(source: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(source), *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace").stdout.strip()


def _pull(source: Path) -> None:
    print(f"Mise à jour de {source} (branche {_git(source, 'rev-parse', '--abbrev-ref', 'HEAD')})")
    before = _git(source, "rev-parse", "HEAD")
    # --ff-only : jamais de fusion surprise par-dessus tes propres changements
    if subprocess.run(["git", "-C", str(source), "pull", "--ff-only"]).returncode:
        sys.exit("git pull a échoué (voir au-dessus) : rien n'a été réinstallé. Pour installer la version de GitHub "
                 "sans toucher à ce dossier : chocoscan update --github")
    news = _git(source, "log", "--oneline", "--no-merges", f"{before}..HEAD")
    print(f"\nNouveautés :\n{news}\n" if news else "Rien de nouveau sur GitHub.")


def cmd_update(args) -> None:
    source = None if args.github else source_dir(args.source)
    if args.source and source is None:
        sys.exit(f"{args.source} n'est pas un clone de ChocoScan.")
    if source and shutil.which("git"):
        _pull(source)
    elif (PACKAGE.parent / "pyproject.toml").is_file():       # lancé depuis un dossier dézippé, jamais installé
        sys.exit(f"ChocoScan tourne depuis {PACKAGE.parent}, sans être installé. Installe-le une fois : pipx install --force {ZIP}")
    else:                                                     # installé depuis un ZIP, ou clone effacé depuis
        source, here = None, version.installed()
        print(f"Mise à jour depuis GitHub (version installée : {version.label()})")
        news = github_news(here["commit"]) if here else None
        if news == []:
            print("✓ Tu as déjà la dernière version de la branche main.")
            return
        if news:
            print("\nNouveautés :\n" + "\n".join(f"- {title}" for title in news[:20])
                  + (f"\n… et {len(news) - 20} autres" if len(news) > 20 else "") + "\n")

    command = reinstall_command(source)
    if command is None:
        print("✓ ChocoScan tourne depuis ce dossier : rien à réinstaller. Relance-le.")
        return
    if WINDOWS and command[0] == "pipx" and not shutil.which("pipx"):
        command = ["py", "-m", *command]
    shown = shlex.join(command)
    if WINDOWS or not shutil.which(command[0]):   # Windows ne remplace pas un programme en cours
        print(f"Ferme ChocoScan puis lance : {shown}")
        return
    print(f"Réinstallation : {shown}")
    if subprocess.run(command).returncode:
        sys.exit(f"La réinstallation a échoué. Relance à la main : {shown}")
    print("✓ ChocoScan est à jour. Relance « chocoscan » : il propose de fermer celui qui est encore ouvert, "
          "resté à l'ancienne version.")


def add_parsers(sub) -> None:
    p = sub.add_parser("update", help="Récupère la dernière version depuis GitHub et la réinstalle")
    p.add_argument("--source", default="", help="dossier du clone de ChocoScan (trouvé tout seul d'habitude)")
    p.add_argument("--github", action="store_true", help="ignore le clone et installe directement la version de GitHub")
    p.set_defaults(func=cmd_update)
