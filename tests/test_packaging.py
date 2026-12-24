"""Le paquet installé (pipx install .) contient bien tous les fichiers de données."""

import fnmatch
import subprocess
from pathlib import Path

import pytest

from ui_source import SCRIPTS, STATIC

tomllib = pytest.importorskip("tomllib")          # Python 3.11+

ROOT = Path(__file__).resolve().parent.parent


def test_every_data_file_is_packaged():
    conf = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    patterns = conf["tool"]["setuptools"]["package-data"]["chocoscan"]
    packages = conf["tool"]["setuptools"]["packages"]
    # Fichiers suivis par git (pas les caches ni les fichiers locaux)
    tracked = subprocess.run(["git", "ls-files", "chocoscan"], cwd=ROOT, capture_output=True, text=True,
                             check=True).stdout.split()
    missing = []
    for name in tracked:
        rel = name.removeprefix("chocoscan/")
        if rel.endswith(".py"):
            dotted = ".".join(["chocoscan", *Path(rel).parts[:-1]])
            if dotted not in packages:
                missing.append(rel)
        elif not any(fnmatch.fnmatch(rel, p) for p in patterns):
            missing.append(rel)
    assert missing == [], f"absents du paquet : {missing}"


def test_every_script_is_loaded_by_the_page():
    """Un fichier oublié dans index.html ne se verrait qu'au clic, dans le navigateur."""
    files = sorted(f"js/{p.name}" for p in (STATIC / "js").glob("*.js"))
    assert sorted(SCRIPTS) == files
    assert SCRIPTS[0] == "js/base.js" and SCRIPTS[-1] == "js/start.js"
