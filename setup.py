"""Note dans le paquet installé le commit d'où il vient (chocoscan --version). Tout le reste est dans pyproject.toml."""
import subprocess
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

ROOT = Path(__file__).resolve().parent


class BuildPy(build_py):
    def run(self):
        super().run()
        if self.editable_mode or not (ROOT / ".git").exists():      # un ZIP de GitHub est déjà rempli
            return
        try:
            stamp = subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%H %cs"],
                                   capture_output=True, text=True).stdout.strip()
        except OSError:                                             # git n'est pas installé
            return
        if stamp:
            # Depuis la source, pas depuis build/ : une construction précédente y a laissé son propre commit
            source = (ROOT / "chocoscan" / "version.py").read_text(encoding="utf-8")
            (Path(self.build_lib) / "chocoscan" / "version.py").write_text(
                source.replace("$Format:%H %cs$", stamp), encoding="utf-8")


setup(cmdclass={"build_py": BuildPy})
