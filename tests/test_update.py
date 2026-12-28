"""« chocoscan update » : le clone s'il y en a un, sinon la version de GitHub. Et quelle version est installée."""
import io
import re
import shutil
import subprocess
import tarfile
from argparse import Namespace
from pathlib import Path

import pytest

from chocoscan import cli, installer, update, version

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git requis")


def args(source="", github=False):
    return Namespace(source=str(source), github=github)


def git(path, *args):
    subprocess.run(["git", "-C", str(path), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


@pytest.fixture
def depots(tmp_path):
    origin = tmp_path / "origin"
    (origin / "chocoscan").mkdir(parents=True)
    (origin / "pyproject.toml").write_text("[project]\nname='chocoscan'\n")
    (origin / "chocoscan" / "__init__.py").write_text("")
    git(tmp_path, "init", "-q", "-b", "main", str(origin))
    git(origin, "add", "-A")
    git(origin, "commit", "-qm", "départ")
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", str(origin), str(clone))
    return origin, clone


def test_tire_les_nouveautes_puis_reinstalle(depots, monkeypatch, capfd):
    origin, clone = depots
    (origin / "neuf.txt").write_text("x")
    git(origin, "add", "-A")
    git(origin, "commit", "-qm", "Ajoute le bouton magique")
    ran = []
    monkeypatch.setattr(update, "reinstall_command", lambda src: ["git", "-C", str(src), "status", "--short"])
    real = subprocess.run
    monkeypatch.setattr(update.subprocess, "run", lambda cmd, **kw: (ran.append(cmd), real(cmd, **kw))[1])
    monkeypatch.setattr(update, "WINDOWS", False)
    update.cmd_update(args(clone))
    out = capfd.readouterr().out
    assert (clone / "neuf.txt").exists()
    assert "Ajoute le bouton magique" in out and "à jour" in out
    assert ran[-1][-2:] == ["status", "--short"]                 # la réinstallation vient après le pull


def test_sous_windows_la_commande_est_affichee_pas_lancee(depots, monkeypatch, capfd):
    _, clone = depots
    monkeypatch.setattr(update, "reinstall_command", lambda src: ["ne-pas-lancer", str(src)])
    monkeypatch.setattr(update, "WINDOWS", True)
    update.cmd_update(args(clone))
    assert "Ferme ChocoScan puis lance : ne-pas-lancer" in capfd.readouterr().out


def test_pull_impossible_ne_reinstalle_rien(depots, monkeypatch):
    origin, clone = depots
    for repo in (origin, clone):                                 # deux histoires qui divergent
        (repo / "x.txt").write_text(repo.name)
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", repo.name)
    monkeypatch.setattr(update, "reinstall_command", lambda src: pytest.fail("ne doit pas réinstaller"))
    with pytest.raises(SystemExit, match="rien n'a été réinstallé.*chocoscan update --github"):
        update.cmd_update(args(clone))


def test_dossier_introuvable_et_commande_selon_l_installation(tmp_path, monkeypatch):
    assert update.source_dir(str(tmp_path)) is None
    (tmp_path / "pipx_metadata.json").write_text("{}")
    monkeypatch.setattr(update.sys, "prefix", str(tmp_path))
    assert update.reinstall_command(tmp_path)[:3] == ["pipx", "install", "--force"]
    # Lancé depuis le clone : le code suit déjà. Installé avec « pip install -e . », une dépendance ajoutée depuis
    # manquerait et ChocoScan ne démarrerait plus.
    clone = update.PACKAGE.parent
    monkeypatch.setattr(update, "_installed_from", lambda: clone)
    assert update.reinstall_command(clone) == [update.sys.executable, "-m", "pip", "install", "-e", str(clone)]
    monkeypatch.setattr(update, "_installed_from", lambda: None)
    assert update.reinstall_command(clone) is None


# ── Sans clone : installé depuis un ZIP, sous Windows, ou clone effacé depuis ─────────────────────────────

@pytest.fixture
def sans_clone(tmp_path, monkeypatch):
    """Une installation pipx sans clone, à une version connue. Renvoie les commandes lancées."""
    ran = []
    (tmp_path / "pipx_metadata.json").write_text("{}")
    monkeypatch.setattr(update.sys, "prefix", str(tmp_path))
    monkeypatch.setattr(update, "PACKAGE", tmp_path / "site-packages" / "chocoscan")
    monkeypatch.setattr(update, "_installed_from", lambda: tmp_path / "dossier-efface")
    monkeypatch.setattr(update, "WINDOWS", False)
    monkeypatch.setattr(update.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(update.subprocess, "run", lambda cmd, **kw: (ran.append(cmd), subprocess.CompletedProcess(cmd, 0))[1])
    monkeypatch.setattr(version, "installed", lambda: {"commit": "a" * 40, "date": "2026-12-01"})
    return ran


def github(monkeypatch, *commits, error=None):
    """Ce que répond GitHub quand on lui demande ce qui a changé."""
    asked = []

    def get(url, **kw):
        asked.append(url)
        if error:
            raise error
        return {"commits": [{"commit": {"message": text}, "parents": [{}] * n} for text, n in commits]}
    monkeypatch.setattr(installer, "_get", get)
    return asked


ZIP_INSTALL = ["pipx", "install", "--force", "https://github.com/Mathys-CASTELLA/ChocoScan/archive/refs/heads/main.zip"]


def test_sans_clone_la_version_de_github_est_installee(sans_clone, monkeypatch, capfd):
    asked = github(monkeypatch, ("Ajoute le bouton magique\n\nDétails", 1), ("Merge pull request #3", 2))
    update.cmd_update(args())
    out = capfd.readouterr().out
    assert sans_clone == [ZIP_INSTALL]
    assert "Ajoute le bouton magique" in out and "Merge" not in out and "Détails" not in out
    assert asked[0].endswith(f"/compare/{'a' * 40}...main")


def test_sans_clone_deja_a_jour_rien_n_est_reinstalle(sans_clone, monkeypatch, capfd):
    github(monkeypatch)
    update.cmd_update(args())
    assert sans_clone == [] and "déjà la dernière version" in capfd.readouterr().out


@pytest.mark.parametrize("error", [ValueError("introuvable"), OSError("pas de réseau")])
def test_sans_la_liste_des_nouveautes_la_mise_a_jour_se_fait_quand_meme(sans_clone, monkeypatch, error):
    github(monkeypatch, error=error)
    update.cmd_update(args())
    assert sans_clone == [ZIP_INSTALL]


def test_version_github_demandee_malgre_un_clone(depots, sans_clone, monkeypatch):
    _, clone = depots
    monkeypatch.setattr(update, "_installed_from", lambda: clone)
    github(monkeypatch, ("Nouveau", 1))
    update.cmd_update(args(github=True))
    assert sans_clone == [ZIP_INSTALL]


def test_sans_clone_sous_windows_la_commande_est_affichee(sans_clone, monkeypatch, capfd):
    github(monkeypatch, ("Nouveau", 1))
    monkeypatch.setattr(update, "WINDOWS", True)
    monkeypatch.setattr(update.shutil, "which", lambda name: None)              # pipx installé par « py -m pip »
    update.cmd_update(args())
    assert sans_clone == [] and f"py -m {' '.join(ZIP_INSTALL)}" in capfd.readouterr().out


def test_dossier_dezippe_lance_sans_installation(sans_clone, tmp_path, monkeypatch):
    (tmp_path / "site-packages" / "pyproject.toml").parent.mkdir()
    (tmp_path / "site-packages" / "pyproject.toml").write_text("")
    with pytest.raises(SystemExit, match="pipx install --force https://github.com/"):
        update.cmd_update(args())
    assert sans_clone == []


# ── Quelle version est installée ──────────────────────────────────────────────────────────────────────────

@pytest.mark.skipif(not (ROOT / ".git").exists(), reason="tests lancés hors d'un clone")
def test_le_commit_installe_est_connu():
    """Lancé depuis le clone, ou installé par pip comme dans l'intégration continue (setup.py)."""
    commit, date = subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%H %cs"],
                                  capture_output=True, text=True).stdout.split()
    assert version.installed() == {"commit": commit, "date": date}


def test_le_zip_de_github_dit_sa_version(tmp_path):
    """GitHub fabrique ses ZIP avec « git archive », qui remplit la date et le commit (.gitattributes)."""
    (tmp_path / "chocoscan").mkdir()
    for name in (".gitattributes", "chocoscan/version.py"):
        shutil.copy(ROOT / name, tmp_path / name)
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "x")
    archive = subprocess.run(["git", "-C", str(tmp_path), "archive", "--format=tar", "HEAD"], capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        source = tar.extractfile("chocoscan/version.py").read().decode()
    assert re.search(r'^STAMP = "[0-9a-f]{40} \d{4}-\d\d-\d\d"', source, re.M)


def test_version_affichee(monkeypatch, capsys):
    monkeypatch.setattr(version, "installed", lambda: {"commit": "0123456789abcdef", "date": "2026-12-24"})
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert capsys.readouterr().out.strip() == "2.0.0 du 24/12/2026 (0123456)"
    monkeypatch.setattr(version, "installed", lambda: None)
    assert version.label() == "2.0.0"
