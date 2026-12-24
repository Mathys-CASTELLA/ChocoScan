"""« chocoscan update » : retrouver le clone, tirer les nouveautés, réinstaller."""
import shutil
import subprocess
from argparse import Namespace

import pytest

from chocoscan import update

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git requis")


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
    update.cmd_update(Namespace(source=str(clone)))
    out = capfd.readouterr().out
    assert (clone / "neuf.txt").exists()
    assert "Ajoute le bouton magique" in out and "à jour" in out
    assert ran[-1][-2:] == ["status", "--short"]                 # la réinstallation vient après le pull


def test_sous_windows_la_commande_est_affichee_pas_lancee(depots, monkeypatch, capfd):
    _, clone = depots
    monkeypatch.setattr(update, "reinstall_command", lambda src: ["ne-pas-lancer", str(src)])
    monkeypatch.setattr(update, "WINDOWS", True)
    update.cmd_update(Namespace(source=str(clone)))
    assert "Ferme ChocoScan puis lance : ne-pas-lancer" in capfd.readouterr().out


def test_pull_impossible_ne_reinstalle_rien(depots, monkeypatch):
    origin, clone = depots
    for repo in (origin, clone):                                 # deux histoires qui divergent
        (repo / "x.txt").write_text(repo.name)
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", repo.name)
    monkeypatch.setattr(update, "reinstall_command", lambda src: pytest.fail("ne doit pas réinstaller"))
    with pytest.raises(SystemExit, match="rien n'a été réinstallé"):
        update.cmd_update(Namespace(source=str(clone)))


def test_dossier_introuvable_et_commande_selon_l_installation(tmp_path, monkeypatch):
    assert update.source_dir(str(tmp_path)) is None
    (tmp_path / "pipx_metadata.json").write_text("{}")
    monkeypatch.setattr(update.sys, "prefix", str(tmp_path))
    assert update.reinstall_command(tmp_path)[:3] == ["pipx", "install", "--force"]
    assert update.reinstall_command(update.PACKAGE.parent) is None          # lancé depuis le clone
