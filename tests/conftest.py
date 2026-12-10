import pytest


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Chaque test a son propre dossier ~/.chocoscan."""
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path / "home"))
    # Jamais le vrai /etc/hosts de la machine de test
    monkeypatch.setattr("chocoscan.hostsfile.HOSTS_PATH", tmp_path / "etc_hosts")
    return tmp_path / "home"
