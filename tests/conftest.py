import pytest


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Chaque test a son propre dossier ~/.chocoscan."""
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path / "home"))
    # Jamais le vrai /etc/hosts de la machine de test
    monkeypatch.setattr("chocoscan.hostsfile.HOSTS_PATH", tmp_path / "etc_hosts")
    return tmp_path / "home"


@pytest.fixture
def linux_mode(monkeypatch):
    """Teste le comportement Linux (apt, binaires ELF des releases) même sous Windows."""
    from chocoscan import installer, winsupport
    monkeypatch.setattr(winsupport, "WINDOWS", False)
    monkeypatch.setattr(installer, "OS_WORDS", ("linux",))
