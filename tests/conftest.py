import pytest


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Chaque test a son propre dossier ~/.chocoscan."""
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path / "home"))
    return tmp_path / "home"
