import pytest


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Chaque test a son propre dossier ~/.chocoscan."""
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path / "home"))
    # Jamais le vrai /etc/hosts de la machine de test
    monkeypatch.setattr("chocoscan.hostsfile.HOSTS_PATH", tmp_path / "etc_hosts")
    # Jamais les vrais catalogues CISA KEV et NVD : les tests qui en ont besoin les simulent
    from chocoscan import kev, nvd

    def no_network(error):
        def refuse(_request):
            raise error("réseau coupé pendant les tests")
        return refuse
    monkeypatch.setattr(kev, "_http_get", no_network(kev.KevError))
    monkeypatch.setattr(nvd, "_http_get", no_network(nvd.NvdError))
    # Ni les paquets apt de la machine de test : elle peut être sous Kali, Ubuntu ou Windows
    from chocoscan import toolinstall
    monkeypatch.setattr(toolinstall, "_apt_query", lambda packages: None)
    toolinstall.forget()
    return tmp_path / "home"


@pytest.fixture
def linux_mode(monkeypatch):
    """Teste le comportement Linux (apt, binaires ELF des releases) même sous Windows."""
    from chocoscan import installer, winsupport
    monkeypatch.setattr(winsupport, "WINDOWS", False)
    monkeypatch.setattr(installer, "OS_WORDS", ("linux",))
