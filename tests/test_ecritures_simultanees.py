"""Deux requêtes en même temps sur la même cible : aucune ne doit effacer ce que l'autre vient d'enregistrer."""
import threading

import pytest

from chocoscan import kerberos, kerberos_clock, pivot, shells
from chocoscan.workspace import Workspace


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path / "home"))
    w = Workspace("box")
    w.create("10.10.10.5")
    return w


def together(work, threads=4, times=40):
    """Lance `work(numéro)` en parallèle ; renvoie les erreurs rencontrées."""
    errors = []

    def run(n):
        for i in range(times):
            try:
                work(n * times + i)
            except Exception as e:  # noqa: BLE001 - on veut toutes les voir
                errors.append(repr(e))
    ts = [threading.Thread(target=run, args=(n,)) for n in range(threads)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return errors


def test_aucun_port_de_tunnel_perdu(ws):
    assert together(lambda i: pivot.set_socks_port(ws, [], f"j{i}", 1000 + i)) == []
    assert len(pivot.load_meta(ws)["ports"]) == 160


def test_aucune_commande_de_shell_perdue(ws):
    assert together(lambda i: shells.record_command(ws, f"s{i}", "id", {"ok": True})) == []
    assert len(shells.load_meta(ws)["history"]) == 160


def test_aucun_ticket_supprime_ne_revient(ws):
    ws.jobs_dir.mkdir(parents=True, exist_ok=True)
    for i in range(40):
        (ws.jobs_dir / f"t{i}.ccache").write_bytes(b"x")
    kerberos.sync_from_jobs(ws)
    assert together(lambda i: kerberos.delete_ticket(ws, f"t{i}.ccache"), times=10) == []
    assert len(kerberos.load_meta(ws)["dismissed"]) == 40 and kerberos.sync_from_jobs(ws) == []


def test_horloge_mesuree_deux_fois_en_meme_temps(ws):
    assert together(lambda i: kerberos_clock.save(ws, float(i), "10.10.10.5")) == []
