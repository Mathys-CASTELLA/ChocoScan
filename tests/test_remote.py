"""Suivi du scan depuis un autre appareil : écoute réseau 0.0.0.0, jeton temporaire, lecture seule et QR code."""

from __future__ import annotations

import asyncio
import signal
import urllib.request
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from chocoscan import remote
from chocoscan.remote import RemoteFollower, _bch_format, _bch_version, _rs_encode, detect_lan_ips, qr_matrix, qr_svg
from chocoscan.server import create_app


def test_qr_encoder_matches_iso18004_vectors_and_builds_svg():
    # Vecteur officiel ISO/IEC 18004 Annexe I (version 1-M, 10 octets ECC)
    data = [16, 32, 12, 86, 97, 128, 236, 17, 236, 17, 236, 17, 236, 17, 236, 17]
    assert _rs_encode(data, 10) == [165, 36, 212, 193, 237, 54, 199, 135, 44, 85]
    assert _bch_format(0b01000) == 0x77C4
    assert _bch_format(0b01100) == 0x662F
    assert _bch_version(7) == 0x07C94

    url = "http://192.168.1.42:8001/#t=AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    mat = qr_matrix(url)
    assert len(mat) == len(mat[0]) == 33
    svg = qr_svg(url)
    assert svg.startswith("<svg ") and svg.endswith("</svg>") and "viewBox=\"0 0 39 39\"" in svg


def test_detect_lan_ips_prioritizes_lan_over_lab_tun(monkeypatch):
    fake_out = (
        "1: lo    inet 127.0.0.1/8 scope host lo\n"
        "2: docker0    inet 172.17.0.1/16 scope global docker0\n"
        "3: tun0    inet 10.10.14.8/23 scope global tun0\n"
        "4: tailscale0    inet 100.80.12.5/32 scope global tailscale0\n"
        "5: wlan0    inet 192.168.1.42/24 scope global wlan0\n"
    )

    class FakeProc:
        stdout = fake_out

    monkeypatch.setattr("chocoscan.remote.subprocess.run", lambda *a, **kw: FakeProc())
    ips = detect_lan_ips()
    assert [x["ip"] for x in ips] == ["192.168.1.42", "100.80.12.5", "10.10.14.8"]
    assert ips[0]["kind"] == "lan"
    assert ips[1]["kind"] == "vpn"
    assert ips[2]["kind"] == "lab"


def test_remote_start_live_access_read_only_and_stop(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    h_local = {"X-Token": "local-secret"}
    with TestClient(create_app("local-secret", host="127.0.0.1", port=18810)) as c:
        st0 = c.get("/api/remote", headers=h_local).json()
        assert st0["active"] is False
        assert st0["is_remote_client"] is False
        assert "--host 0.0.0.0" in st0["command"]

        # Démarre l'accès réseau local en mode contrôle complet
        st1 = c.post("/api/remote/start", headers=h_local, json={"read_only": False}).json()
        assert st1["active"] is True
        assert st1["read_only"] is False
        assert st1["port"] >= 1024
        remote_token = c.app.state.remote.token
        assert remote_token and remote_token != "local-secret"

        # Vérifie que le vrai port TCP 0.0.0.0:<port> répond bien en HTTP
        with urllib.request.urlopen(f"http://127.0.0.1:{st1['port']}/", timeout=3) as resp:
            assert resp.status == 200
            assert b"ChocoScan" in resp.read()

        # Un client distant ne peut jamais piloter /api/remote/start ou /stop
        h_remote = {"X-Token": remote_token}
        assert c.get("/api/remote", headers=h_remote).json()["is_remote_client"] is True
        assert c.post("/api/remote/stop", headers=h_remote).status_code == 403
        assert c.post("/api/remote/start", headers=h_remote, json={"read_only": False}).status_code == 403

        # En mode contrôle complet, le client distant peut créer un workspace
        r_ws = c.post("/api/workspaces", headers=h_remote, json={"name": "box-phone", "target": "10.10.11.5"})
        assert r_ws.status_code == 201

        # Bascule en mode lecture seule : GET OK, POST bloqué en 403
        st2 = c.post("/api/remote/start", headers=h_local, json={"read_only": True}).json()
        assert st2["read_only"] is True
        assert c.get("/api/workspaces", headers=h_remote).status_code == 200
        r_ro = c.post("/api/workspaces", headers=h_remote, json={"name": "box-denied", "target": "10.10.11.6"})
        assert r_ro.status_code == 403

        # Coupe l'accès distant : le jeton temporaire est immédiatement révoqué
        st3 = c.post("/api/remote/stop", headers=h_local).json()
        assert st3["active"] is False
        assert c.get("/api/workspaces", headers=h_remote).status_code == 401
        assert c.get("/api/workspaces", headers=h_local).status_code == 200


def test_already_exposed_when_started_with_all_interfaces():
    h_local = {"X-Token": "tok-all"}
    with TestClient(create_app("tok-all", host="0.0.0.0", port=8765)) as c:
        st = c.get("/api/remote", headers=h_local).json()
        assert st["active"] is True
        assert st["already_exposed"] is True
        assert st["port"] == 8765


# ── QR code depuis une session suivie, et VM en NAT ──────────────────────────

def share(c, token, origin, ws=""):
    return c.get(f"/api/remote/share?origin={quote(origin, safe='')}&ws={ws}", headers={"X-Token": token})


def test_une_session_suivie_donne_son_qr_code_sans_jamais_le_jeton_local(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    local = "local-secret"
    with TestClient(create_app(local, host="127.0.0.1", port=18830)) as c:
        c.post("/api/workspaces", headers={"X-Token": local}, json={"name": "box", "target": "10.10.11.5"})
        assert share(c, local, "http://192.168.1.20:8001").status_code == 409        # rien n'est partagé
        c.post("/api/remote/start", headers={"X-Token": local}, json={"read_only": True})
        token = c.app.state.remote.token
        for who in (token, local):                                   # même en lecture seule, et depuis la VM
            out = share(c, who, "http://192.168.1.20:8001", "box").json()
            assert out["url"] == f"http://192.168.1.20:8001/#t={token}&ws=box"
            assert out["qr_svg"].startswith("<svg ") and local not in str(out)
        urls = c.get("/api/remote?ws=box", headers={"X-Token": local}).json()["urls"]
        assert all(u["url"].endswith("&ws=box") for u in urls)
        assert share(c, "faux", "http://192.168.1.20:8001").status_code == 401
        assert share(c, token, "http://192.168.1.20:8001", "inconnue").status_code == 404
        for bad in ("javascript:alert(1)", "http://a b", "http://x:99999", 'http://x"; calc', "http://x$(calc)", "http://x/chemin", ""):
            assert share(c, token, bad).status_code == 400, bad


def test_relais_windows_vise_la_vm_et_reste_sur_le_reseau_local():
    out = remote.share("http://192.168.91.128:8001", "AbC-_9", "box")
    relay, undo = out["relay"], out["unrelay"]
    assert "listenaddress=$ip listenport=8001 connectaddress=192.168.91.128 connectport=8001" in relay
    assert "-LocalPort 8001 -RemoteAddress LocalSubnet" in relay and "-Verb RunAs" in relay
    assert 'Start-Process "http://${ip}:8001/#t=AbC-_9&ws=box&qr"' in relay
    assert "portproxy delete v4tov4 listenaddress=$ip listenport=8001" in undo and "Remove-NetFirewallRule" in undo
    assert "AbC-_9" not in undo and "\n" not in relay + undo


@pytest.mark.parametrize("gateway, arp, vendor, expected", [
    ("025BA8C0", "192.168.91.2 0x1 0x2 00:50:56:e1:22:33 * eth0", "", "VMware"),
    ("025BA8C0", "192.168.91.2 0x1 0x0 00:00:00:00:00:00 * eth0", "VMware, Inc.", "VMware"),    # pas encore vue
    ("0101A8C0", "192.168.1.1 0x1 0x2 a4:3e:51:00:11:22 * eth0", "VMware, Inc.", ""),             # mode pont
    ("0202000A", "", "innotek GmbH", "VirtualBox"),
    ("01B01BAC", "172.27.176.1 0x1 0x2 00:15:5d:aa:bb:cc * eth0", "", "Hyper-V ou WSL"),
    ("00000000", "", "VMware, Inc.", ""),                                                         # pas de passerelle
])
def test_reconnaitre_une_vm_en_nat(tmp_path, monkeypatch, gateway, arp, vendor, expected):
    (tmp_path / "route").write_text("Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
                                    "tun0 00000A0A 010E0A0A 0003 0 0 0 0000FFFF 0 0 0\n"
                                    f"eth0 00000000 {gateway} 0003 0 0 100 00000000 0 0 0\n")
    (tmp_path / "arp").write_text(f"IP address HW type Flags HW address Mask Device\n{arp}\n")
    (tmp_path / "vendor").write_text(vendor)
    monkeypatch.setattr(remote, "_PROC", tmp_path)
    monkeypatch.setattr(remote, "_VENDOR", tmp_path / "vendor")
    assert remote.nat_hypervisor() == expected


def test_sans_proc_pas_de_nat_devine(tmp_path, monkeypatch):
    monkeypatch.setattr(remote, "_PROC", tmp_path / "absent")
    assert remote.nat_hypervisor() == ""


def test_le_partage_laisse_ctrl_c_a_la_fenetre_principale(tmp_path, monkeypatch):
    """Le second serveur ne prend pas les signaux (les versions récentes d'uvicorn le font d'office)."""
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))

    async def run():
        before = signal.getsignal(signal.SIGINT)        # celui que la boucle vient de poser
        follower = RemoteFollower(main_host="127.0.0.1", main_port=18920)
        await follower.start(create_app("t"))
        try:
            await asyncio.sleep(0.1)
            assert signal.getsignal(signal.SIGINT) == before
        finally:
            await follower.stop()

    asyncio.run(run())
