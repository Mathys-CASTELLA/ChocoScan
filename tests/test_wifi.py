"""Onglet Wi-Fi : scope des réseaux, garde-fous, lecture d'airodump-ng, hashes WPA et badges de matériel."""

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from chocoscan import dashboard, hashes, wifi
from chocoscan.parsers import wifi as wifi_parsers
from chocoscan.registry import load_registry, validate_tool
from chocoscan.server import create_app
from chocoscan.workspace import State, Workspace

H = {"X-Token": "t"}
AP, NEIGHBOUR, PHONE = "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02", "12:22:33:44:55:66"
CSV = (
    "\r\nBSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, "
    "# beacons, # IV, LAN IP, ID-length, ESSID, Key\r\n"
    f"{AP}, 2026-12-15 10:00:00, 2026-12-15 10:01:00,  6,  54, WPA2, CCMP, PSK, -42,  120,  5,   0.  0.  0.   0, "
    " 10, Client-Lab, \r\n"
    f"{NEIGHBOUR}, 2026-12-15 10:00:00, 2026-12-15 10:01:00, 11,  54, WPA2, CCMP, PSK, -70,   30,  0,   0.  0.  0.   0, "
    "  7, Voisin1, \r\n"
    "\r\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\r\n"
    f"{PHONE}, 2026-12-15 10:00:00, 2026-12-15 10:01:00, -50,  40, {AP}, Client-Lab\r\n"
)
WPA = "WPA*02*" + "ab" * 16 + "*aabbccddee01*122233445566*" + "Client-Lab".encode().hex() + "*" + "cd" * 32 + "*0103*00"


def test_wifi_phase_tools_and_hardware_badges():
    reg = load_registry()
    assert "wifi" in reg.phases and list(reg.phases).index("wifi") == len(reg.phases) - 2   # puis Cloud
    ids = [t.id for t in reg.tools.values() if t.phase == "wifi"]
    assert ids[:3] == ["wifi-kill", "wifi-monitor", "airodump-scan"] and ids[-1] == "wifi-connect"
    assert {h["id"] for h in reg.tools["wifi-deauth"].to_dict()["hardware"]} == {"injection", "laptop"}
    assert reg.tools["hashcat"].to_dict()["hardware"][0]["label"].endswith("GPU recommandé")
    assert reg.tools["hcxpcapngtool"].hardware == ["none"]
    assert all(reg.tools[i].noisy for i in ("wifi-deauth", "hcx-pmkid", "reaver", "bully"))
    with pytest.raises(ValueError, match="hardware"):
        validate_tool({"id": "x", "name": "x", "phase": "wifi", "cmd": "x", "hardware": ["antenne"]}, reg.phases)


def test_scope_entries_and_guards():
    assert wifi.validate_scope([" aa-bb-cc-dd-ee-01 ", "Client-Lab", "", "Client-Lab"]) == [AP, "Client-Lab"]
    with pytest.raises(ValueError):
        wifi.validate_scope(["FF:FF:FF:FF:FF:FF"])           # broadcast : pas un point d'accès
    with pytest.raises(ValueError):
        wifi.validate_scope(["x" * 33])
    st = State(name="w", target="10.0.0.1", wifi_scope=["Client-Lab"],
               wifi_networks=wifi.parse_airodump_csv(CSV))
    assert wifi.bssid_allowed(st, AP.lower()) and not wifi.bssid_allowed(st, NEIGHBOUR)
    ok = {"bssid": AP, "client": PHONE, "channel": "6", "deauth_count": "5", "mon_iface": "wlan0mon"}
    wifi.check_values({"bssid", "client", "channel", "deauth_count", "mon_iface"}, ok, st)
    with pytest.raises(PermissionError, match="scope"):
        wifi.check_values({"bssid"}, {**ok, "bssid": NEIGHBOUR}, st)
    for bad in ({"client": "FF:FF:FF:FF:FF:FF"}, {"client": "01:00:5E:00:00:01"}, {"deauth_count": "0"},
                {"channel": "abc"}, {"mon_iface": "wlan0;id"}):
        with pytest.raises(ValueError):
            wifi.check_values({"bssid", "client", "channel", "deauth_count", "mon_iface"}, {**ok, **bad}, st)


def test_airodump_csv_and_merge():
    nets = wifi.parse_airodump_csv(CSV)
    assert [n["essid"] for n in nets] == ["Client-Lab", "Voisin1"]            # le plus fort d'abord
    assert nets[0]["channel"] == "6" and nets[0]["clients"][0]["mac"] == PHONE
    st = State(name="w", target="10.0.0.1")
    assert wifi.merge_networks(st, nets) == 2
    hidden = [{**nets[0], "essid": "", "power": -40}]
    assert wifi.merge_networks(st, hidden) == 0 and st.wifi_networks[0]["essid"] == "Client-Lab"


def test_wpa_hash_and_found_keys(tmp_path):
    base = tmp_path / "job"
    (tmp_path / "job.22000").write_text(WPA + "\n" + WPA + "\n")
    st = State(name="w", target="10.0.0.1", wifi_target={"bssid": AP, "essid": "Client-Lab"})
    creds = wifi_parsers.parse_wpahash(base, "", st).creds
    assert len(creds) == 1 and creds[0].user == "Client-Lab" and creds[0].kind == "hash WPA"
    assert hashes.detect(creds[0].secret, creds[0].kind)[0] == 22000
    reaver = "[+] WPS PIN: '12345670'\n[+] WPA PSK: 'S3cret-lab!'\n[+] AP SSID: 'Client-Lab'\n"
    found = wifi_parsers.parse_wifikey(base, reaver, st).creds
    assert [(c.user, c.secret, c.kind) for c in found] == [("Client-Lab", "S3cret-lab!", "mot de passe"),
                                                         ("Client-Lab", "12345670", "autre")]
    found = wifi_parsers.parse_wifikey(base, "   KEY FOUND! [ motdepasse123 ]\n", st).creds
    assert found[0].secret == "motdepasse123"


def test_api_scope_target_and_preview():
    Workspace("lab").create("10.0.0.1")
    with TestClient(create_app("t")) as c:
        Workspace("lab").update(lambda st: wifi.merge_networks(st, wifi.parse_airodump_csv(CSV)))
        body = {"tool": "airodump-target", "values": {"bssid": AP, "channel": "6"}, "preview": True}
        assert c.post("/api/workspaces/lab/jobs", headers=H, json=body).status_code == 403
        assert c.patch("/api/workspaces/lab", headers=H, json={"wifi_scope": ["FF:FF:FF:FF:FF:FF"]}).status_code == 400
        assert c.patch("/api/workspaces/lab", headers=H, json={"wifi_scope": ["Client-Lab"]}).status_code == 200
        r = c.post("/api/workspaces/lab/jobs", headers=H, json=body)
        assert r.status_code == 200 and f"--bssid {AP} -c 6" in r.json()["command"]
        # Réseau visé : bssid et canal par défaut
        assert c.patch("/api/workspaces/lab", headers=H, json={"wifi_target": {"bssid": "pas-une-mac"}}).status_code == 400
        c.patch("/api/workspaces/lab", headers=H, json={"wifi_target": {"bssid": AP, "channel": "6", "essid": "Client-Lab"}})
        r = c.post("/api/workspaces/lab/jobs", headers=H, json={"tool": "hcx-pmkid", "values": {}, "preview": True})
        assert r.status_code == 200 and "wifi-pmkid" in r.json()["command"] and AP in r.json()["command"]
        # Jamais de désauthentification en broadcast
        deauth = {"tool": "wifi-deauth", "values": {"client": "FF:FF:FF:FF:FF:FF"}, "preview": True}
        assert c.post("/api/workspaces/lab/jobs", headers=H, json=deauth).status_code == 400
        deauth["values"]["client"] = PHONE
        assert c.post("/api/workspaces/lab/jobs", headers=H, json=deauth).status_code == 200
        # Connexion : ESSID du scope seulement
        conn = {"tool": "wifi-connect", "values": {"essid": "Voisin1", "password": "x"}, "preview": True}
        assert c.post("/api/workspaces/lab/jobs", headers=H, json=conn).status_code == 403
        # Tableau : réseaux connus + scan en cours, marqués dans / hors scope
        ws = Workspace("lab")
        ws.jobs_dir.mkdir(parents=True, exist_ok=True)
        (ws.jobs_dir / "20261215-100000-airodump-scan-ab12-01.csv").write_text(CSV)
        w = c.get("/api/workspaces/lab/wifi", headers=H).json()
        assert {n["essid"]: n["in_scope"] for n in w["networks"]} == {"Client-Lab": True, "Voisin1": False}
        assert w["target"]["bssid"] == AP and w["scope"] == ["Client-Lab"]
        assert c.get("/api/wifi/subnet?iface=wlan0;id", headers=H).status_code == 400


def test_dashboard_shows_wifi_only_once_used():
    reg = load_registry()
    st = State(name="b", target="10.10.11.5")
    assert "wifi" not in {p["id"] for p in dashboard.build(st, [], [], reg)["phases"]}
    st.wifi_scope = ["Client-Lab"]
    assert "wifi" in {p["id"] for p in dashboard.build(st, [], [], reg)["phases"]}


def test_pmkid_wrapper_refuses_bad_input():
    from chocoscan import wifitools
    for args in ({"bssid": "nope"}, {"iface": "wlan0;id"}, {"channel": "6a"}):
        a = SimpleNamespace(**{"iface": "wlan0", "bssid": AP, "channel": "6", "out": "/tmp/x", "passive": False, **args})
        with pytest.raises(SystemExit):
            wifitools.cmd_pmkid(a)
    assert wifi.band("6") == "6a" and wifi.band("36") == "36b"
