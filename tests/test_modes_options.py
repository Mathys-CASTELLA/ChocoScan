"""Mode CTF / réel et options cochables par outil."""
import pytest
from fastapi.testclient import TestClient

from chocoscan.registry import build_argv, load_registry, validate_tool
from chocoscan.server import create_app

PH = {"recon": "Recon"}
H = {"X-Token": "t"}

TOOL = {
    "id": "scan", "name": "Scan", "phase": "recon", "cmd": "nmap {options} {mode} {target}",
    "options": [
        {"id": "sv", "label": "Versions", "args": "-sV", "default": True},
        {"id": "top", "args": "--top-ports 100", "group": "ports"},
        {"id": "all", "args": "-p-", "group": "ports"},
    ],
    "modes": {"ctf": "-T4", "reel": "-T2 --max-rate 50"},
}


def test_options_and_modes_expand_to_fixed_args():
    t = validate_tool(TOOL, PH)
    assert t.variables == ["options", "mode", "target"]
    assert "options" not in t.to_dict()["variables"]
    assert build_argv(t, {"target": "10.0.0.1"}) == ["nmap", "-sV", "-T4", "10.0.0.1"]
    assert build_argv(t, {"target": "10.0.0.1"}, ["all"], "reel") == \
        ["nmap", "-p-", "-T2", "--max-rate", "50", "10.0.0.1"]
    assert build_argv(t, {"target": "x"}, []) == ["nmap", "-T4", "x"]


def test_values_still_cannot_inject_arguments():
    t = validate_tool(TOOL, PH)
    argv = build_argv(t, {"target": "1.1.1.1 -oN /tmp/x", "options": "-sS", "mode": "--evil"})
    assert argv == ["nmap", "-sV", "-T4", "1.1.1.1 -oN /tmp/x"]


def test_option_errors():
    t = validate_tool(TOOL, PH)
    with pytest.raises(ValueError, match="incompatibles"):
        build_argv(t, {"target": "x"}, ["top", "all"])
    with pytest.raises(ValueError, match="inconnue"):
        build_argv(t, {"target": "x"}, ["nope"])
    with pytest.raises(ValueError, match="Mode"):
        build_argv(t, {"target": "x"}, None, "turbo")
    bad = [
        {**TOOL, "cmd": "nmap -x{options} {target}"},
        {**TOOL, "cmd": "nmap {mode} {target}"},                              # options sans {options}
        {**TOOL, "options": [{"id": "a", "args": "-p {target}"}]},            # variable dans une option
        {**TOOL, "options": [{"id": "a", "args": "'"}]},
        {**TOOL, "options": [{"id": "a", "args": "-a"}, {"id": "a", "args": "-b"}]},
        {**TOOL, "modes": {"turbo": "-T5"}},
        {**TOOL, "options": [{"id": "a", "args": "-a", "group": "g", "default": True},
                             {"id": "b", "args": "-b", "group": "g", "default": True}]},
    ]
    for raw in bad:
        with pytest.raises(ValueError):
            validate_tool(raw, PH)


def test_shipped_tools_have_modes():
    reg = load_registry()
    q = reg.get("nmap-quick")
    assert build_argv(q, {"target": "x", "out": "o"}, None, "reel")[-5:-3] == ["--max-retries", "2"]
    assert {"sc", "sv", "os", "allports"} <= {o["id"] for o in q.options}
    assert reg.get("nikto").noisy and reg.get("nmap-vuln").noisy and reg.get("hydra-ssh").noisy


@pytest.fixture
def client():
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5", "mode": "reel"})
        yield c


def test_api_mode_and_noisy_guard(client):
    assert client.get("/api/workspaces/box", headers=H).json()["mode"] == "reel"
    r = client.post("/api/workspaces/box/jobs", headers=H, json={"tool": "nmap-quick", "preview": True})
    assert "--max-rate 100" in r.json()["command"]
    r = client.post("/api/workspaces/box/jobs", headers=H,
                    json={"tool": "nmap-quick", "preview": True, "options": ["sv", "allports"], "mode": "ctf"})
    assert r.json()["command"].startswith("nmap -sV -p- -T4 ")
    assert client.post("/api/workspaces/box/jobs", headers=H,
                       json={"tool": "nmap-quick", "preview": True, "options": ["zzz"]}).status_code == 400
    # outil bruyant en mode réel : refusé sans confirmation
    r = client.post("/api/workspaces/box/jobs", headers=H, json={"tool": "nmap-vuln"})
    assert r.status_code == 409 and "bruyant" in r.json()["detail"]
    assert client.patch("/api/workspaces/box", headers=H, json={"mode": "turbo"}).status_code == 400
    assert client.patch("/api/workspaces/box", headers=H, json={"mode": "ctf"}).json()["mode"] == "ctf"
    assert client.post("/api/workspaces", headers=H,
                       json={"name": "b2", "target": "10.0.0.2", "mode": "x"}).status_code == 400


def test_every_tool_with_flags_has_options():
    reg = load_registry()
    without = {t.id for t in reg.tools.values() if not t.options}
    # ligolo-proxy, ssh-socks et les outils Wi-Fi / Cloud ci-dessous n'ont que des arguments fixes
    # (interface, BSSID, canal, profil, tenant : pas de case à cocher utile)
    assert without == {"listener", "serve-peas", "chocoprivesc", "ligolo-proxy", "ssh-socks",
                       "wifi-monitor", "airodump-target", "wifi-connect",
                       "cloud-recon", "aws-whoami", "az-whoami", "pacu-privesc",
                       "roadrecon-auth", "roadrecon-device", "roadrecon-gui",
                       "osint-mail", "osint-ip", "osint-meta", "osint-spiderfoot",
                       "clock-check", "firefox-crack", "file-scan", "dns-reverse", "registry-catalog",
                       "neoreg-generate", "neoreg-connect", "bloodyad-add-member", "bloodyad-dcsync",
                       "tomcat-deploy",
                       "defaultcreds-ssh", "defaultcreds-ftp", "defaultcreds-mysql", "defaultcreds-postgres",
                       "defaultcreds-mssql", "defaultcreds-vnc", "defaultcreds-redis",
                       "mongo-noauth", "mongo-client", "rsync-list", "rsync-grab", "ssrf-listener",
                       "osint-whois", "dalfox", "socat-relay", "ssh-local", "ssh-remote", "secretsdump-local", "wes-update"}
    for t in reg.tools.values():                 # chaque option se construit seule
        vals = {v: "x" for v in t.variables}
        for o in t.options:
            assert build_argv(t, vals, [o["id"]])
    snmp = reg.get("snmpwalk")
    assert build_argv(snmp, {"target": "10.0.0.1", "community": "private"}, ["v1"]) == \
        ["snmpwalk", "-v1", "-c", "private", "10.0.0.1"]
