from fastapi.testclient import TestClient

from chocoscan import cves, dashboard, nvd
from chocoscan.registry import load_registry
from chocoscan.server import create_app
from chocoscan.workspace import Finding, HostName, Service, State, Workspace


def offline_nvd(vendor, product):
    from test_cves import NVD          # réponses NVD simulées
    return [nvd.parse_cve(i, vendor, product) for i in NVD.get(f"{vendor}:{product}", [])]


def job(tool, status="done", name=None):
    return {"tool": tool, "status": status, "tool_name": name or tool}


def test_empty_target_suggests_recon():
    d = dashboard.build(State(name="b", target="10.10.11.5"), [], [], load_registry())
    assert [a["target"] for a in d["actions"]] == ["recon-complete"]
    assert all(p["status"] == "à faire" for p in d["phases"])


def test_phases_categories_and_actions():
    st = State(name="b", target="10.10.11.5", urls=["http://10.10.11.5"], services=[
        Service("10.10.11.5", 80, name="http", product="Apache httpd", version="2.4.49"),
        Service("10.10.11.5", 445, name="microsoft-ds", product="Samba smbd", version="4.6.2"),
        Service("10.10.11.5", 22, name="ssh", product="OpenSSH", version="8.9p1 Ubuntu"),
        Service("10.10.11.5", 3306, name="mysql"),
        Service("10.10.11.5", 9999, name="abyss"),
    ])
    st.hostnames.append(HostName("box.htb", "10.10.11.5", "redirection HTTP port 80", "domain"))
    cves.refresh(st, lookup=offline_nvd)
    d = dashboard.build(st, [job("nmap-quick", name="Nmap rapide"), job("whatweb", "running")], [], load_registry())
    phases = {p["id"]: p["status"] for p in d["phases"]}
    assert phases["recon"] == "en cours" and phases["enum"] == "à faire"
    ports = {p["port"]: p for p in d["hosts"][0]["ports"]}
    assert ports[80]["category"] == "web" and ports[80]["urls"] == ["http://10.10.11.5"]
    assert ports[445]["category"] == "ad" and ports[22]["category"] == "remote"
    assert ports[3306]["category"] == "db" and ports[9999]["category"] == "other"
    assert {c["cve"] for c in ports[80]["cves"]} == {"CVE-2021-41773", "CVE-2021-42013"}
    kinds = [a["kind"] + ":" + a["target"] for a in d["actions"]]
    assert "hosts:" in kinds and "domain:box.htb" in kinds and "tool:ffuf-dirs" in kinds and "playbook:enum-smb-ad" in kinds
    assert d["counts"]["cves"] >= 3                                       # Apache x2 + SambaCry
    assert "cves:" in kinds                                              # CVE jamais recherchées en ligne


def test_enum_not_relevant_without_enum_ports():
    st = State(name="b", target="10.10.11.5", services=[Service("10.10.11.5", 22, name="ssh")])
    d = dashboard.build(st, [job("nmap-quick")], [], load_registry())
    assert {p["id"]: p["status"] for p in d["phases"]}["enum"] == "rien à énumérer"


def test_dashboard_endpoint(isolated_home):
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers={"X-Token": "t"}, json={"name": "box", "target": "10.10.11.5"})
        r = c.get("/api/workspaces/box/dashboard", headers={"X-Token": "t"})
        assert r.status_code == 200 and r.json()["counts"]["ports"] == 0


def test_full_scan_suggested_when_quick_scan_found_nothing():
    st = State(name="b", target="10.10.11.5")
    d = dashboard.build(st, [job("nmap-quick")], [], load_registry())
    assert [a["target"] for a in d["actions"]] == ["nmap-full"]
    d = dashboard.build(st, [job("nmap-quick"), job("nmap-full")], [], load_registry())
    assert "nmap-full" not in [a["target"] for a in d["actions"]]
