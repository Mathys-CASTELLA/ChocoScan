import json
import time
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from chocoscan import cves
from chocoscan.cves import CONFIRMED, DISMISSED, PROBABLE, VERIFY, in_range, match_service, vkey
from chocoscan.parsers.nmap import parse_xml
from chocoscan.server import create_app
from chocoscan.workspace import Service, State, Workspace

H = {"X-Token": "t"}
FIX = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("version,spec,ok", [
    ("2.4.49", "==2.4.49", True), ("2.4.50", "==2.4.49", False),
    ("2.4.50", ">=2.4.49,<=2.4.50", True), ("2.4.51", ">=2.4.49,<=2.4.50", False),
    ("7.6p1", "<7.7", True), ("7.7p1", "<7.7", False), ("7.7", "<7.7", False),
    ("9.3p1", "<9.3p2", True), ("9.3", "<9.3p1", True),
    ("5.15.15", "<5.15.16", True), ("5.17.6", ">=5.17.0,<5.17.6", False),
    ("1.0rc1", "<1.0.1", True), ("10.0", ">9.9", True),
])
def test_in_range(version, spec, ok):
    assert in_range(version, spec) is ok


def svc(product, version, port=80, extrainfo=""):
    return Service("10.10.11.5", port, product=product, version=version, extrainfo=extrainfo)


def ids(results, conf=None):
    return {v.id for v, c, _ in results if conf is None or c == conf}


def test_no_version_no_cve():
    vulns = cves.load_vulns()
    assert match_service(svc("Apache httpd", ""), vulns) == []
    assert match_service(svc("vsftpd", "", 21), vulns) == []


def test_exact_version_is_probable():
    vulns = cves.load_vulns()
    r = match_service(svc("Apache httpd", "2.4.49"), vulns)
    assert ids(r, PROBABLE) == {"CVE-2021-41773", "CVE-2021-42013"}
    assert ids(match_service(svc("Apache httpd", "2.4.50"), vulns)) == {"CVE-2021-42013"}
    assert match_service(svc("Apache httpd", "2.4.41", extrainfo="(Ubuntu)"), vulns) == []
    assert ids(match_service(svc("vsftpd", "2.3.4", 21), vulns), PROBABLE) == {"CVE-2011-2523"}


def test_backport_downgrades_to_verify():
    vulns = cves.load_vulns()
    r = match_service(svc("OpenSSH", "7.6p1 Ubuntu 4ubuntu0.3", 22, "Ubuntu Linux; protocol 2.0"), vulns)
    assert ids(r, VERIFY) == {"CVE-2018-15473"} and "rétroporté" in r[0][2]
    r = match_service(svc("OpenSSH", "7.4", 22), vulns)
    assert ids(r, PROBABLE) == {"CVE-2018-15473"}
    # backport: false -> la distro ne change rien (vsftpd 2.3.4 n'a jamais été « patché »)
    r = match_service(svc("vsftpd", "2.3.4", 21, "Debian"), vulns)
    assert ids(r, PROBABLE) == {"CVE-2011-2523"}


def test_partial_version_and_wildcard():
    vulns = cves.load_vulns()
    r = match_service(svc("Exim smtpd", "4.9", 25), vulns)       # 4.9 != 4.90 : on ne sait pas
    assert ids(r) == set() or ids(r, VERIFY) == {"CVE-2019-10149"}
    r = match_service(svc("Microsoft Windows 7 - 10 microsoft-ds", "", 445), vulns)
    assert ids(r, VERIFY) == {"CVE-2017-0144"}
    assert match_service(svc("Microsoft Windows 7 - 10 microsoft-ds", "", 3389), vulns) == []


def test_nmap_sample_gives_few_reliable_cves():
    st = State(name="x", target="192.168.1.1")
    st.services = parse_xml((FIX / "nmap_sample.xml").read_text()).services
    n = cves.refresh(st)
    found = {(f.cve, f.confidence) for f in st.findings if f.source == "cve"}
    assert ("CVE-2021-41773", PROBABLE) in found        # Apache 2.4.49
    assert ("CVE-2011-2523", PROBABLE) in found         # vsftpd 2.3.4
    assert len(found) <= n <= 8                          # la v1 en sortait des dizaines
    assert all(f.url.startswith("https://nvd.nist.gov/vuln/detail/CVE-") for f in st.findings if f.source == "cve")


def test_refresh_keeps_verdicts():
    st = State(name="x", target="10.10.11.5", services=[svc("vsftpd", "2.3.4", 21)])
    cves.refresh(st)
    cves.apply_verdict(st, "CVE-2011-2523", "10.10.11.5", 21, False)
    cves.refresh(st)
    f = [f for f in st.findings if f.source == "cve"][0]
    assert f.confidence == DISMISSED and "preuve non trouvée" in f.detail


def test_user_cves_d_and_validation(isolated_home):
    d = isolated_home / "cves.d"
    d.mkdir(parents=True)
    (d / "mine.yaml").write_text(yaml.safe_dump([
        {"id": "CVE-2099-0001", "title": "t", "product": "FooSrv", "versions": [">=1.0,<1.2"]},
        {"id": "pas-une-cve", "title": "t", "product": "x", "versions": ["==1"]},
    ]))
    vulns = cves.load_vulns()
    assert "CVE-2099-0001" in vulns
    with pytest.raises(ValueError):
        cves.validate_vuln({"id": "CVE-2099-0002", "title": "t", "product": "x", "versions": ["1.0"]})


def test_verify_flow_confirms_with_real_job(isolated_home, monkeypatch):
    """Une vraie commande de vérification (python3) confirme la CVE de bout en bout."""
    d = isolated_home / "cves.d"
    d.mkdir(parents=True)
    (d / "demo.yaml").write_text(yaml.safe_dump([{
        "id": "CVE-2099-1234", "title": "Démo", "product": "DemoSrv", "versions": ["==1.0"],
        "check": {"needs": "python3", "cmd": "python3 -c \"print('VULNERABLE on', '{host}', '{port}')\"",
                  "confirm": "VULNERABLE on"}}]))
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
        Workspace("box").update(lambda st: (st.services.append(
            Service("10.10.11.5", 9000, product="DemoSrv", version="1.0")), cves.refresh(st)))
        st = c.get("/api/workspaces/box", headers=H).json()
        f = [f for f in st["findings"] if f["source"] == "cve"][0]
        assert f["confidence"] == PROBABLE and f["checkable"]
        r = c.post("/api/workspaces/box/cves/verify", headers=H, json={"all": True})
        assert r.status_code == 200, r.text
        for _ in range(50):
            st = c.get("/api/workspaces/box", headers=H).json()
            f = [f for f in st["findings"] if f["source"] == "cve"][0]
            if f["confidence"] != PROBABLE:
                break
            time.sleep(0.1)
        assert f["confidence"] == CONFIRMED
        # Hors scope : refusé
        Workspace("box").update(lambda st: (st.services.append(
            Service("8.8.8.8", 9000, product="DemoSrv", version="1.0")), cves.refresh(st)))
        r = c.post("/api/workspaces/box/cves/verify", headers=H,
                   json={"cve": "CVE-2099-1234", "host": "8.8.8.8", "port": 9000})
        assert r.status_code == 400 and "scope" in r.text
