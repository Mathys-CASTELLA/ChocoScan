"""Catalogue CISA KEV local : techno courante détectée ↔ CVE exploitées récemment (cas DarkTrust)."""
import time
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient

from chocoscan import cves, kev, nvd
from chocoscan.cves import CONFIRMED, DISMISSED, VERIFY
from chocoscan.server import create_app
from chocoscan.workspace import Service, State, WebApp, Workspace

H = {"X-Token": "t"}
TODAY = date.today()


def ago(days):
    return (TODAY - timedelta(days=days)).isoformat()


def entry(cve, vendor, product, name, added, **kw):
    return {"cveID": cve, "vendorProject": vendor, "product": product, "vulnerabilityName": name,
            "dateAdded": added, "shortDescription": kw.get("desc", f"{name}."), "requiredAction": "Apply updates.",
            "dueDate": added, "knownRansomwareCampaignUse": kw.get("ransomware", "Unknown"),
            "notes": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve} ; "
                     "BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04 ; "
                     f"https://nvd.nist.gov/vuln/detail/{cve}", "cwes": kw.get("cwes", ["CWE-94"])}


CATALOG = {"catalogVersion": "2026.12.17", "vulnerabilities": [
    entry("CVE-2026-142748", "Microsoft", ".NET Framework", "Microsoft .NET Framework Code Injection Vulnerability", ago(9)),
    entry("CVE-2026-145693", "Microsoft", "Exchange Server", "Microsoft Exchange Server Cross-site Scripting Vulnerability", ago(11)),
    entry("CVE-2026-65660", "Microsoft", "SharePoint", "Microsoft SharePoint Code Injection Vulnerability", ago(80)),
    entry("CVE-2026-33824", "Microsoft", "Internet Key Exchange (IKE) Service Extensions",
          "Microsoft IKE Double Free Vulnerability", ago(20)),                    # pas Exchange
    entry("CVE-2017-7269", "Microsoft", "Internet Information Services (IIS)",
          "Microsoft Windows Server Buffer Overflow Vulnerability", "2021-11-03"),   # trop ancienne
    entry("CVE-2026-11111", "Progress", "Telerik UI for ASP.NET AJAX", "Telerik Deserialization", ago(5)),   # tiers
    entry("CVE-2026-22222", "Microsoft", "HTTP.sys", "Microsoft HTTP.sys Remote Code Execution Vulnerability", ago(30),
          ransomware="Known"),
    entry("CVE-2026-33333", "Microsoft", "Remote Desktop Services", "Microsoft Remote Desktop Services RCE", ago(40)),
]}


@pytest.fixture
def fake_kev(monkeypatch):
    calls = []

    def http_get(url):
        calls.append(url)
        if "cisa.gov" in url:                       # la CISA bloque parfois : on passe au miroir GitHub
            raise kev.KevError("www.cisa.gov a répondu 403")
        return CATALOG
    monkeypatch.setattr(kev, "_http_get", http_get)
    return calls


@pytest.fixture
def fake_nvd(monkeypatch):
    def http_get(params):
        if params.get("cveId") == "CVE-2026-142748":
            return {"vulnerabilities": [{"cve": {
                "id": "CVE-2026-142748", "published": ago(10) + "T00:00:00",
                "descriptions": [{"lang": "en", "value": "Code injection in .NET Framework (NemesIIS)."}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                    "version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL", "attackVector": "NETWORK",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
                "references": [{"url": "https://github.com/x/nemesiis-poc", "tags": ["Exploit"]}],
                "cisaExploitAdd": ago(9)}}]}
        return {"vulnerabilities": [], "totalResults": 0}
    monkeypatch.setattr(nvd, "_http_get", http_get)


def darktrust():
    """Ce que nmap et WhatWeb voient sur DarkTrust : IIS 10.0 sur 443, RDP sur 3389."""
    return State(name="darktrust", target="10.10.11.9", services=[
        Service("10.10.11.9", 443, name="https", product="Microsoft IIS httpd", version="10.0",
                cpe=["cpe:/a:microsoft:internet_information_services:10.0"]),
        Service("10.10.11.9", 3389, name="ms-wbt-server", product="Microsoft Terminal Services"),
    ])


def kev_found(st):
    return {(f.cve, f.port) for f in st.findings if f.source == "cve" and f.kev_recent}


def test_families_without_version():
    assert [f.id for f in kev.families_for(Service("h", 80, product="Microsoft IIS httpd"))] == ["iis"]
    assert [f.id for f in kev.families_for(Service("h", 3389, name="ms-wbt-server"))] == ["rdp"]
    assert [f.id for f in kev.families_for(Service("h", 25, product="Microsoft Exchange smtpd"))] == ["exchange"]
    assert [f.id for f in kev.families_for(Service("h", 80, cpe=["cpe:/a:microsoft:iis:10.0"]))] == ["iis"]
    assert kev.families_for(Service("h", 80, product="Apache httpd", version="2.4.49")) == []
    assert kev.families_for(Service("h", 5985, product="Microsoft HTTPAPI httpd", version="2.0")) == []


def test_recent_window_and_matching():
    entries = kev.parse(CATALOG)
    fam = {f.id: f for f in kev.FAMILIES}
    assert [e.cve for e in kev.recent(entries, fam["iis"])] == ["CVE-2026-142748", "CVE-2026-22222"]
    assert [e.cve for e in kev.recent(entries, fam["exchange"])] == ["CVE-2026-145693"]   # pas IKE
    assert [e.cve for e in kev.recent(entries, fam["iis"], days=10)] == ["CVE-2026-142748"]


def test_darktrust_gets_nemesiis(fake_kev, fake_nvd):
    st = darktrust()
    status = cves.lookup_kev(st)
    assert status["status"] == "ok" and status["recent"] == 3 and set(status["families"]) == {"iis", "rdp"}
    assert any("raw.githubusercontent.com" in u for u in fake_kev)          # repli sur le miroir
    cves.refresh(st)
    assert kev_found(st) == {("CVE-2026-142748", 443), ("CVE-2026-22222", 443), ("CVE-2026-33333", 3389)}
    f = next(f for f in st.findings if f.cve == "CVE-2026-142748")
    assert f.confidence == VERIFY and f.kev and f.kev_recent == ago(9)
    assert f.score == 9.8 and "NemesIIS" in f.description and f.exploit.endswith("nemesiis-poc")   # détails NVD
    assert "vérifier le build" in f.detail and "Microsoft IIS httpd 10.0" in f.detail
    assert f.title.startswith("CVE-2026-142748 — Microsoft .NET Framework Code Injection")
    g = next(f for f in st.findings if f.cve == "CVE-2026-22222")
    assert g.score is None and "rançongiciels" in g.detail                  # le NVD ne la connaît pas : KEV seul
    assert [r["url"] for r in g.refs][:1] == ["https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-22222"]
    assert not any("directives" in r["url"] for r in g.refs)


def test_webapp_aspnet_and_offline_cache(fake_kev, fake_nvd, monkeypatch):
    st = State(name="x", target="10.10.11.9", webapps=[
        WebApp(url="https://darktrust", host="darktrust", port=443, name="ASP.NET", version="4.0.30319",
               cpe="cpe:/a:microsoft:asp.net", source="whatweb")])
    cves.lookup_kev(st)
    cves.refresh(st)
    assert ("CVE-2026-142748", 443) in kev_found(st)
    # Plus de réseau : le catalogue en cache sert encore
    monkeypatch.setattr(kev, "_http_get", lambda url: (_ for _ in ()).throw(kev.KevError("injoignable")))
    status = cves.lookup_kev(st, force=True)
    assert status["status"] == "offline" and status["recent"] == 2 and "hors ligne" in status["message"]


def test_no_family_no_network(fake_kev):
    st = State(name="x", target="t", services=[Service("t", 22, product="OpenSSH", version="8.9p1")])
    assert cves.lookup_kev(st)["status"] == "skip" and fake_kev == []


def test_verdicts_kept_and_no_duplicate_per_port(fake_kev, fake_nvd):
    st = darktrust()
    st.webapps.append(WebApp(url="https://darktrust", host="darktrust", port=443, name="Microsoft IIS",
                             version="10.0", cpe="cpe:/a:microsoft:internet_information_services", source="whatweb"))
    st.services[0].version = ""                     # la webapp n'est plus un doublon du service nmap
    cves.lookup_kev(st)
    cves.refresh(st)
    assert [f.port for f in st.findings if f.cve == "CVE-2026-142748"] == [443]
    cves.apply_verdict(st, "CVE-2026-142748", "10.10.11.9", 443, True)
    cves.apply_verdict(st, "CVE-2026-22222", "10.10.11.9", 443, False)
    cves.refresh(st)
    conf = {f.cve: f.confidence for f in st.findings if f.source == "cve"}
    assert conf["CVE-2026-142748"] == CONFIRMED and conf["CVE-2026-22222"] == DISMISSED


def test_window_env(fake_kev, fake_nvd, monkeypatch):
    st = darktrust()
    cves.lookup_kev(st)
    monkeypatch.setenv("CHOCOSCAN_KEV_DAYS", "10")
    cves.refresh(st, kev_entries=kev.cached())
    assert kev_found(st) == {("CVE-2026-142748", 443)}


def test_autopilot_report_section(fake_kev, fake_nvd):
    from chocoscan.report import autopilot_report
    st = darktrust()
    cves.lookup_kev(st)
    cves.refresh(st)

    class Run:
        started, ended, status, log, jobs = time.time(), time.time(), "done", [], []
    dash = {"counts": {"ports": 2, "urls": 0, "confirmed": 0, "creds": 0, "users": 0}, "actions": []}
    md = autopilot_report(st, Run(), [], dash, None)
    assert "CVE exploitées récemment (CISA KEV) à vérifier" in md and "**CVE-2026-142748**" in md and "CVSS 9.8" in md


def wait_for(c, pred, tries=100):
    for _ in range(tries):
        st = c.get("/api/workspaces/box", headers=H).json()
        if pred(st):
            return st
        time.sleep(0.1)
    raise AssertionError(st.get("cve_lookup"))


def test_lookup_endpoint_adds_kev_and_journal(isolated_home, fake_kev, fake_nvd):
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.9"})
        Workspace("box").update(lambda st: st.services.extend(darktrust().services))
        c.post("/api/workspaces/box/cves/lookup", headers=H)
        st = wait_for(c, lambda st: st["cve_lookup"].get("status") not in (None, "running"))
        assert "KEV : 3 CVE" in st["cve_lookup"]["message"] and st["cve_lookup"]["kev"]["recent"] == 3
        assert "CVE-2026-142748" in {f["cve"] for f in st["findings"] if f["kev_recent"]}
        vuln = [e for e in st["journal"] if e["kind"] == "vuln" and "KEV" in e["text"]]
        assert vuln and "CVE-2026-142748" in vuln[0]["text"] and vuln[0]["phase"] == "exploits"
