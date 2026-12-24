"""CVE recherchées en ligne sur le NVD (réseau simulé avec des réponses au format de l'API 2.0)."""
import time
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from chocoscan import cves, nvd
from chocoscan.cves import CONFIRMED, DISMISSED, PROBABLE, VERIFY, in_range, match_criteria
from chocoscan.parsers.nmap import parse_xml
from chocoscan.server import create_app
from chocoscan.workspace import Finding, Service, State, Workspace

H = {"X-Token": "t"}
FIX = Path(__file__).parent / "fixtures"


def item(cve_id, criteria, score=9.8, av="NETWORK", kev="", exploit="", desc="Some flaw.", v2=False):
    """Une entrée « vulnerabilities[] » de l'API NVD 2.0."""
    matches = []
    for c in criteria:
        crit, *rng = c if isinstance(c, tuple) else (c,)
        m = {"vulnerable": True, "criteria": crit, "matchCriteriaId": "X"}
        if rng:
            m.update(rng[0])
        matches.append(m)
    metrics = ({"cvssMetricV2": [{"source": "nvd@nist.gov", "type": "Primary", "baseSeverity": "HIGH",
                                  "cvssData": {"version": "2.0", "baseScore": score, "accessVector": av}}]} if v2 else
               {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
                                   "cvssData": {"version": "3.1", "baseScore": score,
                                                "baseSeverity": "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM",
                                                "attackVector": av}}]})
    refs = [{"url": "https://httpd.apache.org/security/vulnerabilities_24.html", "tags": ["Vendor Advisory"]}]
    if exploit:
        refs.append({"url": exploit, "tags": ["Exploit", "Third Party Advisory"]})
    cve = {"id": cve_id, "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": desc}],
           "metrics": metrics, "references": refs,
           "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches}]}]}
    if kev:
        cve["cisaExploitAdd"] = kev
    return {"cve": cve}


A = "cpe:2.3:a:apache:http_server:{}:*:*:*:*:*:*:*"
NVD = {
    "apache:http_server": [
        item("CVE-2021-41773", [A.format("2.4.49")], 7.5, kev="2021-11-03",
             exploit="https://www.exploit-db.com/exploits/50383", desc="A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49."),
        item("CVE-2021-42013", [A.format("2.4.49"), A.format("2.4.50")], 9.8, kev="2021-11-03",
             exploit="http://packetstormsecurity.com/files/164501/x.html"),
        item("CVE-2021-40438", [(A.format("*"), {"versionEndIncluding": "2.4.48"})], 9.0, kev="2021-12-01"),
        item("CVE-2022-22720", [(A.format("*"), {"versionEndIncluding": "2.4.52"})], 9.8),           # pas d'exploit
        item("CVE-2019-0211", [(A.format("*"), {"versionStartIncluding": "2.4.17", "versionEndIncluding": "2.4.38"})],
             7.8, av="LOCAL", exploit="https://www.exploit-db.com/exploits/46676"),
    ],
    "vsftpd_project:vsftpd": [
        item("CVE-2011-2523", ["cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*"], 9.8,
             exploit="https://www.exploit-db.com/exploits/49757"),
    ],
    "openbsd:openssh": [
        item("CVE-2018-15473", [("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", {"versionEndIncluding": "7.7"})], 5.3,
             exploit="https://www.exploit-db.com/exploits/45233"),
        item("CVE-2021-41617", [("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                                 {"versionStartIncluding": "6.2", "versionEndExcluding": "8.8"})], 7.0, av="LOCAL"),
        item("CVE-2016-6210", ["cpe:2.3:a:openbsd:openssh:7.2:p2:*:*:*:*:*:*"], 5.9,
             exploit="https://www.exploit-db.com/exploits/40136"),
    ],
    "samba:samba": [
        item("CVE-2017-7494", [("cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*", r) for r in (
            {"versionStartIncluding": "3.5.0", "versionEndExcluding": "4.4.14"},
            {"versionStartIncluding": "4.5.0", "versionEndExcluding": "4.5.10"},
            {"versionStartIncluding": "4.6.0", "versionEndExcluding": "4.6.4"})], 10.0, v2=True,
             exploit="https://www.exploit-db.com/exploits/42084"),
    ],
    "f5:nginx": [item("CVE-2021-23017", [("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                                          {"versionStartIncluding": "0.6.18", "versionEndExcluding": "1.20.1"})], 7.7,
                      exploit="https://www.exploit-db.com/exploits/50973")],
    "demo:demosrv": [item("CVE-2099-1234", ["cpe:2.3:a:demo:demosrv:1.0:*:*:*:*:*:*:*"], 9.8,
                          exploit="https://example.org/poc")],
}


@pytest.fixture
def fake_nvd(monkeypatch):
    """Remplace l'accès réseau : répond comme l'API NVD 2.0, avec pagination."""
    calls = []

    def http_get(params):
        calls.append(params)
        _, _, _, vendor, product = params["virtualMatchString"].split(":")
        items = NVD.get(f"{vendor}:{product}", [])
        start, per = int(params["startIndex"]), 2   # petites pages pour tester la pagination
        return {"resultsPerPage": per, "startIndex": start, "totalResults": len(items),
                "vulnerabilities": items[start:start + per]}
    monkeypatch.setattr(nvd, "_http_get", http_get)
    return calls


def svc(product, version, port=80, extrainfo="", cpe=()):
    return Service("10.10.11.5", port, product=product, version=version, extrainfo=extrainfo, cpe=list(cpe))


def found(st, conf=None):
    return {f.cve for f in st.findings if f.source == "cve" and (conf is None or f.confidence == conf)}


def scan(services, lookup=True):
    st = State(name="x", target="10.10.11.5", services=services)
    if lookup:
        cves.lookup_online(cves.products_needed(st))
    cves.refresh(st)
    return st


@pytest.mark.parametrize("version,spec,ok", [
    ("2.4.49", "==2.4.49", True), ("2.4.50", "==2.4.49", False),
    ("2.4.50", ">=2.4.49,<=2.4.50", True), ("2.4.51", ">=2.4.49,<=2.4.50", False),
    ("7.6p1", "<7.7", True), ("7.7p1", "<7.7", False), ("7.7", "<7.7", False),
    ("9.3p1", "<9.3p2", True), ("9.3", "<9.3p1", True),
    ("1.0rc1", "<1.0.1", True), ("10.0", ">9.9", True),
])
def test_in_range(version, spec, ok):
    assert in_range(version, spec) is ok


def test_match_criteria():
    assert match_criteria("2.4.49", {"version": "2.4.49", "update": "*"}) == (True, "==2.4.49", True)
    assert match_criteria("2.4.50", {"version": "2.4.49", "update": "*"})[0] is False
    assert match_criteria("7.2", {"version": "7.2", "update": "p2"})[0] is True        # nmap « 7.2 » = 7.2p2
    assert match_criteria("7.2p1", {"version": "7.2", "update": "p2"})[0] is False
    assert match_criteria("7.4", {"version": "*", "versionEndIncluding": "7.7"}) == (True, "<=7.7", True)
    assert match_criteria("2.4", {"version": "*", "versionEndIncluding": "2.4.52"}) == (True, "<=2.4.52", False)
    assert match_criteria("1.0", {"version": "*", "update": "*"}) == (True, "*", False)


def test_target_label_hides_port_when_falsy():
    # port=0 : logiciel lu dans un shell (Docker/runc/containerd...), pas un service réseau scanné.
    sans_port = Service("10.10.11.5", 0, protocol="local-docker-engine", product="Docker Engine", version="24.0.7")
    assert cves.target_label(sans_port) == "10.10.11.5 Docker Engine 24.0.7"
    avec_port = Service("10.10.11.5", 2375, product="Docker Engine", version="24.0.7")
    assert cves.target_label(avec_port) == "10.10.11.5:2375 Docker Engine 24.0.7"


def test_parse_nvd_item_and_aliases():
    c = nvd.parse_cve(NVD["apache:http_server"][0], "apache", "http_server")
    assert c.id == "CVE-2021-41773" and c.score == 7.5 and c.vector == "NETWORK" and c.kev == "2021-11-03"
    assert c.exploits == ["https://www.exploit-db.com/exploits/50383"] and c.matches[0]["version"] == "2.4.49"
    v2 = nvd.parse_cve(NVD["samba:samba"][0], "samba", "samba")
    assert v2.score == 10.0 and v2.vector == "NETWORK" and v2.matches[0]["versionEndExcluding"] == "4.4.14"
    assert nvd.products_for(svc("nginx", "1.18.0", cpe=["cpe:/a:igor_sysoev:nginx:1.18.0"])) == [("f5", "nginx"), ("nginx", "nginx")]
    assert nvd.products_for(svc("OpenSSH", "7.4", 22)) == [("openbsd", "openssh")]       # sans CPE : table de secours
    assert nvd.products_for(svc("Truc inconnu", "1.0")) == []
    assert nvd.products_for(svc("Linux", "5.4", cpe=["cpe:/o:linux:linux_kernel"])) == []    # pas les OS


def test_no_version_no_lookup(fake_nvd):
    st = scan([svc("Apache httpd", ""), svc("vsftpd", "", 21)])
    assert found(st) == set() and fake_nvd == []


def test_exact_version_exploit_is_probable(fake_nvd):
    st = scan([svc("Apache httpd", "2.4.49", cpe=["cpe:/a:apache:http_server:2.4.49"]),
               svc("vsftpd", "2.3.4", 21, cpe=["cpe:/a:vsftpd:vsftpd:2.3.4"])])
    assert found(st, PROBABLE) == {"CVE-2021-41773", "CVE-2021-42013", "CVE-2011-2523"}
    assert found(st, VERIFY) == {"CVE-2022-22720"}                       # dans la plage, mais pas d'exploit
    assert "CVE-2021-40438" not in found(st) and "CVE-2019-0211" not in found(st)   # hors plage
    f = next(f for f in st.findings if f.cve == "CVE-2021-41773")
    assert f.kev and f.score == 7.5 and f.exploit.endswith("/50383") and f.checkable
    assert "CISA KEV" in f.detail and "CVSS 7.5" in f.detail and "msf exploit" in f.detail
    assert f.title.startswith("CVE-2021-41773 — ") and f.url == "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"
    # Description du NVD quand ChocoScan n'a pas de titre en français
    assert next(f for f in st.findings if f.cve == "CVE-2022-22720").title == "CVE-2022-22720 — Some flaw."


def test_backport_local_and_partial_go_to_verify(fake_nvd):
    st = scan([svc("OpenSSH", "7.6p1 Ubuntu 4ubuntu0.3", 22, "Ubuntu Linux; protocol 2.0")])
    assert found(st, PROBABLE) == set() and found(st, VERIFY) == {"CVE-2018-15473", "CVE-2021-41617"}
    assert "rétroporté" in next(f for f in st.findings if f.cve == "CVE-2018-15473").detail
    st = scan([svc("OpenSSH", "7.4", 22)])
    assert found(st, PROBABLE) == {"CVE-2018-15473"}
    assert "attaque locale" in next(f for f in st.findings if f.cve == "CVE-2021-41617").detail
    st = scan([svc("OpenSSH", "7.2", 22)])                               # nmap « 7.2 » = 7.2p2
    assert "CVE-2016-6210" in found(st, PROBABLE)
    st = scan([svc("Apache httpd", "2.4", cpe=["cpe:/a:apache:http_server:2.4"])])
    assert found(st, PROBABLE) == set() and "version partielle" in st.findings[0].detail


def test_nmap_sample_gives_few_reliable_cves(fake_nvd):
    st = State(name="x", target="192.168.1.1")
    st.services = parse_xml((FIX / "nmap_sample.xml").read_text()).services
    cves.lookup_online(cves.products_needed(st))
    n = cves.refresh(st)
    probable = found(st, PROBABLE)
    assert {"CVE-2021-41773", "CVE-2011-2523", "CVE-2018-15473"} <= probable
    assert len(probable) <= 6 and n <= 12                                 # la v1 en sortait des dizaines


def test_nmap_cpe_is_parsed():
    xml = """<nmaprun><host><address addr="10.0.0.1" addrtype="ipv4"/><ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.18.0">
      <cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
    </ports></host></nmaprun>"""
    s = parse_xml(xml).services[0]
    assert s.cpe == ["cpe:/a:igor_sysoev:nginx:1.18.0", "cpe:/o:linux:linux_kernel"]


def test_cache_pagination_and_offline(fake_nvd, monkeypatch):
    products = [("apache", "http_server")]
    assert cves.lookup_online(products)["status"] == "ok"
    assert len(fake_nvd) == 3                                            # 5 CVE, pages de 2
    assert len(nvd.cached("apache", "http_server")) == 5
    cves.lookup_online(products)
    assert len(fake_nvd) == 3                                            # cache de 24 h : pas de requête

    def down(params):
        raise nvd.NvdError("NVD injoignable (Name or service not known)")
    monkeypatch.setattr(nvd, "_http_get", down)
    status = cves.lookup_online(products, force=True)
    assert status["status"] == "offline" and "cache" in status["message"]
    st = scan([svc("Apache httpd", "2.4.49", cpe=["cpe:/a:apache:http_server:2.4.49"])], lookup=False)
    assert "CVE-2021-41773" in found(st, PROBABLE)                       # le cache sert encore
    assert cves.lookup_online([("x", "y")])["status"] == "offline"


def test_refresh_keeps_verdicts(fake_nvd):
    st = scan([svc("vsftpd", "2.3.4", 21)])
    cves.apply_verdict(st, "CVE-2011-2523", "10.10.11.5", 21, False)
    cves.refresh(st)
    f = [f for f in st.findings if f.cve == "CVE-2011-2523"][0]
    assert f.confidence == DISMISSED and "preuve non trouvée" in f.detail


def test_user_checks_d_and_validation(isolated_home):
    d = isolated_home / "checks.d"
    d.mkdir(parents=True)
    (d / "mine.yaml").write_text(yaml.safe_dump([
        {"id": "CVE-2099-0001", "title": "t", "exploit": "msf x"},
        {"id": "pas-une-cve", "title": "t"},
    ]))
    known = cves.load_known()
    assert "CVE-2099-0001" in known and "CVE-2021-41773" in known
    with pytest.raises(ValueError):
        cves.validate_known({"id": "CVE-2099-0002", "versions": ["1.0"]})    # plus de base de versions


def wait_for(c, pred, tries=80):
    for _ in range(tries):
        st = c.get("/api/workspaces/box", headers=H).json()
        if pred(st):
            return st
        time.sleep(0.1)
    raise AssertionError(st.get("cve_lookup"))


def test_lookup_endpoint_and_journal(isolated_home, fake_nvd):
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
        Workspace("box").update(lambda st: st.services.append(
            Service("10.10.11.5", 80, product="Apache httpd", version="2.4.49", cpe=["cpe:/a:apache:http_server:2.4.49"])))
        r = c.post("/api/workspaces/box/cves/lookup", headers=H)
        assert r.json() == {"started": True, "products": 1}
        st = wait_for(c, lambda st: st["cve_lookup"].get("status") == "ok")
        assert {"CVE-2021-41773", "CVE-2021-42013"} <= {f["cve"] for f in st["findings"] if f["confidence"] == PROBABLE}
        vuln = [e for e in st["journal"] if e["kind"] == "vuln"]
        assert vuln and "CVE-2021-41773" in vuln[0]["text"] and vuln[0]["phase"] == "exploits"


def test_verify_flow_confirms_with_real_job(isolated_home, fake_nvd):
    """Une vraie commande de vérification (python3) confirme la CVE de bout en bout."""
    d = isolated_home / "checks.d"
    d.mkdir(parents=True)
    (d / "demo.yaml").write_text(yaml.safe_dump([{
        "id": "CVE-2099-1234", "title": "Démo",
        "check": {"needs": "python3", "cmd": "python3 -c \"print('VULNERABLE on', '{host}', '{port}')\"",
                  "confirm": "VULNERABLE on"}}]))
    demo = dict(product="DemoSrv", version="1.0", cpe=["cpe:/a:demo:demosrv:1.0"])
    cves.lookup_online([("demo", "demosrv")])
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
        Workspace("box").update(lambda st: (st.services.append(Service("10.10.11.5", 9000, **demo)), cves.refresh(st)))
        f = [f for f in c.get("/api/workspaces/box", headers=H).json()["findings"] if f["source"] == "cve"][0]
        assert f["confidence"] == PROBABLE and f["checkable"]
        r = c.post("/api/workspaces/box/cves/verify", headers=H, json={"all": True})
        assert r.status_code == 200, r.text
        st = wait_for(c, lambda st: [f for f in st["findings"] if f["source"] == "cve"][0]["confidence"] != PROBABLE, 50)
        assert [f for f in st["findings"] if f["source"] == "cve"][0]["confidence"] == CONFIRMED
        # La commande et la ligne qui la confirment restent liées à la CVE, jusqu'au rapport
        proof = [f for f in Workspace("box").load().findings if f.source == "cve"][0].proofs[0]
        job = next(j for j in c.get("/api/workspaces/box/jobs", headers=H).json() if proof["ref"] == f"job:{j['id']}")
        assert proof["command"] == job["command"] and "VULNERABLE on 10.10.11.5 9000" in proof["text"]
        assert "VULNERABLE on 10.10.11.5 9000" in c.get("/api/workspaces/box/writeup.md?style=pentest", headers=H).text
        # Hors scope : refusé
        Workspace("box").update(lambda st: (st.services.append(Service("8.8.8.8", 9000, **demo)), cves.refresh(st)))
        r = c.post("/api/workspaces/box/cves/verify", headers=H,
                   json={"cve": "CVE-2099-1234", "host": "8.8.8.8", "port": 9000})
        assert r.status_code == 400 and "scope" in r.text


def test_script_nmap_vuln_devient_cve_confirmee_avec_exploit():
    """Une faille prouvée par un script vuln de nmap (ex. smb-vuln-ms17-010 sur Blue) devient une
    CVE confirmée reliée à checks.yaml, pour que l'onglet Accès propose son module Metasploit."""
    from chocoscan import access
    from chocoscan.cves import load_known, refresh
    xml = ('<nmaprun><host><address addr="10.10.10.40" addrtype="ipv4"/>'
           '<ports><port protocol="tcp" portid="445"><state state="open"/>'
           '<service name="microsoft-ds"/></port></ports>'
           '<hostscript><script id="smb-vuln-ms17-010" '
           'output="VULNERABLE:&#10;    State: VULNERABLE&#10;    IDs:  CVE:CVE-2017-0143"/>'
           '</hostscript></host></nmaprun>')
    r = parse_xml(xml)
    st = State("blue", "10.10.10.40")
    st.services, st.findings = r.services, list(r.findings)
    refresh(st)
    cve = [f for f in st.findings if f.source == "cve"]
    assert [f.cve for f in cve] == ["CVE-2017-0144"] and cve[0].confidence == CONFIRMED
    plan = access.plan(st, load_known(), access.MsfContext(lhost="10.10.14.5"))
    mods = [c["ref"] for row in plan for c in row["candidates"] if c["kind"] == "metasploit"]
    assert "exploit/windows/smb/ms17_010_eternalblue" in mods


def test_script_cgi_trouve_propose_shellshock_a_verifier():
    """Un .sh sous /cgi-bin/ (gobuster, ffuf, feroxbuster) : nmap http-shellshock ne teste que
    « / » par défaut et ne le trouverait jamais tout seul (cas Shocker) : on le propose à vérifier
    directement sur le script trouvé."""
    from chocoscan.cves import cgi_shellshock_findings, load_known
    st = State("shocker", "10.10.10.56", services=[Service(host="10.10.10.56", port=80,
                                                           product="Apache httpd", version="2.4.18")])
    st.findings = [
        Finding(source="gobuster", title="200 /cgi-bin/user.sh", url="http://10.10.10.56/cgi-bin/user.sh", status=200),
        Finding(source="gobuster", title="403 /cgi-bin/blocked.sh", url="http://10.10.10.56/cgi-bin/blocked.sh", status=403),
        Finding(source="ffuf", title="200 /index.php", url="http://10.10.10.56/index.php", status=200),
    ]
    out = cgi_shellshock_findings(st, load_known(), set())
    assert len(out) == 1
    f = out[0]
    assert (f.cve, f.host, f.port, f.target, f.checkable) == (
        "CVE-2014-6271", "10.10.10.56", 80, "http://10.10.10.56/cgi-bin/user.sh", True)


def test_verification_shellshock_vise_le_script_precis_pas_la_racine(isolated_home):
    """La commande de vérification doit cibler l'URL exacte du script trouvé (dans `target`),
    pas juste host:port, sinon le curl -A tape sur « / » et ne prouve jamais rien (Shocker)."""
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "shocker", "target": "10.10.10.56"})
        Workspace("shocker").update(lambda st: (
            st.services.append(Service("10.10.10.56", 80, product="Apache httpd", version="2.4.18")),
            st.findings.append(Finding(source="cve", title="CVE-2014-6271 — Shellshock", cve="CVE-2014-6271",
                                      confidence=VERIFY, host="10.10.10.56", port=80, checkable=True,
                                      target="http://10.10.10.56/cgi-bin/user.sh"))))
        r = c.post("/api/workspaces/shocker/cves/verify", headers=H,
                   json={"cve": "CVE-2014-6271", "host": "10.10.10.56", "port": 80})
        assert r.status_code == 200, r.text
        job = r.json()["jobs"][0]
        assert "http://10.10.10.56/cgi-bin/user.sh" in job["command"] and job["command"].count("10.10.10.56") == 1


def test_cve_du_nvd_prime_sur_le_script_nmap():
    """Si le NVD a déjà trouvé la CVE (avec sa description, son score), on ne la duplique pas
    depuis le script nmap : une seule entrée, celle du NVD."""
    from chocoscan.cves import nmap_vuln_findings, load_known
    st = State("box", "10.10.10.3")
    st.findings = [__import__("chocoscan.workspace", fromlist=["Finding"]).Finding(
        source="nmap", title="distcc-cve2004-2687 sur le port 3632", host="10.10.10.3", port=3632)]
    out = nmap_vuln_findings(st, load_known(), already={("CVE-2004-2687", "10.10.10.3", 3632)})
    assert out == []
