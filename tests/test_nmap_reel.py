"""
Ce que le vrai nmap affiche, et ce que ChocoScan en fait.

fixtures/nmap_versions_reelles.xml vient de nmap 7.94 lancé sur de vrais services (Samba 4.19.5,
MariaDB 10.11.14, Flask, `php -S`…) : ses noms et ses versions ne sont pas toujours ceux du logiciel.
"""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from chocoscan import cves, nvd, quests, versions
from chocoscan.cves import PROBABLE, VERIFY
from chocoscan.parsers.nmap import parse_xml
from chocoscan.parsers.searchsploit import parse_text
from chocoscan.playbooks import Step, expand_step
from chocoscan.server import create_app
from chocoscan.workspace import Finding, Service, State, WebApp, Workspace

H = {"X-Token": "t"}

XML = (Path(__file__).parent / "fixtures" / "nmap_versions_reelles.xml").read_text(encoding="utf-8")


def services() -> dict[int, Service]:
    return {s.port: s for s in parse_xml(XML).services}


def cve(cve_id, exploit="https://www.exploit-db.com/exploits/1", kev="", **rng):
    """Une CVE du NVD : attaque réseau, exploit public, plage de versions."""
    return nvd.NvdCve(id=cve_id, score=9.8, vector="NETWORK", kev=kev, exploits=[exploit] if exploit else [],
                      matches=[{"version": "*", "update": "*", **rng}])


def found(svcs, base) -> dict[str, str]:
    """{CVE: confiance} pour ces services, avec {(éditeur, produit): [CVE]} à la place du NVD."""
    st = State(name="box", target="127.0.0.1", services=list(svcs))
    cves.refresh(st, lookup=lambda v, p: base.get((v, p), []), known={}, kev_entries=[])
    return {f.cve: f.confidence for f in st.findings}


# ── Sites web que nmap ne reconnaît pas ───────────────────────────────────────

def test_un_site_flask_que_nmap_appelle_upnp_est_un_site_web():
    """Flask sur le port 5000 : nmap affiche « 5000/tcp open upnp? ». Sans URL, rien n'était énuméré."""
    res = parse_xml(XML)
    assert "http://127.0.0.1:5000" in res.urls
    svc = services()[5000]
    assert svc.name == "http"
    assert (svc.product, svc.version, svc.extrainfo) == ("Werkzeug", "3.1.9", "Python/3.13.18")


def scan(port, service):
    return parse_xml(f'<nmaprun><host><address addr="10.10.11.5" addrtype="ipv4"/><ports><port protocol="tcp" '
                     f'portid="{port}"><state state="open"/>{service}</port></ports></host></nmaprun>')


def test_site_inconnu_en_tls_ou_sans_entete_server():
    fp = (r'servicefp="SF-Port8443-TCP:V=7.94%r(GetRequest,1C,&quot;HTTP/1\.0\x20302\x20Found\r\n'
          r'Location:\x20/web\r\n\r\n&quot;);"')
    res = scan(8443, f'<service name="https-alt" tunnel="ssl" {fp} method="table" conf="3"/>')
    assert res.urls == ["https://10.10.11.5:8443"]
    res = scan(55555, f'<service name="unknown" {fp} method="table" conf="3"/>')
    assert res.urls == ["http://10.10.11.5:55555"] and res.services[0].name == "http"
    assert res.services[0].product == ""
    # Pas de tunnel, et une erreur 400 en clair : le serveur attend du TLS
    fp = fp.replace("302\\x20Found", "400\\x20Bad\\x20Request")
    assert scan(8443, f'<service name="https-alt" {fp} method="table" conf="3"/>').urls == ["https://10.10.11.5:8443"]


def test_un_service_inconnu_qui_ne_parle_pas_http_ne_devient_pas_un_site():
    fp = (r'servicefp="SF-Port9999-TCP:V=7.94%r(NULL,5,&quot;hello&quot;)%r(GetRequest,14,'
          r'&quot;unknown\x20command\x20GET\x20/\x20HTTP/1\.0\n&quot;);"')
    res = scan(9999, f'<service name="abyss" {fp} method="table" conf="3"/>')
    assert res.urls == [] and res.services[0].name == "abyss"


@pytest.mark.parametrize("port", [5985, 47001, 5357])
def test_winrm_n_est_pas_un_site_a_enumerer(port):
    """Service système de Windows (HTTPAPI) : 404 partout. ffuf, WhatWeb et nuclei y perdaient leur temps."""
    svc = '<service name="http" product="Microsoft HTTPAPI httpd" version="2.0" extrainfo="SSDP/UPnP" method="probed"/>'
    assert scan(port, svc).urls == []
    assert scan(80, svc).urls == ["http://10.10.11.5"]            # port 80 : un vrai site derrière un vhost


def test_cups_a_une_interface_web():
    assert scan(631, '<service name="ipp" product="CUPS" version="2.4" method="probed"/>').urls == [
        "http://10.10.11.5:631"]


# ── Versions ──────────────────────────────────────────────────────────────────

def test_versions_du_vrai_nmap():
    got = {p: (versions.version(s), bool(versions.approximate(s))) for p, s in services().items()}
    assert got == {
        21: ("3.0.5", False), 22: ("9.6p1", False), 53: ("9.18.39", False), 80: ("2.4.49", False),
        445: ("", False),               # « 4.6.2 » est écrit en dur dans nmap pour tout Samba récent (ici 4.19.5)
        3306: ("10.11.14", False),      # « 5.5.5- » n'est là que pour les vieux clients MySQL
        5000: ("3.1.9", False), 6379: ("7.0.15", False), 8000: ("0.6", False),
        8088: ("5.5", True),            # « 5.5 or later » : c'est un PHP 8.3
    }


@pytest.mark.parametrize("raw,approx", [
    ("9.6.0 or later", True), ("10.3.23 or earlier", True), ("13.5 - 13.8", True), ("3.0 or 3.1", True),
    ("9.3.14 - 9.3.15 or 9.4.6 - 9.4.8", True), ("1.00-pre7 - 1.14.0", True), ("0.9.X", True), ("2.1.2+", True),
    ("8.9p1 Ubuntu 3ubuntu0.1", False), ("3.0.20-Debian", False), ("3.4p1 with CMU Andrew patches", False),
    ("8.00.818; SP3+ MS03-031", False), ("14.00.1000.00; RTM", False), ("", False), ("3.X - 4.X", False),
])
def test_version_approchee(raw, approx):
    assert bool(versions.approximate(Service("h", 1, version=raw))) is approx


def test_le_samba_de_nmap_ne_donne_pas_sambacry():
    """CVE-2017-7494 (4.6.0 à 4.6.4) sortait « probable » sur tous les Samba récents."""
    base = {("samba", "samba"): [cve("CVE-2017-7494", versionStartIncluding="4.6.0", versionEndExcluding="4.6.4")]}
    assert found([services()[445]], base) == {}
    old = Service("h", 445, product="Samba smbd", version="4.6.2-Debian", cpe=["cpe:/a:samba:samba:4.6.2-debian"])
    assert found([old], base) == {"CVE-2017-7494": VERIFY}       # donnée par la machine elle-même (smb-os-discovery)


def test_mariadb_n_est_pas_un_mysql_5_5():
    base = {("mariadb", "mariadb"): [cve("CVE-A", versionStartIncluding="10.11.0", versionEndExcluding="10.11.15"),
                                     cve("CVE-B", versionEndExcluding="5.5.60")],
            ("oracle", "mysql"): [cve("CVE-C", versionEndIncluding="11.0")]}
    assert found([services()[3306]], base) == {"CVE-A": VERIFY}
    old = Service("h", 3306, product="MySQL", version="5.5.5-10.11.14-MariaDB", cpe=["cpe:/a:mysql:mysql:5.5.5-10.11.14-mariadb"])
    assert found([old], base) == {"CVE-A": PROBABLE}


def test_version_approchee_jamais_probable():
    """« PostgreSQL 9.6.0 or later » est souvent un PostgreSQL 14 : à vérifier, et seulement ce qui s'exploite."""
    base = {("postgresql", "postgresql"): [
        cve("CVE-2019-9193", versionStartIncluding="9.3", versionEndIncluding="11.2"),
        cve("CVE-SANS-EXPLOIT", exploit="", versionEndExcluding="11.0")]}
    svc = Service("h", 5432, product="PostgreSQL DB", version="9.6.0 or later", cpe=["cpe:/a:postgresql:postgresql"])
    st = State(name="box", target="h", services=[svc])
    cves.refresh(st, lookup=lambda v, p: base.get((v, p), []), known={}, kev_entries=[])
    assert [(f.cve, f.confidence) for f in st.findings] == [("CVE-2019-9193", VERIFY)]
    assert "9.6.0 or later" in st.findings[0].detail
    exact = Service("h", 5432, product="PostgreSQL DB", version="9.6.0", cpe=["cpe:/a:postgresql:postgresql:9.6.0"])
    assert found([exact], base)["CVE-2019-9193"] == PROBABLE


def test_chaque_produit_garde_sa_version():
    """« Werkzeug httpd 2.0.2 (Python 3.8.10) » : nmap ne donne de CPE que pour Python, comparé à 2.0.2."""
    svc = Service("h", 5000, name="http", product="Werkzeug httpd", version="2.0.2", extrainfo="Python 3.8.10",
                  cpe=["cpe:/a:python:python:3.8.10"])
    assert set(nvd.sought(svc)) == {("python", "python", "3.8.10"), ("palletsprojects", "werkzeug", "2.0.2")}
    base = {("python", "python"): [cve("CVE-PY2", versionEndExcluding="2.7.18"),
                                   cve("CVE-PY3", versionStartIncluding="3.8.0", versionEndExcluding="3.8.11")],
            ("palletsprojects", "werkzeug"): [cve("CVE-WZ", versionEndExcluding="2.2.3")]}
    assert found([svc], base) == {"CVE-PY3": PROBABLE, "CVE-WZ": PROBABLE}
    tomcat = Service("h", 8080, name="http", product="Apache Tomcat/Coyote JSP engine", version="1.1",
                     extrainfo="Tomcat 7.0.88", cpe=["cpe:/a:apache:coyote_http_connector:1.1", "cpe:/a:apache:tomcat:7.0.88"])
    assert ("apache", "tomcat", "7.0.88") in nvd.sought(tomcat)
    # Un CPE sans version, d'un autre logiciel que celui dont nmap donne la version : on ne sait rien de lui
    portal = Service("h", 80, product="Liferay Portal", version="6.1", cpe=["cpe:/a:apache:tomcat"])
    assert nvd.sought(portal) == []


@pytest.mark.parametrize("product,version,extra,cpe,wanted", [
    ("Redis key-value store", "5.0.7", "", "cpe:/a:redislabs:redis:5.0.7", ("redis", "redis")),
    ("Elasticsearch REST API", "1.1.1", "", "cpe:/a:elasticsearch:elasticsearch:1.1.1", ("elastic", "elasticsearch")),
    ("HttpFileServer httpd", "2.3", "", "cpe:/a:rejetto:httpfileserver:2.3", ("rejetto", "http_file_server")),
    ("Dropbear sshd", "2019.78", "", "cpe:/a:matt_johnston:dropbear_ssh_server:2019.78", ("dropbear_ssh_project", "dropbear_ssh")),
    ("CUPS", "2.4", "", "cpe:/a:apple:cups:2.4", ("openprinting", "cups")),
    ("Indy httpd", "18.1.37.13946", "Paessler PRTG bandwidth monitor", "cpe:/a:indy:httpd:18.1.37.13946",
     ("paessler", "prtg_network_monitor")),
    ("CouchDB httpd", "2.0.0", "Erlang OTP/17", "", ("apache", "couchdb")),
    ("JAMES smtpd", "2.3.2", "", "", ("apache", "james_server")),
])
def test_noms_du_nvd(product, version, extra, cpe, wanted):
    """nmap et le NVD ne nomment pas l'éditeur pareil : ces logiciels n'avaient jamais de CVE."""
    svc = Service("h", 1, product=product, version=version, extrainfo=extra, cpe=[cpe] if cpe else [])
    assert (*wanted, version) in nvd.sought(svc)


# ── Recherche dans Exploit-DB ─────────────────────────────────────────────────

@pytest.mark.parametrize("product,version,extra,query", [
    ("Samba smbd", "3.0.20-Debian", "workgroup: WORKGROUP", "Samba 3.0.20"),
    ("Microsoft IIS httpd", "6.0", "", "Microsoft IIS 6.0"),
    ("HttpFileServer httpd", "2.3", "", "HTTP File Server 2.3"),
    ("MiniServ", "1.910", "Webmin httpd", "Webmin 1.910"),
    ("JAMES smtpd", "2.3.2", "", "JAMES 2.3.2"),
    ("Exim smtpd", "4.89", "", "Exim 4.89"),
    ("Elasticsearch REST API", "1.4.2", "", "Elasticsearch 1.4.2"),
    ("CouchDB httpd", "2.0.0", "Erlang OTP/17", "CouchDB 2.0.0"),
    ("PostgreSQL DB", "9.6.0 or later", "", "PostgreSQL 9.6"),
    ("Redis key-value store", "4.0.9", "", "Redis 4.0.9"),
    ("Apache httpd", "2.4.49", "(Unix)", "Apache HTTP Server 2.4.49"),
    ("MySQL", "5.0.51a-3ubuntu5", "", "MySQL 5.0.51a"),
    ("MySQL", "5.5.5-10.11.14-MariaDB-0ubuntu0.24.04.1", "", "MariaDB 10.11.14"),
    ("Indy httpd", "18.1.37.13946", "Paessler PRTG bandwidth monitor", "PRTG 18.1.37.13946"),
    ("OpenSSH", "7.2p2 Ubuntu 4ubuntu2.8", "Ubuntu Linux; protocol 2.0", "OpenSSH 7.2p2"),
    ("Microsoft SQL Server 2000", "8.00.766; SP3a", "", "Microsoft SQL Server 2000"),
    ("ProFTPD", "1.3.5", "", "ProFTPD 1.3.5"),
    ("mini_httpd", "1.19", "", "mini_httpd 1.19"),
    ("Apache Tomcat", "8.5.5", "", "Apache Tomcat 8.5.5"),
    # Pas de version, ou une qui ne veut rien dire : le nom seul
    ("Samba smbd", "4.6.2", "", "Samba"),
    ("Samba smbd", "3.X - 4.X", "", "Samba"),
    ("Apache Tomcat/Coyote JSP engine", "1.1", "", "Apache Tomcat"),
    # Un nom d'éditeur seul sortirait tout Exploit-DB : on garde celui de nmap
    ("Microsoft ftpd", "5.0", "", "Microsoft ftpd 5.0"),
    ("AN httpd", "1.42", "", "AN httpd 1.42"),
])
def test_requete_exploit_db(product, version, extra, query):
    """Vérifié avec le vrai searchsploit : « Samba smbd 3.0.20-Debian » ne trouve rien, « Samba 3.0.20 » si."""
    assert versions.exploit_query(product, version, extra) == query


def test_le_playbook_cherche_chaque_version_connue():
    st = State(name="box", target="127.0.0.1", services=list(services().values()), webapps=[
        WebApp("http://box.htb", "box.htb", 80, "WordPress", "5.0.0", "cpe:/a:wordpress:wordpress", "whatweb"),
        WebApp("http://box.htb:8080", "box.htb", 8080, "Apache Tomcat", "8.5.5", "cpe:/a:apache:tomcat", "webver")])
    items, _ = expand_step(Step("searchsploit", for_each="service", max=20), st)
    got = [i["query"] for i in items]
    assert {"vsftpd 3.0.5", "MariaDB 10.11.14", "Werkzeug 3.1.9", "WordPress 5.0.0", "Apache Tomcat 8.5.5"} <= set(got)
    assert not [q for q in got if q.startswith("Samba")]          # sans version, le nom seul noierait les pistes
    only = State(name="box", target="h", services=[Service("h", 445, product="Samba smbd", version="4.6.2")])
    assert expand_step(Step("searchsploit", for_each="service"), only) == ([], "aucune version de service détectée")


def test_la_quete_propose_la_meme_recherche():
    st = State(name="box", target="10.10.10.3", services=[Service("10.10.10.3", 445, product="Samba smbd", version="3.0.20-Debian")],
               findings=[Finding(source="cve", title="CVE-2007-2447", cve="CVE-2007-2447", confidence="à vérifier",
                                 host="10.10.10.3", port=445)])
    q = next(q for q in quests.build(st, [])["quests"] if q.get("cve") == "CVE-2007-2447")
    assert q["command"] == "searchsploit Samba 3.0.20"


def test_versions_des_extensions_ecartees():
    """searchsploit compare 5.0.0 à toutes les versions du titre : celles des extensions n'ont rien à voir."""
    def titles(query, *names):
        out = json.dumps({"SEARCH": query, "RESULTS_EXPLOIT": [{"Title": t, "EDB-ID": str(i)} for i, t in enumerate(names, 1)]})
        return [f.title for f in parse_text(out).findings]
    core = ["WordPress Core 5.0.0 - Crop-image Shell Upload (Metasploit)", "WordPress Core < 5.2.3 - Viewing Private Posts"]
    plugins = ["WordPress Plugin Booster for WooCommerce <= 5.4.3 - Authentication Bypass",
               "NEX-Forms WordPress plugin < 7.9.7 - Authenticated SQL Injection (SQLi)"]
    assert titles("WordPress 5.0.0", *core, *plugins) == core
    assert titles("wordpress plugin booster", *plugins) == plugins             # cherché exprès
    assert titles("WordPress", *core, *plugins) == core + plugins              # sans version : tout
    php = ["PHP 8.1.0-dev - 'User-Agentt' Remote Code Execution (RCE)", "PHP < 8.3.8 - Unauthenticated RCE (Windows)"]
    assert titles("PHP 8.1.0", *php, "ActualAnalyzer Server <= 8.23 - 'rf' Remote File Inclusion", "phpMyChat 9.0 - X") == php


def test_les_recherches_sont_proposees_dans_la_fenetre_lancer(isolated_home):
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "127.0.0.1"})
        Workspace("box").update(lambda st: st.services.extend(services().values()))
        r = c.get("/api/workspaces/box/exploit-queries", headers=H)
        assert r.status_code == 200 and "MariaDB 10.11.14" in r.json()["queries"]
        assert c.get("/api/workspaces/box/exploit-queries").status_code in (401, 403)
