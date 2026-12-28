"""Onglet OSINT (scope, garde-fous, identifiants, SPF/DMARC, parseurs) et outils Docker / Kubernetes."""

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from chocoscan import dashboard, osint, osinttools
from chocoscan.parsers import osint as osint_parsers
from chocoscan.registry import load_registry
from chocoscan.server import create_app
from chocoscan.workspace import State, Workspace

H = {"X-Token": "t"}


def state(**kw):
    st = State(name="o", target="10.0.0.1")
    for k, v in kw.items():
        setattr(st, k, v)
    return st


def test_osint_phase_first_and_tools():
    reg = load_registry()
    assert list(reg.phases)[0] == "osint" and reg.phases["osint"] == "OSINT"
    ids = [t.id for t in reg.tools.values() if t.phase == "osint"]
    assert ids == ["osint-harvester", "osint-mail", "osint-trufflehog", "osint-ip", "osint-meta", "site-words", "osint-crosslinked",
                   "osint-names-scrape", "osint-spiderfoot", "osint-holehe", "osint-whois", "osint-dnsrecon", "osint-sherlock"]
    assert reg.tools["osint-crosslinked"].nobounty and reg.tools["osint-sherlock"].nobounty
    assert reg.tools["osint-holehe"].nobounty and reg.tools["osint-holehe"].to_dict()["nobounty"]
    assert not reg.tools["osint-harvester"].nobounty


def test_scope_kinds_and_checks():
    assert osint.validate_scope([" https://Contoso.com/ ", "github.com/Contoso", "contoso.com", ""]) == \
        ["contoso.com", "github.com/contoso"]
    for bad in ("contoso", "github.com/a/b", "../x", "*.contoso.com"):
        with pytest.raises(ValueError):
            osint.validate_scope([bad])
    st = state(osint_scope=["contoso.com", "github.com/contoso"], scope=["fabrikam.com"])
    assert osint.domain_allowed(st, "mail.contoso.com") and osint.domain_allowed(st, "fabrikam.com")
    assert not osint.domain_allowed(st, "contoso.com.evil.io")
    assert osint.org_allowed(st, "Contoso") and not osint.org_allowed(st, "fabrikam")
    assert osint.email_allowed(st, "jean.dupont@contoso.com") and not osint.email_allowed(st, "jean@gmail.com")

    tools = load_registry().tools
    osint.check_values(tools["osint-harvester"], {"osint_domain": "contoso.com"}, st)
    with pytest.raises(PermissionError):
        osint.check_values(tools["osint-harvester"], {"osint_domain": "northwind.com"}, st)
    with pytest.raises(ValueError):
        osint.check_values(tools["osint-harvester"], {"osint_domain": "contoso com"}, st)
    with pytest.raises(PermissionError):
        osint.check_values(tools["osint-trufflehog"], {"github_org": "fabrikam"}, st)
    with pytest.raises(PermissionError):              # adresse personnelle : refusée
        osint.check_values(tools["osint-holehe"], {"email": "jean.dupont@gmail.com"}, st)
    osint.check_values(tools["osint-holehe"], {"email": "jean.dupont@contoso.com"}, st)
    with pytest.raises(PermissionError):              # pas en bug bounty
        osint.check_values(tools["osint-holehe"], {"email": "jean.dupont@contoso.com"}, st, "bounty")


def test_names_to_usernames():
    assert osint.split_name("Jean Dupont") == ("Jean", "Dupont")
    assert osint.split_name("DUPONT Jean") == ("Jean", "DUPONT")
    assert osint.split_name("Seul") == ("", "")
    names = ["Jean Dupont", "Hélène Lefèvre", "Jean-Pierre De La Tour", "DUPONT Jean", "x"]
    assert osint.generate(names, "prenom.nom") == ["jean.dupont", "helene.lefevre", "jeanpierre.delatour"]
    assert osint.generate(["Jean Dupont"], "p.nom") == ["j.dupont"]
    assert osint.generate(["Jean Dupont"], "nomp") == ["dupontj"]
    with pytest.raises(ValueError):
        osint.generate(["Jean Dupont"], "inconnu")
    fmt = osint.detect_format(["jean.dupont@c.com", "marie.curie@c.com", "contact@c.com", "j.doe@c.com"])
    assert fmt == {"format": "prenom.nom", "example": "jean.dupont", "share": 0.5}
    assert osint.detect_format([]) == {} and osint.detect_format(["contact@c.com"]) == {}


def test_mail_security_verdicts():
    good = osint.mail_security("c.com", ["c-com.mail.protection.outlook.com"], ["v=spf1 include:spf.protection.outlook.com -all"],
                               ["v=DMARC1; p=reject; rua=mailto:x@c.com"])
    assert not good["spoofable"] and good["provider"] == "Microsoft 365" and good["policy"] == "reject"
    none = osint.mail_security("c.com", ["aspmx.l.google.com"], ["v=spf1 include:_spf.google.com ~all"], ["v=DMARC1; p=none"])
    assert none["spoofable"] and none["provider"] == "Google Workspace" and "p=none" in none["issues"][0]
    bare = osint.mail_security("c.com", [], ["google-site-verification=x"], [])
    assert bare["spoofable"] and bare["issues"] == ["pas d'enregistrement SPF", "pas de DMARC"]
    loose = osint.mail_security("c.com", [], ["v=spf1 +all"], ["v=DMARC1; p=quarantine"])
    assert loose["spoofable"] and loose["spf_all"] == "+all"


def test_dig_output_parsing():
    out = {"MX": "10 c-com.mail.protection.outlook.com.\n", "TXT": '"v=spf1 include:a" " -all"\n"autre"\n'}

    def run(argv, **kw):
        return SimpleNamespace(stdout=out.get(argv[-2], ""))
    assert osinttools.dig("c.com", "MX", run) == ["c-com.mail.protection.outlook.com"]
    assert osinttools.dig("c.com", "TXT", run) == ["v=spf1 include:a -all", "autre"]
    with pytest.raises(SystemExit):
        osinttools.cmd_mail(SimpleNamespace(domain="pas un domaine", out="/tmp/x"))


def test_parsers(tmp_path):
    st = state(osint_scope=["contoso.com"])
    (tmp_path / "h.json").write_text(json.dumps({"emails": ["Jean.Dupont@contoso.com", "x@gmail.com", 3],
                                                 "hosts": ["vpn.contoso.com:1.2.3.4", "www.contoso.com"]}))
    r = osint_parsers.parse_harvester(tmp_path / "h", "", st)
    assert r.osint_emails == [{"email": "jean.dupont@contoso.com", "source": "theHarvester"}]
    assert r.subdomains == ["vpn.contoso.com", "www.contoso.com"]
    assert osint_parsers.parse_harvester(tmp_path / "absent", "", st).osint_emails == []

    (tmp_path / "m.json").write_text(json.dumps(osint.mail_security("contoso.com", [], [], [])))
    r = osint_parsers.parse_osintmail(tmp_path / "m", "", st)
    assert r.osint_mail["domain"] == "contoso.com" and r.findings[0].severity == "medium"

    console = "\x1b[0m********\njean.dupont@contoso.com\n********\n[+] adobe.com\n[+] dropbox.com\n[-] x.com\n"
    f = osint_parsers.parse_holehe(tmp_path / "x", console, st).findings
    assert f[0].title == "jean.dupont@contoso.com : inscrit sur 2 service(s)" and f[0].detail == "adobe.com, dropbox.com"

    secret = {"DetectorName": "AWS", "Verified": True, "Raw": "AKIAABCDEFGHIJKLMNOP",
              "SourceMetadata": {"Data": {"Github": {"repository": "https://github.com/contoso/app", "file": "cfg.py",
                                                     "link": "https://github.com/contoso/app/blob/abc/cfg.py#L3",
                                                     "commit": "abc", "email": "dev@contoso.com"}}}}
    other = {"DetectorName": "Slack", "Verified": False, "Raw": "xoxb-1", "SourceMetadata": {}}
    console = "\n".join([json.dumps(secret), json.dumps(secret), '{"level":"info"}', "texte", json.dumps(other)])
    r = osint_parsers.parse_trufflehog(tmp_path / "t", console, st)
    assert [x.severity for x in r.findings] == ["critical", "medium"]
    assert "AKIA…MNOP" in r.findings[0].detail and "AKIAABCDEFGHIJKLMNOP" not in r.findings[0].detail
    assert r.findings[0].url.startswith("https://github.com/contoso/app")
    assert len(r.creds) == 1 and r.creds[0].valid and r.creds[0].kind == "token"


def test_api_scope_view_and_users():
    Workspace("renseignement").create("10.0.0.1")
    with TestClient(create_app("t")) as c:
        prev = {"tool": "osint-harvester", "values": {}, "preview": True}
        assert c.post("/api/workspaces/renseignement/jobs", headers=H, json=prev).status_code == 400   # pas de domaine
        assert c.patch("/api/workspaces/renseignement", headers=H, json={"osint_scope": ["pas un scope"]}).status_code == 400
        r = c.patch("/api/workspaces/renseignement", headers=H, json={"osint_scope": ["contoso.com", "github.com/contoso"]})
        assert r.status_code == 200
        r = c.post("/api/workspaces/renseignement/jobs", headers=H, json=prev)
        assert r.status_code == 200 and r.json()["command"].startswith("theHarvester -d contoso.com -b crtsh,")
        r = c.post("/api/workspaces/renseignement/jobs", headers=H,
                   json={"tool": "osint-trufflehog", "values": {}, "preview": True})
        assert r.status_code == 200 and "--org=contoso" in r.json()["command"]
        bad = {"tool": "osint-holehe", "values": {"email": "jean@gmail.com"}, "preview": True}
        assert c.post("/api/workspaces/renseignement/jobs", headers=H, json=bad).status_code == 403

        Workspace("renseignement").update(lambda st: osint.merge_emails(st, [
            {"email": "jean.dupont@contoso.com"}, {"email": "marie.curie@contoso.com"}, {"email": "contact@contoso.com"}]))
        v = c.get("/api/workspaces/renseignement/osint", headers=H).json()
        assert v["kinds"] == {"contoso.com": "domain", "github.com/contoso": "github"}
        assert v["format"]["format"] == "prenom.nom" and v["people"] == 2 and v["people_new"] == 2
        assert len(v["emails"]) == 3 and all(e["in_scope"] for e in v["emails"])

        r = c.post("/api/workspaces/renseignement/osint/users", headers=H,
                   json={"names": ["Paul Martin", "Jean Dupont"], "format": "prenom.nom", "from_emails": True})
        assert r.json() == {"added": 3, "total": 4, "sample": ["paul.martin", "jean.dupont"]}
        assert {u.name for u in Workspace("renseignement").load().users} == {"paul.martin", "jean.dupont", "marie.curie"}
        assert c.post("/api/workspaces/renseignement/osint/users", headers=H,
                      json={"names": ["A B"], "format": "x"}).status_code == 400

        c.patch("/api/workspaces/renseignement", headers=H, json={"mode": "bounty"})
        ok = {"tool": "osint-holehe", "values": {"email": "jean.dupont@contoso.com"}, "preview": True}
        assert c.post("/api/workspaces/renseignement/jobs", headers=H, json=ok).status_code == 403
        assert c.post("/api/workspaces/renseignement/jobs", headers=H, json=prev).status_code == 200


def test_dashboard_shows_osint_only_once_used():
    reg = load_registry()
    st = State(name="o", target="10.0.0.1")
    assert "osint" not in {p["id"] for p in dashboard.build(st, [], [], reg)["phases"]}
    st.osint_scope = ["contoso.com"]
    assert "osint" in {p["id"] for p in dashboard.build(st, [], [], reg)["phases"]}


def test_container_tools_in_enum_with_checked_ports_and_token():
    reg = load_registry()
    assert {reg.tools[i].phase for i in ("docker-api", "kubelet", "k8s-api", "etcd")} == {"enum"}
    Workspace("conteneurs").create("10.0.0.5")
    with TestClient(create_app("t")) as c:
        def prev(tool, **values):
            return c.post("/api/workspaces/conteneurs/jobs", headers=H, json={"tool": tool, "values": values, "preview": True})
        r = prev("docker-api")
        assert r.status_code == 200 and r.json()["command"] == "docker -H tcp://10.0.0.5:2375 version"
        r = prev("k8s-api", k8s_token="eyJhbGciOi.abc-_x")
        cmd = r.json()["command"]
        expected_kc = "--kubeconfig=NUL" if os.name == "nt" else "--kubeconfig=/dev/null"
        assert expected_kc in cmd and "--server=https://10.0.0.5:6443" in cmd and "auth can-i --list" in cmd
        assert prev("kubelet").json()["command"] == "kubeletctl pods -s 10.0.0.5 -i"
        assert prev("docker-api", docker_port="99999").status_code == 400
        assert prev("k8s-api", k8s_token="a b; id").status_code == 400
        assert prev("docker-api", target="8.8.8.8").status_code == 403


INFO = {"ip": "51.83.59.99", "hostname": "vpn.contoso.com", "city": "Paris", "region": "Île-de-France", "country": "FR",
        "loc": "48.8534,2.3488", "org": "AS16276 OVH SAS"}
SHODAN = {"ip": "51.83.59.99", "ports": [443, 1194], "vulns": ["CVE-2023-1234"], "cpes": ["cpe:/a:openvpn:openvpn"],
          "hostnames": ["vpn.contoso.com"], "tags": ["vpn"]}
RDAP = {"name": "CONTOSO-NET", "startAddress": "51.83.59.0", "endAddress": "51.83.59.255",
        "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Contoso SA"]]]}]}


def fake_get(url):
    return INFO if "ipinfo" in url else SHODAN if "shodan" in url else RDAP if "rdap" in url else {}


def test_osint_ip_lookup_and_parser(tmp_path, monkeypatch):
    r = osinttools.lookup("10.0.0.1", fake_get)
    assert r == {"ip": "10.0.0.1", "private": True, "kind": "privé"}
    r = osinttools.lookup("51.83.59.99", fake_get)
    assert r["city"] == "Paris" and r["asn"] == "AS16276" and r["org"] == "OVH SAS"
    assert r["net_name"] == "CONTOSO-NET" and r["net_owner"] == "Contoso SA" and r["ports"] == [443, 1194]

    monkeypatch.setattr(osinttools, "resolve", lambda h: ["51.83.59.99"] if "contoso" in h else ["10.0.0.1"])
    monkeypatch.setattr(osinttools.time, "sleep", lambda s: None)
    out = tmp_path / "ip"
    osinttools.cmd_ip(SimpleNamespace(hosts="vpn.contoso.com,www.contoso.com,10.0.0.1", out=str(out)), fake_get)
    data = json.loads((tmp_path / "ip.json").read_text())
    assert [h["ip"] for h in data["hosts"]] == ["51.83.59.99", "10.0.0.1"]
    assert data["hosts"][0]["names"] == ["vpn.contoso.com", "www.contoso.com"]

    st = state(osint_scope=["contoso.com"])
    res = osint_parsers.parse_osintip(out, "", st)
    assert res.osint_infra[0]["kind"] == "client" and res.osint_infra[0]["provider"] == "OVHcloud"   # bloc CONTOSO-NET
    assert osint.infra_kind("OVH SAS", "OVH-CUSTOMER", {"contoso"}) == ("cloud", "OVHcloud")
    assert res.findings[0].severity == "medium" and "CVE-2023-1234" in res.findings[0].detail
    assert osint.merge_infra(st, res.osint_infra) == 2 and osint.country_summary(st.osint_infra)[0] == ("FR", 1)
    assert osint.infra_kind("Cloudflare, Inc.", "", set()) == ("cdn", "Cloudflare")
    assert osint.infra_kind("Some ISP", "CONTOSO-NET", {"contoso"}) == ("client", "")


def test_osint_hosts_scope():
    st = state(scope=["10.0.0.1", "contoso.com"], osint_scope=["fabrikam.com"], subdomains=["www.contoso.com"])
    assert osint.host_allowed(st, "www.fabrikam.com") and osint.host_allowed(st, "10.0.0.1")
    assert not osint.host_allowed(st, "8.8.8.8") and not osint.host_allowed(st, "google.com")
    assert osint.default_hosts(st) == "10.0.0.1,fabrikam.com,www.contoso.com"
    tool = load_registry().tools["osint-ip"]
    osint.check_values(tool, {"osint_hosts": "www.fabrikam.com, 10.0.0.1"}, st)
    with pytest.raises(PermissionError):       # IP d'une personne / d'un tiers : refusée
        osint.check_values(tool, {"osint_hosts": "www.fabrikam.com,86.240.12.34"}, st)
    with pytest.raises(ValueError):
        osint.check_values(tool, {"osint_hosts": "a;b"}, st)
    with pytest.raises(ValueError):
        osint.check_values(tool, {"osint_hosts": ""}, st)
    xl = load_registry().tools["osint-crosslinked"]
    osint.check_values(xl, {"company": "Contoso & Co", "xl_format": "{first}.{last}"}, st)
    for bad in ({"company": "x", "xl_format": "{f}{last}"}, {"company": "Contoso", "xl_format": "$(id)"}):
        with pytest.raises(ValueError):
            osint.check_values(xl, bad, st)
    with pytest.raises(PermissionError):
        osint.check_values(xl, {"company": "Contoso", "xl_format": "{first}"}, state())


EXIF = [{"SourceFile": "docs/offre.pdf", "Author": "Jean Dupont", "Creator": "Microsoft® Word 2016", "Producer": "Microsoft® Word 2016",
         "Comment": "Enregistré dans C:\\Users\\jdupont\\Documents\\offre.docx par jean.dupont@contoso.com"},
        {"SourceFile": "docs/photo.jpg", "Artist": "mmartin", "Software": "GIMP 2.10", "GPSLatitude": 48.8566, "GPSLongitude": 2.3522},
        {"SourceFile": "docs/vide.pdf", "Author": "admin"}]


def test_osint_meta(tmp_path, monkeypatch):
    r = osint.parse_exif(EXIF)
    assert r["files"] == 3 and r["authors"] == ["Jean Dupont", "mmartin"]
    assert "admin" not in r["authors"] and r["gps"] == [{"file": "docs/photo.jpg", "lat": 48.8566, "lon": 2.3522}]
    assert r["paths"] == ["C:\\Users\\jdupont\\Documents\\offre.docx"] and r["emails"] == ["jean.dupont@contoso.com"]
    with pytest.raises(SystemExit):
        osinttools.cmd_meta(SimpleNamespace(dir=str(tmp_path / "absent"), out="/tmp/x"))
    monkeypatch.setattr(osinttools.winsupport, "command", lambda argv: argv)
    osinttools.cmd_meta(SimpleNamespace(dir=str(tmp_path), out=str(tmp_path / "m")),
                        lambda argv, **kw: SimpleNamespace(stdout=json.dumps(EXIF)))
    res = osint_parsers.parse_osintmeta(tmp_path / "m", "", state(osint_scope=["contoso.com"]))
    assert res.osint_names == ["Jean Dupont"] and [u.name for u in res.users] == ["mmartin"]
    assert res.osint_emails == [{"email": "jean.dupont@contoso.com", "source": "métadonnées"}]
    assert [f.title for f in res.findings] == ["Métadonnées des documents publiés (3 fichier(s))",
                                               "Coordonnées GPS dans 1 fichier(s) publié(s)"]


def test_crosslinked_names(tmp_path):
    (tmp_path / "x.csv").write_text("Name,Title,URL,rawText\nJean Dupont,Responsable IT,https://fr.linkedin.com/in/jd,x\n"
                                    "Marie-Claire Martin,RH,https://linkedin.com/in/mc,y\nLinkedIn Member,,,\n\n")
    res = osint_parsers.parse_crosslinked(tmp_path / "x", "", None)
    assert res.osint_names == ["Jean Dupont", "Marie-Claire Martin", "LinkedIn Member"][:3]
    st = state()
    assert osint.merge_names(st, res.osint_names, "CrossLinked") == 3 and osint.merge_names(st, ["jean dupont"], "x") == 0


def test_scrape_names_filtre_le_menu_et_les_postes():
    """Fergus Smith / Shaun Coins… dans une page « équipe », sans LinkedIn (cas Sauna) : le menu
    de navigation et les intitulés de poste (« Systems Administrator ») ne doivent pas ressortir."""
    html = ("<html><body><nav>Home About Contact</nav>"
           "<section class=\"team\">"
           "<h3>Fergus Smith</h3><p>Systems Administrator</p>"
           "<h3>Shaun Coins</h3><p>Accountant</p>"
           "<h3>Sophie Driver</h3><p>Office Manager</p>"
           "</section>"
           "<footer>Contact Us | Privacy Policy | All Rights Reserved</footer>"
           "</body></html>")
    assert osinttools.scrape_names(html) == ["Fergus Smith", "Shaun Coins", "Sophie Driver"]


def test_cmd_names_scrape_end_to_end(tmp_path, isolated_home):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from types import SimpleNamespace as NS

    class Team(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<h3>Fergus Smith</h3><p>Systems Administrator</p><h3>Shaun Coins</h3><p>Accountant</p>")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Team)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ws = Workspace("sauna")
        ws.create("127.0.0.1", scope=["127.0.0.1"])
        out = tmp_path / "names"
        osinttools.cmd_names_scrape(NS(dir=str(ws.dir), url=f"http://127.0.0.1:{srv.server_port}/about",
                                       out=str(out), insecure=False))
        res = osint_parsers.parse_crosslinked(out, "", state())
        assert res.osint_names == ["Fergus Smith", "Shaun Coins"]
        with pytest.raises(SystemExit):
            osinttools.cmd_names_scrape(NS(dir=str(ws.dir), url="http://8.8.8.8/about", out=str(out), insecure=False))
    finally:
        srv.shutdown()


def test_api_osint_view_infra_and_defaults():
    Workspace("geoloc").create("10.0.0.9", domain="contoso.com")
    with TestClient(create_app("t")) as c:
        c.patch("/api/workspaces/geoloc", headers=H, json={"osint_scope": ["contoso.com"]})
        r = c.post("/api/workspaces/geoloc/jobs", headers=H, json={"tool": "osint-ip", "values": {}, "preview": True})
        assert r.status_code == 200 and "--hosts 10.0.0.9,contoso.com" in r.json()["command"]
        r = c.post("/api/workspaces/geoloc/jobs", headers=H,
                   json={"tool": "osint-ip", "values": {"osint_hosts": "86.240.12.34"}, "preview": True})
        assert r.status_code == 403
        r = c.post("/api/workspaces/geoloc/jobs", headers=H, json={"tool": "osint-meta", "values": {}, "preview": True})
        assert r.status_code == 200 and "documents" in r.json()["command"]
        r = c.post("/api/workspaces/geoloc/jobs", headers=H, json={"tool": "osint-crosslinked", "values": {}, "preview": True})
        assert r.status_code == 200 and r.json()["command"].endswith("-o '<job>' Contoso")
        assert "-f '{first}.{last}'" in r.json()["command"]
        Workspace("geoloc").update(lambda st: osint.merge_infra(st, [{**INFO, "ip": "51.83.59.99", "country": "FR"}]))
        v = c.get("/api/workspaces/geoloc/osint", headers=H).json()
        assert v["countries"] == [["FR", 1]] and v["infra"][0]["city"] == "Paris"
        assert v["defaults"]["company"] == "Contoso" and v["docs_dir"].endswith("documents")


def test_mangle_a_clean_base_word_into_a_few_common_variants():
    import time
    year = time.strftime("%Y")
    assert osint.mangle("corp") == ["corp", "Corp", "corp123", "Corp123!", f"corp{year}", f"Corp{year}!"]


def test_passwords_combines_keywords_and_names_dropping_short_words():
    pwds = osint.passwords(["DarkTrust", "ab"], ["Jean Dupont"])
    assert "darktrust" in pwds and "Darktrust123!" in pwds
    assert "jean" in pwds and "dupont" in pwds
    assert not any(p.lower().startswith("ab") for p in pwds)        # "ab" trop court, ignoré


def test_passwords_deduplicates_and_is_empty_without_input():
    assert osint.passwords([], []) == []
    assert osint.passwords(["Corp", "corp"], []).count("corp") == 1


def test_api_osint_passwords_writes_a_file_and_feeds_the_wordlist_picker():
    Workspace("motsdepasse").create("10.0.0.5", domain="contoso.com")
    with TestClient(create_app("t")) as c:
        r = c.post("/api/workspaces/motsdepasse/osint/passwords", headers=H,
                   json={"keywords": ["Contoso"], "names": ["Jean Dupont"]})
        assert r.status_code == 200 and r.json()["added"] > 0 and "contoso" in r.json()["sample"]
        st = c.get("/api/workspaces/motsdepasse", headers=H).json()
        assert st["osint_password_count"] == r.json()["added"]
        assert Path(st["osint_passwords_file"]).read_text().splitlines()[0] == "contoso"
        assert c.post("/api/workspaces/motsdepasse/osint/passwords", headers=H,
                      json={"keywords": ["x"] * 300}).status_code == 400
