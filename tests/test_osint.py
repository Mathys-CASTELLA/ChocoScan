"""Onglet OSINT (scope, garde-fous, identifiants, SPF/DMARC, parseurs) et outils Docker / Kubernetes."""

import json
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
    assert ids == ["osint-harvester", "osint-mail", "osint-trufflehog", "osint-holehe"]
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
        assert "--kubeconfig=/dev/null" in cmd and "--server=https://10.0.0.5:6443" in cmd and "auth can-i --list" in cmd
        assert prev("kubelet").json()["command"] == "kubeletctl pods -s 10.0.0.5 -i"
        assert prev("docker-api", docker_port="99999").status_code == 400
        assert prev("k8s-api", k8s_token="a b; id").status_code == 400
        assert prev("docker-api", target="8.8.8.8").status_code == 403
