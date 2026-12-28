"""Onglet Cloud : scope, garde-fou « Qui suis-je », lecture de cloud_enum / Prowler, outils intégrés et badges."""

import json
import sqlite3
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from chocoscan import cloud, cloudtools, dashboard
from chocoscan.parsers import bounty as bounty_parsers
from chocoscan.parsers import cloud as cloud_parsers
from chocoscan.registry import load_registry, validate_tool
from chocoscan.server import create_app
from chocoscan.workspace import State, Workspace

H = {"X-Token": "t"}
ACCOUNT, OTHER = "123456789012", "999999999999"
TENANT = "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"

PROWLER_CSV = (
    "AUTH_METHOD;TIMESTAMP;ACCOUNT_UID;PROVIDER;CHECK_ID;CHECK_TITLE;STATUS;STATUS_EXTENDED;MUTED;SEVERITY;"
    "RESOURCE_UID;REGION;RISK;REMEDIATION_RECOMMENDATION_TEXT\n"
    f"profile;2026-12-15;{ACCOUNT};aws;s3_public;S3 bucket is public;FAIL;Bucket contoso-backup is public;False;"
    "critical;arn:aws:s3:::contoso-backup;eu-west-3;Fuite de données;Bloquer l'accès public\n"
    f"profile;2026-12-15;{ACCOUNT};aws;iam_mfa;Root MFA;PASS;ok;False;critical;arn:aws:iam::{ACCOUNT}:root;global;;\n"
    f"profile;2026-12-15;{ACCOUNT};aws;ec2_sg;SG open to world;FAIL;sg-1 ouvert;False;high;arn:sg-1;eu-west-3;;\n"
    f"profile;2026-12-15;{ACCOUNT};aws;muted;Muted check;FAIL;x;True;high;arn:x;eu-west-3;;\n"
    f"profile;2026-12-15;{ACCOUNT};aws;low;Low thing;FAIL;x;False;low;arn:y;eu-west-3;;\n"
)
CLOUD_ENUM = "\n".join(json.dumps(x) for x in (
    {"platform": "aws", "msg": "OPEN S3 BUCKET", "target": "http://contoso-backup.s3.amazonaws.com", "access": "public"},
    {"platform": "aws", "msg": "Protected S3 Bucket", "target": "http://contoso-dev.s3.amazonaws.com", "access": "protected"},
    {"platform": "azure", "msg": "OPEN AZURE CONTAINER", "target": "https://contosodata.blob.core.windows.net/public/",
     "access": "public"},
)) + "\nligne cassée\n"


def state(**kw):
    st = State(name="c", target="10.0.0.1")
    for k, v in kw.items():
        setattr(st, k, v)
    return st


def test_cloud_phase_tools_and_access_badges():
    reg = load_registry()
    assert list(reg.phases)[-1] == "cloud"
    ids = [t.id for t in reg.tools.values() if t.phase == "cloud"]
    assert ids[:3] == ["cloud-recon", "cloud-enum", "s3-anon"] and "prowler-aws" in ids and ids[-1] == "roadrecon-gui"
    assert all(reg.tools[i].access for i in ids)
    assert reg.tools["cloud-enum"].to_dict()["access"] == {"id": "anon", "label": "🌐 Sans identifiants"}
    assert reg.tools["prowler-aws"].to_dict()["access"]["label"].startswith("🔑")
    assert reg.tools["nmap-quick"].to_dict()["access"] is None
    with pytest.raises(ValueError):
        validate_tool({"id": "x", "name": "x", "phase": "cloud", "cmd": "true", "access": "root"}, reg.phases)


def test_scope_entries_and_keywords():
    assert cloud.validate_scope([" 123456789012 ", TENANT.upper(), "Contoso.com", "contoso", "contoso"]) == \
        [ACCOUNT, TENANT, "contoso.com", "contoso"]
    for bad in ("ab", "contoso com", "../x", "*.contoso.com"):
        with pytest.raises(ValueError):
            cloud.validate_scope([bad])
    with pytest.raises(ValueError):
        cloud.validate_scope([f"kw{i:03d}" for i in range(51)])
    st = state(cloud_scope=["contoso.com", "fabrikam"])
    assert cloud.keywords(st) == {"contoso", "fabrikam"}
    assert cloud.bucket_allowed(st, "contoso-backup") and not cloud.bucket_allowed(st, "northwind-data")
    assert cloud.domain_allowed(st, "mail.contoso.com") and not cloud.domain_allowed(st, "contoso.com.evil.io")


def test_tenant_mapping_from_cloud_recon():
    st = state(cloud_scope=["contoso.com"])
    assert not cloud.tenant_allowed(st, TENANT)
    cloud.merge_tenants(st, [{"domain": "contoso.com", "tenant_id": TENANT, "m365": True}])
    assert cloud.tenant_allowed(st, TENANT) and cloud.tenant_allowed(st, "contoso.com")
    # Le scope de la cible (site web) ne suffit pas pour un outil authentifié
    st2 = state(scope=["contoso.com"], cloud_scope=["fabrikam"])
    assert cloud.domain_allowed(st2, "contoso.com") and not cloud.tenant_allowed(st2, "contoso.com")


def test_guards_on_values_and_identity():
    reg = load_registry()
    st = state(cloud_scope=["contoso", ACCOUNT])
    enum = reg.tools["cloud-enum"]
    cloud.check_values(enum, {"cloud_keyword": "contoso"}, st)
    with pytest.raises(PermissionError):
        cloud.check_values(enum, {"cloud_keyword": "northwind"}, st)
    with pytest.raises(ValueError):
        cloud.check_values(enum, {"cloud_keyword": "-k evil"}, st)
    with pytest.raises(PermissionError):
        cloud.check_values(enum, {"cloud_keyword": "contoso"}, state())          # pas de scope cloud
    pw = reg.tools["prowler-aws"]
    with pytest.raises(PermissionError, match="Qui suis-je"):
        cloud.check_values(pw, {"aws_profile": "client"}, st)
    cloud.merge_identity(st, {"provider": "aws", "profile": "client", "account": ACCOUNT, "ts": time.time()})
    cloud.check_values(pw, {"aws_profile": "client"}, st)
    with pytest.raises(PermissionError):                                       # autre profil : pas vérifié
        cloud.check_values(pw, {"aws_profile": "perso"}, st)
    cloud.merge_identity(st, {"provider": "aws", "profile": "perso", "account": OTHER, "ts": time.time()})
    with pytest.raises(PermissionError, match="pas dans le scope"):
        cloud.check_values(pw, {"aws_profile": "perso"}, st)
    st.cloud_identity["aws"]["client"]["ts"] = time.time() - 13 * 3600
    with pytest.raises(PermissionError, match="12 h"):
        cloud.check_values(pw, {"aws_profile": "client"}, st)
    with pytest.raises(ValueError):
        cloud.check_values(pw, {"aws_profile": "a b"}, st)
    # « Qui suis-je » n'attend pas de vérification (c'est lui qui la fait), mais il faut un scope
    cloud.check_values(reg.tools["aws-whoami"], {"aws_profile": "nouveau"}, st)
    # Bug bounty : seulement les outils sans identifiants
    with pytest.raises(PermissionError, match="Bug bounty"):
        cloud.check_values(reg.tools["aws-whoami"], {"aws_profile": "client"}, st, mode="bounty")
    cloud.check_values(enum, {"cloud_keyword": "contoso"}, st, mode="bounty")


def test_parsers_cloud_enum_prowler_recon_identity(tmp_path):
    base = tmp_path / "20261215-100000-cloud-enum-ab12"
    (tmp_path / f"{base.name}.json").write_text(CLOUD_ENUM, encoding="utf-8")
    res = cloud_parsers.parse_cloudenum(base, "", None)
    assert [a["name"] for a in res.cloud_assets] == ["contoso-backup", "contoso-dev", "contosodata"]
    assert [f.title for f in res.findings] == ["Bucket S3 ouvert : contoso-backup", "Stockage Azure ouvert : contosodata"]

    base = tmp_path / "20261215-100000-prowler-aws-ab12"
    (tmp_path / f"{base.name}.csv").write_text(PROWLER_CSV, encoding="utf-8")
    res = cloud_parsers.parse_prowler(base, "", None)
    assert [(f.severity, f.title) for f in res.findings] == [("critical", "S3 bucket is public"), ("high", "SG open to world")]
    assert res.findings[0].url == "arn:aws:s3:::contoso-backup" and "Bloquer l'accès public" in res.findings[0].detail
    assert cloud_parsers.parse_prowler(tmp_path / "absent", "", None).findings == []
    # scan interrompu au milieu d'un texte entre guillemets : ce qui précède est gardé
    (tmp_path / f"{base.name}.csv").write_text(PROWLER_CSV + '"' + "x" * 200_000, encoding="utf-8")
    assert len(cloud_parsers.parse_prowler(base, "", None).findings) == 2

    base = tmp_path / "recon"
    (tmp_path / "recon.json").write_text(json.dumps({"domain": "contoso.com", "m365": True, "namespace": "Federated",
                                                     "brand": "Contoso", "auth_url": "https://sts.contoso.com/adfs/ls/",
                                                     "tenant_id": TENANT}))
    res = cloud_parsers.parse_cloudrecon(base, "", None)
    assert res.cloud_tenants[0]["tenant_id"] == TENANT and "fédérée" in res.findings[0].title

    (tmp_path / "who.json").write_text(json.dumps({"provider": "aws", "profile": "client", "account": ACCOUNT, "ts": 1}))
    assert cloud_parsers.parse_cloudident(tmp_path / "who", "", None).cloud_identity["account"] == ACCOUNT
    assert cloud_parsers.parse_cloudident(tmp_path / "absent", "", None).cloud_identity == {}


def test_tenant_recon_and_whoami_without_network():
    pages = {
        "getuserrealm": {"NameSpaceType": "Managed", "FederationBrandName": "Contoso", "CloudInstanceName": "microsoftonline.com"},
        "openid": {"issuer": f"https://sts.windows.net/{TENANT}/", "tenant_region_scope": "EU"},
    }
    fetch = lambda url: pages["getuserrealm" if "getuserrealm" in url else "openid"]  # noqa: E731
    info = cloudtools.tenant_info("contoso.com", fetch)
    assert info["m365"] and info["tenant_id"] == TENANT and info["region"] == "EU" and info["namespace"] == "Managed"
    unknown = cloudtools.tenant_info("nothing.example", lambda url: {"NameSpaceType": "Unknown"} if "realm" in url
                                     else {"error": "invalid_tenant"})
    assert not unknown["m365"] and unknown["tenant_id"] == ""

    seen = []

    def run(argv):
        seen.append(argv)
        return {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/audit", "UserId": "AIDA"} if argv[0] == "aws" \
            else {"tenantId": TENANT.upper(), "id": "sub-1", "name": "Prod", "user": {"name": "audit@contoso.com"}}
    assert cloudtools.whoami("aws", "client", run)["account"] == ACCOUNT
    assert seen[0] == ["aws", "sts", "get-caller-identity", "--profile", "client", "--output", "json"]
    assert cloudtools.whoami("azure", run=run)["tenant"] == TENANT


def test_pacu_wrapper(tmp_path):
    argv = cloudtools.pacu_argv("pacu", "client", "chocoscan-c", "iam__privesc_scan", False, exists=False)
    assert argv == ["pacu", "--new-session", "chocoscan-c", "--import-keys", "client", "--module-name",
                    "iam__privesc_scan", "--module-args=--scan-only", "--exec"]      # jamais d'exploitation
    argv = cloudtools.pacu_argv("pacu", "client", "chocoscan-c", "iam__enum_permissions", False, exists=True)
    assert argv[1:3] == ["--session", "chocoscan-c"] and "--module-args=--scan-only" not in argv
    db = tmp_path / "sqlite.db"
    with sqlite3.connect(db) as con:
        con.execute("CREATE TABLE pacu_session (id INTEGER, name TEXT)")
        con.execute("INSERT INTO pacu_session VALUES (1, 'chocoscan-c')")
    assert cloudtools.pacu_session_exists("chocoscan-c", db) and not cloudtools.pacu_session_exists("autre", db)
    assert not cloudtools.pacu_session_exists("x", tmp_path / "absent.db")


def test_aws_key_in_js_becomes_a_cred(tmp_path):
    base = tmp_path / "js"
    (tmp_path / "js.json").write_text(json.dumps({"type": "secret", "kind": "Clé d'accès AWS",
                                                  "value": "AKIAABCDEFGHIJKLMNOP", "js": "https://contoso.com/app.js"}) + "\n")
    res = bounty_parsers.parse_jsscan(base, "", None)
    assert [(c.kind, c.user, c.service) for c in res.creds] == [("clé AWS", "AKIAABCDEFGHIJKLMNOP", "aws")]


def test_api_scope_guard_view_and_files():
    Workspace("nuage").create("10.0.0.1")
    with TestClient(create_app("t")) as c:
        prev = {"tool": "cloud-enum", "values": {"cloud_keyword": "contoso"}, "preview": True}
        assert c.post("/api/workspaces/nuage/jobs", headers=H, json=prev).status_code == 403     # pas de scope
        assert c.patch("/api/workspaces/nuage", headers=H, json={"cloud_scope": ["pas un scope !"]}).status_code == 400
        assert c.patch("/api/workspaces/nuage", headers=H, json={"cloud_scope": ["contoso.com", ACCOUNT]}).status_code == 200
        r = c.post("/api/workspaces/nuage/jobs", headers=H, json=prev)
        assert r.status_code == 200 and r.json()["command"] == "cloud_enum -k contoso -l '<job>.json' -f json -t 10"
        # Valeurs par défaut tirées du scope
        r = c.post("/api/workspaces/nuage/jobs", headers=H, json={"tool": "cloud-recon", "values": {}, "preview": True})
        assert r.status_code == 200 and "--domain contoso.com" in r.json()["command"]
        # Prowler : refusé tant que « Qui suis-je » n'a pas confirmé un compte du scope
        pw = {"tool": "prowler-aws", "values": {"aws_profile": "client"}, "preview": True}
        r = c.post("/api/workspaces/nuage/jobs", headers=H, json=pw)
        assert r.status_code == 403 and "Qui suis-je" in r.json()["detail"]
        Workspace("nuage").update(lambda st: cloud.merge_identity(
            st, {"provider": "aws", "profile": "client", "account": ACCOUNT, "arn": "arn", "ts": time.time()}))
        r = c.post("/api/workspaces/nuage/jobs", headers=H, json=pw)
        assert r.status_code == 200
        cmd = r.json()["command"]
        assert "prowler aws --profile client -M csv html -o '<dossier du job>' -F '<job>'" in cmd and "--status FAIL" in cmd
        # Bug bounty : outils authentifiés refusés, recon publique permise
        c.patch("/api/workspaces/nuage", headers=H, json={"mode": "bounty"})
        assert c.post("/api/workspaces/nuage/jobs", headers=H, json=pw).status_code == 403
        assert c.post("/api/workspaces/nuage/jobs", headers=H, json=prev).status_code == 200
        c.patch("/api/workspaces/nuage", headers=H, json={"mode": "ctf"})
        # Vue de l'onglet
        ws = Workspace("nuage")
        ws.jobs_dir.mkdir(parents=True, exist_ok=True)
        Workspace("nuage").update(lambda st: cloud.merge_assets(st, cloud.parse_cloud_enum(CLOUD_ENUM)))
        (ws.jobs_dir / "20261215-100000-prowler-aws-ab12.html").write_text("<html>rapport</html>")
        v = c.get("/api/workspaces/nuage/cloud", headers=H).json()
        assert v["identities"][0]["ok"] and v["keywords"] == ["contoso"]
        assert {a["name"]: a["in_scope"] for a in v["assets"]}["contoso-backup"] is True
        assert v["reports"][0]["file"] == "20261215-100000-prowler-aws-ab12.html"
        r = c.get("/api/workspaces/nuage/cloud/file?file=20261215-100000-prowler-aws-ab12.html", headers=H)
        assert r.status_code == 200 and r.headers["content-security-policy"] == "sandbox" and b"rapport" in r.content
        for bad in ("../state.json", "state.json", "x-prowler-..html/../a.html"):
            assert c.get(f"/api/workspaces/nuage/cloud/file?file={bad}", headers=H).status_code in (400, 404)


def test_dashboard_shows_cloud_only_once_used():
    reg = load_registry()
    st = State(name="c", target="10.0.0.1")
    assert "cloud" not in {p["id"] for p in dashboard.build(st, [], [], reg)["phases"]}
    st.cloud_scope = ["contoso"]
    assert "cloud" in {p["id"] for p in dashboard.build(st, [], [], reg)["phases"]}


def test_builtin_commands_refuse_bad_input():
    with pytest.raises(SystemExit):
        cloudtools.cmd_recon(SimpleNamespace(domain="contoso com", out="/tmp/x"))
    with pytest.raises(SystemExit):
        cloudtools.cmd_whoami(SimpleNamespace(provider="aws", profile="a;b", out="/tmp/x"))
    with pytest.raises(SystemExit):
        cloudtools.cmd_pacu(SimpleNamespace(profile="client", session="a b", module="iam__enum_permissions",
                                            scan_only=False))


def test_every_builtin_tool_is_a_registered_subcommand():
    """Chaque outil « chocoscan <commande> » de tools.yaml doit exister dans la CLI (sinon le job échoue)."""
    import subprocess
    import sys
    reg = load_registry()
    subs = {t.cmd.split()[1] for t in reg.tools.values() if t.cmd.startswith("chocoscan ")}
    assert {"cloud-recon", "cloud-whoami", "cloud-pacu", "wifi-pmkid", "js"} <= subs
    for cmd in sorted(subs):
        r = subprocess.run([sys.executable, "-m", "chocoscan", cmd, "--help"], capture_output=True, text=True)
        assert r.returncode == 0, f"chocoscan {cmd} : {r.stderr[-300:]}"
