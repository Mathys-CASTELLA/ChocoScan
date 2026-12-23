"""Tests des améliorations complémentaires DarkTrust (points 3, 9, 10, 14, 15)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from chocoscan import jobs, postexploit, shells, toolinstall
from chocoscan.registry import build_argv, load_registry
from chocoscan.server import create_app

H = {"X-Token": "t"}


# ── 3 & 9. badsecrets (ViewState / machineKey) et nmap-windows (RDP/SMB/TLS) ─

def test_badsecrets_and_nmap_windows_tools():
    reg = load_registry()
    bs = reg.get("badsecrets")
    assert bs.phase == "exploits" and bs.needs == "badsecrets"
    assert toolinstall.load_specs()["badsecrets"]["pipx"] == "badsecrets"
    argv_bs = build_argv(bs, {"url": "https://10.10.11.99/"})
    assert "badsecrets" in argv_bs[0] and argv_bs[1:4] == ["-nc", "--url", "https://10.10.11.99/"]
    # badsecrets n'a ni --skip-tls-verify ni --check-all : argparse refuserait de démarrer
    assert not {"--skip-tls-verify", "--check-all"} & set(argv_bs)
    assert bs.parser == "badsecrets"

    nw = reg.get("nmap-windows")
    assert nw.phase == "enum" and nw.parser == "nmap"
    argv_nw = build_argv(nw, {"target": "10.10.11.99", "out": "/tmp/nw"})
    assert any("rdp-ntlm-info" in a for a in argv_nw)
    assert any("ssl-enum-ciphers" in a for a in argv_nw)


# ── 10. Shell interactif cadré par marqueurs + historique + helpers TTY ──────

def test_interactive_shell_exec_history_and_upgrade():
    assert shells.upgrade_commands("linux")
    assert shells.upgrade_commands("windows")

    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "sh", "target": "10.10.11.5"})
        c.post("/api/tools", headers=H, json={
            "id": "sh-test", "name": "SH test", "phase": "access", "cmd": "sh", "help": "shell test",
        })
        job = c.post("/api/workspaces/sh/jobs", headers=H, json={"tool": "sh-test"}).json()
        jid = job["id"]
        try:
            r = c.post(f"/api/workspaces/sh/shells/{jid}/exec", headers=H,
                       json={"cmd": "echo BONJOUR_DARKTRUST", "timeout": 5})
            assert r.status_code == 200, r.text
            data = r.json()
            assert data["ok"] is True
            assert data["stdout"].strip() == "BONJOUR_DARKTRUST"

            # Refus d'une commande multi-ligne ou vide
            assert c.post(f"/api/workspaces/sh/shells/{jid}/exec", headers=H,
                          json={"cmd": "echo a\necho b"}).status_code == 400
            assert c.post(f"/api/workspaces/sh/shells/{jid}/exec", headers=H,
                          json={"cmd": "   "}).status_code == 400

            hist = c.get(f"/api/workspaces/sh/shells/{jid}/history", headers=H).json()
            assert len(hist["history"]) == 1
            assert hist["history"][0]["cmd"] == "echo BONJOUR_DARKTRUST"
            assert hist["upgrade"]
        finally:
            c.delete(f"/api/workspaces/sh/jobs/{jid}", headers=H)


# ── 14. Diagnostic d'échec automatique sur un job failed ─────────────────────

def test_failure_diagnostic_extraction_and_failed_job():
    err_log = "$ python3 poc.py\nHTTP/1.1 400 Bad Request\n<h1>Bad Request (Invalid URL)</h1>\n"
    hint, excerpt = jobs.extract_failure_hint(err_log)
    assert "Invalid URL" in hint or "400 Bad Request" in hint
    assert "Invalid URL" in excerpt

    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "diag", "target": "10.10.11.5"})
        c.post("/api/tools", headers=H, json={
            "id": "fail-http", "name": "Fail HTTP", "phase": "exploits",
            "cmd": "python3 -c 'import sys; print(\"HTTP/1.1 400 Bad Request\\nBad Request (Invalid URL)\"); sys.exit(1)'",
            "help": "test diagnostic",
        })
        job = c.post("/api/workspaces/diag/jobs", headers=H, json={"tool": "fail-http"}).json()
        import time
        for _ in range(50):
            cur = next(j for j in c.get("/api/workspaces/diag/jobs", headers=H).json() if j["id"] == job["id"])
            if cur["status"] != "running":
                break
            time.sleep(0.05)
        assert cur["status"] == "failed"
        assert "Invalid URL" in cur["diagnostic"]
        assert "échec (rc=1)" in cur["parsed"]


# ── 15. Triage post-exploitation Windows (whoami /all & winPEAS) ─────────────

def test_windows_privilege_triage():
    assert any("whoami /all" in cmd["cmd"] for cmd in postexploit.harvest_commands("windows"))

    limited = """
    PRIVILEGES INFORMATION
    ----------------------
    SeChangeNotifyPrivilege       Bypass traverse checking             Enabled
    SeIncreaseWorkingSetPrivilege Increase a process working set       Disabled
    """
    r1 = postexploit.analyze_windows_priv(limited)
    assert r1["privileges"] == []
    assert r1["impersonate_available"] is False
    assert "GodPotato" in r1["summary"]

    rich = """
    SeImpersonatePrivilege        Impersonate a client after auth      Enabled
    SeBackupPrivilege             Back up files and directories        Disabled
    AlwaysInstallElevated: 1
    """
    with TestClient(create_app("t")) as c:
        r2 = c.post("/api/postexploit/winpriv", headers=H, json={"text": rich}).json()
    assert r2["impersonate_available"] is True
    assert {p["name"] for p in r2["privileges"]} == {"SeImpersonatePrivilege", "SeBackupPrivilege"}
    assert any(ch["title"] == "AlwaysInstallElevated" for ch in r2["checks"])


def test_peu_de_correctifs_signale_un_exploit_kernel_possible():
    """systeminfo doit désormais être ramassé (pas seulement whoami /all), sinon rien ne détecte
    jamais un hôte non patché (Optimum). Le nombre de KB installées ne dit rien à lui seul : Optimum
    a 31 correctifs installés (pas « peu ») et reste vulnérable à MS16-032 — l'alerte doit donc
    apparaître À CHAQUE FOIS que systeminfo est présent, pas seulement si le compteur est bas."""
    assert "systeminfo" in postexploit.privesc_probe_command("windows")

    beaucoup = postexploit.analyze_windows_priv(
        "OS Name:                   Microsoft Windows Server 2012 R2 Standard\n"
        "Hotfix(s):                 31 Hotfix(s) Installed.\n")
    c = next(c for c in beaucoup["checks"] if "correctif" in c["title"].lower())
    assert c["severity"] == "low" and "31" in c["evidence"] and "Watson" in c["suggestion"]

    unpatched = postexploit.analyze_windows_priv(
        "OS Name:                   Microsoft Windows Server 2012 R2 Standard\nHotfix(s):                 N/A\n")
    c = next(c for c in unpatched["checks"] if "correctif" in c["title"].lower())
    assert c["severity"] == "medium" and "Watson" in c["suggestion"]
    assert any(f["kind"] == "winpeas" for f in postexploit.windows_findings(unpatched))


BADSECRETS_OUT = """Known Secret Found!

Detecting Module: ASPNET_Viewstate

Product Type: ASP.NET Viewstate
Product: Viewstate: /wEPDwUKLTE= Generator: CA0B0334
Secret Type: ASP.NET MachineKey
Location: body
Secret: validationKey: 0F97BAE23F6F36801ABDB5F145124E00A6F795A97093D778EE5CD24F35B78B6FC4C0D0D4420657689C4F321F8596B59E83F02E296E970C4DEAD2DFE226294979 validationAlgo: SHA1
Severity: CRITICAL
Details: Mode [DOTNET40]

Cryptographic Product Identified (no vulnerability)

Detecting Module: Generic_JWT

Product Type: JSON Web Token (JWT)
Product: eyJ...
Secret Type: HMAC/RSA Key
Location: cookies
"""


def test_badsecrets_parser_machinekey(tmp_path):
    import json
    from chocoscan.parsers import get_parser
    base = tmp_path / "job"
    (tmp_path / "job.job.json").write_text(json.dumps({"argv": ["badsecrets", "-nc", "--url", "https://darktrust/login.aspx"]}))
    res = get_parser("badsecrets")(base, BADSECRETS_OUT, None)
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.severity == "critical" and f.url == "https://darktrust/login.aspx" and f.host == "darktrust"
    assert "--generator=CA0B0334" in f.detail and '--validationalg="SHA1"' in f.detail
    assert res.creds[0].user == "machineKey" and "0F97BAE2" in res.creds[0].secret


def test_badsecrets_parser_signed_viewstate_unknown_key(tmp_path):
    from chocoscan.parsers.badsecrets import parse
    out = BADSECRETS_OUT.split("Cryptographic")[0].replace("Known Secret Found!", "Cryptographic Product Identified (no vulnerability)")
    res = parse(tmp_path / "x", out, None)
    assert [f.title for f in res.findings] == ["ViewState ASP.NET signé (clé inconnue)"] and not res.creds


def test_ysoserial_command_dotnet45_with_encryption():
    from chocoscan.parsers.badsecrets import ysoserial_command
    cmd = ysoserial_command("https://box/app/default.aspx", "VK", "HMACSHA256", "EK", "AES", "", "Mode [DOTNET45]")
    assert '--path="/app/default.aspx"' in cmd and '--decryptionkey="EK"' in cmd and "--generator" not in cmd
