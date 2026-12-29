"""Onglet Active Directory : phase dédiée, outils dans l'ordre d'une attaque, masqué en bug bounty."""

import yaml
from fastapi.testclient import TestClient

from chocoscan import dashboard, journal
from chocoscan.registry import build_argv, load_registry
from chocoscan.server import create_app
from chocoscan.workspace import Service, State, Workspace

AD_ORDER = ["ldap-base", "rpcclient", "nxc-users", "clock-check", "kerbrute-users", "asrep-roast",
            "responder", "ntlmrelayx", "nxc-spray",
            "nxc-ldap", "bloodhound", "kerberoast", "certipy-find", "find-delegation", "bloodyad-writable",
            "bloodyad-add-member", "bloodyad-dcsync",
            "adidnsdump", "ldapdomaindump", "secretsdump", "secretsdump-hash",
            "get-tgt", "certipy-req", "certipy-auth", "impacket-psexec", "impacket-psexec-hash",
            "impacket-wmiexec", "impacket-wmiexec-hash", "impacket-smbexec"]


def test_ad_phase_after_enum_with_tools_in_attack_order():
    reg = load_registry()
    assert list(reg.phases)[:4] == ["osint", "recon", "enum", "ad"] and reg.phases["ad"] == "Active Directory"
    assert [t.id for t in reg.tools.values() if t.phase == "ad"] == AD_ORDER
    assert reg.playbooks["active-directory"].phase == "ad"
    # Les outils SMB génériques restent dans Énumération
    assert {reg.tools[i].phase for i in ("smb-null", "nxc-smb", "enum4linux")} == {"enum"}
    assert "ad" in journal.PHASES


def test_new_ad_tools_build_safe_commands():
    reg = load_registry()
    v = {"target": "10.10.11.5", "domain": "corp.local", "user": "svc", "password": "P@ss w0rd;id",
         "wordlist_users": "/tmp/users.txt"}
    t = reg.tools["nxc-ldap"]
    argv = build_argv(t, v, [o["id"] for o in t.options if o.get("default")])
    assert argv[:3] == ["nxc", "ldap", "10.10.11.5"] and "--users" in argv and argv[argv.index("-M") + 1] == "maq"
    assert "P@ss w0rd;id" in argv                  # le mot de passe reste un seul argument
    argv = build_argv(reg.tools["bloodyad-writable"], v, ["detail", "groups"])
    assert argv == ["bloodyAD", "--host", "10.10.11.5", "-d", "corp.local", "-u", "svc", "-p", "P@ss w0rd;id",
                    "get", "writable", "--detail", "--otype", "GROUP"]
    argv = build_argv(reg.tools["bloodyad-add-member"], {**v, "ad_group": "Exchange Windows Permissions",
                                                         "ad_member": "svc"}, [])
    assert argv == ["bloodyAD", "--host", "10.10.11.5", "-d", "corp.local", "-u", "svc", "-p", "P@ss w0rd;id",
                    "add", "groupMember", "Exchange Windows Permissions", "svc"]
    argv = build_argv(reg.tools["bloodyad-dcsync"], {**v, "ad_member": "svc"}, [])
    assert argv == ["bloodyAD", "--host", "10.10.11.5", "-d", "corp.local", "-u", "svc", "-p", "P@ss w0rd;id",
                    "add", "dcsync", "svc"]
    argv = build_argv(reg.tools["find-delegation"], v, [])
    assert argv == ["impacket-findDelegation", "corp.local/svc:P@ss w0rd;id", "-dc-ip", "10.10.11.5"]
    argv = build_argv(reg.tools["adidnsdump"], v, ["resolve"])
    assert argv == ["adidnsdump", "-u", "corp.local\\svc", "-p", "P@ss w0rd;id", "-r", "ldap://10.10.11.5"]
    spray = reg.tools["nxc-spray"]
    assert spray.noisy and build_argv(spray, v, [])[:5] == ["nxc", "smb", "10.10.11.5", "-u", "/tmp/users.txt"]


def test_pass_the_hash_tools_build_safe_commands():
    """psexec/wmiexec/evil-winrm avec un hash NTLM (secretsdump, DCSync) au lieu d'un mot de
    passe (Forest, Sauna) : -hashes / -H, et le domaine/user séparés du hash."""
    reg = load_registry()
    v = {"target": "10.10.11.5", "domain": "HTB", "user": "Administrator",
         "hash": "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"}
    argv = build_argv(reg.tools["impacket-psexec-hash"], v, [])
    assert argv == ["impacket-psexec", "-hashes", v["hash"], "HTB/Administrator@10.10.11.5"]
    argv = build_argv(reg.tools["impacket-wmiexec-hash"], v, ["ps"])
    assert argv == ["impacket-wmiexec", "-hashes", v["hash"], "HTB/Administrator@10.10.11.5",
                    "-shell-type", "powershell"]
    argv = build_argv(reg.tools["evil-winrm-hash"], v, [])
    assert argv == ["evil-winrm", "-i", "10.10.11.5", "-u", "Administrator", "-H", v["hash"][33:]]   # le NT seul
    assert reg.tools["evil-winrm-hash"].pty and reg.tools["impacket-psexec-hash"].pty


def test_new_binaries_have_an_installer():
    from importlib.resources import files
    install = yaml.safe_load(files("chocoscan").joinpath("install.yaml").read_text())
    for needs in ("bloodyAD", "adidnsdump", "impacket-findDelegation"):
        assert needs in install, needs


def test_dashboard_ad_phase_by_mode_and_ports():
    reg = load_registry()
    web = [Service("10.10.11.5", 80, name="http"), Service("10.10.11.5", 22, name="ssh")]
    d = dashboard.build(State(name="b", target="10.10.11.5", services=web), [], [], reg)
    assert {p["id"]: p["status"] for p in d["phases"]}["ad"] == "pas de domaine"
    dc = web + [Service("10.10.11.5", 88, name="kerberos-sec"), Service("10.10.11.5", 389, name="ldap")]
    d = dashboard.build(State(name="b", target="10.10.11.5", services=dc), [], [], reg)
    assert {p["id"]: p["status"] for p in d["phases"]}["ad"] == "à faire"
    d = dashboard.build(State(name="b", target="shop.example.com", mode="bounty"), [], [], reg)
    assert "ad" not in {p["id"] for p in d["phases"]}


def test_spray_needs_found_users_not_the_giant_wordlist():
    Workspace("dc").create("10.10.11.5")
    H = {"X-Token": "t"}
    with TestClient(create_app("t")) as c:
        body = {"tool": "nxc-spray", "values": {"password": "Welcome2026!"}, "preview": True}
        r = c.post("/api/workspaces/dc/jobs", headers=H, json=body)
        assert r.status_code == 400 and "utilisateurs" in r.json()["detail"]
        r = c.post("/api/workspaces/dc/jobs", headers=H, json={**body, "values": {**body["values"], "wordlist_users": "/tmp/mes-users.txt"}})
        assert r.status_code == 200 and "/tmp/mes-users.txt" in r.json()["command"]
