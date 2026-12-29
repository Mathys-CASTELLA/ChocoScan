"""Active Directory : secretsdump par hash (DCSync), le hash NT de certipy auth gardé tout seul, alerte Certighost."""
import json
from pathlib import Path

import pytest

from chocoscan import kev
from chocoscan.parsers import get_parser
from chocoscan.registry import build_argv, load_registry
from chocoscan.workspace import State

DC = "10.10.11.5"
NT = "aad3b435b51404eeaad3b435b51404ee:7facdc498ed1680c4fd1448319a8c04f"


def st():
    return State(name="box", target=DC, domain="corp.local")


# ── secretsdump avec un hash (DCSync sans mot de passe) ───────────────────────

def test_secretsdump_par_hash_existe_dans_l_onglet_ad():
    tool = load_registry().get("secretsdump-hash")
    assert tool and tool.phase == "ad" and tool.needs == "impacket-secretsdump"


def test_secretsdump_par_hash_construit_la_commande():
    tool = load_registry().get("secretsdump-hash")
    argv = build_argv(tool, {"hash": NT, "user": "Administrator", "domain": "corp.local", "target": DC},
                      ["dc"], "ctf", "", 0)
    assert argv == ["impacket-secretsdump", "-hashes", NT, "-just-dc", "corp.local/Administrator@" + DC]


# ── certipy auth : le hash NT enregistré tout seul ────────────────────────────

AUTH = """\
Certipy v5.0.0 - by Oliver Lyak (ly4k)

[*] Using principal: administrator@corp.local
[*] Trying to get TGT...
[*] Got TGT
[*] Saving credential cache to 'administrator.ccache'
[*] Wrote credential cache to 'administrator.ccache'
[*] Trying to retrieve NT hash for 'administrator'
[*] Got hash for 'administrator@corp.local': %s
""" % NT


def test_certipy_auth_donne_un_identifiant():
    res = get_parser("certipy-auth")(Path("/tmp/job"), AUTH, st())
    assert [(c.user, c.secret, c.kind, c.source) for c in res.creds] == [
        ("administrator", NT, "hash NTLM", "certipy auth")]


def test_certipy_auth_sans_hash_ne_donne_rien():
    res = get_parser("certipy-auth")(Path("/tmp/job"), "[-] Got error: authentication failed\n", st())
    assert res.creds == []


def test_le_parser_certipy_auth_est_branche():
    assert load_registry().get("certipy-auth").parser == "certipy-auth"


# ── Certighost (CVE-2026-54121) : certipy ne la signale pas, ChocoScan si ──────

CERTIPY = """\
[*] Finding certificate templates
[*] Enumeration output:
Certificate Authorities
  0
    CA Name                             : corp-DC01-CA
    DNS Name                            : dc01.corp.local
    Web Enrollment
      HTTP
        Enabled                         : True
    [!] Vulnerabilities
      ESC8                              : Web Enrollment is enabled over HTTP.
Certificate Templates
  0
    Template Name                       : UserSAN
    Certificate Authorities             : corp-DC01-CA
    Enabled                             : True
    Permissions
      Enrollment Permissions
        Enrollment Rights               : CORP.LOCAL\\Domain Users
                                          CORP.LOCAL\\Domain Admins
    [+] User Enrollable Principals      : CORP.LOCAL\\Domain Users
    [!] Vulnerabilities
      ESC1                              : Enrollee supplies subject and template allows client authentication.
    [*] Remarks
      ESC2 Target Template              : Template can be targeted as part of ESC2 exploitation.
"""


def certighost(res):
    return next((f for f in res.findings if "CVE-2026-54121" in f.cve), None)


def test_certighost_signale_des_qu_une_ac_existe():
    res = get_parser("certipy")(Path("/tmp/job"), CERTIPY, st())
    f = certighost(res)
    assert f and f.confidence == "à vérifier" and f.severity == "high"
    assert "Certighost" in f.title and f.host == DC
    assert "certipy" in f.detail.lower() and "chase" in f.detail.lower()
    # une seule alerte, même avec plusieurs AC
    res2 = get_parser("certipy")(Path("/tmp/job"), CERTIPY + CERTIPY.replace("corp-DC01-CA", "corp-DC02-CA"), st())
    assert len([f for f in res2.findings if "CVE-2026-54121" in f.cve]) == 1


def test_certighost_marquee_exploitee_seulement_si_la_cisa_le_dit():
    """Le rapport écrit « exploitée (CISA KEV) » : fin 2026, le catalogue ne contient pas cette CVE."""
    assert not certighost(get_parser("certipy")(Path("/tmp/job"), CERTIPY, st())).kev
    kev.cache_file().parent.mkdir(parents=True, exist_ok=True)
    kev.cache_file().write_text(json.dumps({"fetched": 0, "entries": [
        {"cve": "CVE-2026-54121", "vendor": "Microsoft", "product": "Windows", "name": "AD CS", "added": "2027-01-04"}]}))
    assert certighost(get_parser("certipy")(Path("/tmp/job"), CERTIPY, st())).kev


def test_pas_de_certighost_sans_ac():
    res = get_parser("certipy")(Path("/tmp/job"), "[*] Finding certificate templates\n[-] No CAs found\n", st())
    assert certighost(res) is None
    # les ESC habituels ne sont pas touchés
    res = get_parser("certipy")(Path("/tmp/job"), CERTIPY, st())
    assert [f.title for f in res.findings if f.source == "adcs" and not f.cve] == ["ESC8 : corp-DC01-CA", "ESC1 : UserSAN"]
