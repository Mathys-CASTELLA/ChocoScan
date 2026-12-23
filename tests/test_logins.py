"""Où un identifiant marche : lecture des réponses de NetExec, playbook de réutilisation."""

from chocoscan import logins
from chocoscan.parsers import get_parser
from chocoscan.playbooks import expand_step
from chocoscan.quests import build
from chocoscan.registry import load_registry
from chocoscan.workspace import Cred, Service, State, merge_results


def _state(*creds):
    st = State(name="box", target="10.10.11.5")
    st.creds = list(creds)
    return st


def test_a_successful_login_marks_the_matching_credential():
    st = _state(Cred(id="a1", user="john", secret="Password123", kind="mot de passe"))
    console = "SMB   10.10.11.5 445 DC01  [+] corp.local\\john:Password123 (Pwn3d!)\n"
    opened = logins.merge(st, logins.parse(console))
    assert opened == ["john (smb, administrateur)"]
    assert st.creds[0].access == {"smb": "admin"} and st.creds[0].valid is True


def test_winrm_pwn3d_means_ok_not_admin():
    st = _state(Cred(id="a1", user="john", secret="x", kind="mot de passe"))
    console = "WINRM 10.10.11.5 5985 DC01 [+] corp.local\\john:x (Pwn3d!)\n"
    logins.merge(st, logins.parse(console))
    assert st.creds[0].access == {"winrm": "ok"}


def test_a_guest_session_is_not_a_success():
    st = _state()
    console = "SMB 10.10.11.5 445 DC01 [+] corp.local\\guest: (Guest)\n"
    opened = logins.merge(st, logins.parse(console))
    assert opened == [] and st.creds == []


def test_a_refusal_never_invalidates_the_credential():
    st = _state(Cred(id="a1", user="john", secret="x", kind="mot de passe"))
    console = "SMB 10.10.11.5 445 DC01 [-] corp.local\\john:x STATUS_LOGON_FAILURE\n"
    logins.merge(st, logins.parse(console))
    assert st.creds[0].access == {"smb": "no"} and st.creds[0].valid is None


def test_an_account_to_change_counts_as_valid_and_gets_its_own_quest():
    st = _state(Cred(id="a1", user="john", secret="S3cret!", kind="mot de passe"))
    console = "SMB 10.10.11.5 445 DC01 [-] corp.local\\john:S3cret! STATUS_PASSWORD_MUST_CHANGE\n"
    logins.merge(st, logins.parse(console))
    assert st.creds[0].access == {"smb": "change"} and st.creds[0].valid is True
    q = next(q for q in build(st)["quests"] if q["id"] == "enum:access:a1:change")
    assert "change-password" in q["command"] and "S3cret!" not in q["command"]


def test_a_locked_account_is_not_tried_again_on_windows_services():
    st = _state(Cred(id="a1", user="alice", secret="pw1", kind="mot de passe"))
    logins.merge(st, logins.parse("SMB 10.10.11.5 445 DC01 [-] corp.local\\alice:pw1 STATUS_ACCOUNT_LOCKED_OUT\n"))
    assert logins.to_test(st, logins.PASSWORD, "winrm") == []
    assert logins.to_test(st, logins.PASSWORD, "ssh") == [st.creds[0]]        # SSH n'est pas le même compte


def test_a_new_credential_is_recorded_from_a_spray():
    st = _state()
    console = "SMB 10.10.11.5 445 DC01 [+] corp.local\\mary:Summer2026!\n"
    opened = logins.merge(st, logins.parse(console))
    assert opened == ["mary (smb)"]
    assert st.creds[0].user == "mary" and st.creds[0].secret == "Summer2026!" and st.creds[0].source == "NetExec"


def test_an_ntlm_hash_login_is_matched_and_not_confused_with_a_shorter_one():
    short = Cred(id="s1", user="admin", secret="8846f7eaee8fb117ad06bdd830b7586c", kind="hash NTLM")
    st = _state(short)
    console = ("$ nxc smb 10.10.11.5 -u admin -H 8846f7eaee8fb117ad06bdd830b7586c\n"
              "SMB 10.10.11.5 445 DC01 [+] corp.local\\admin:8846f7eaee8fb117ad06bdd830b7586c (Pwn3d!)\n")
    logins.merge(st, logins.parse(console))
    assert short.access == {"smb": "admin"}


def test_the_parser_feeds_logins_merge(tmp_path):
    st = _state(Cred(id="a1", user="john", secret="x", kind="mot de passe"))
    res = get_parser("logins")(tmp_path, "SMB 10.10.11.5 445 DC01 [+] corp.local\\john:x (Pwn3d!)\n", st)
    assert len(res.logins) == 1
    merge_results(st, findings=res.findings)        # ne doit rien casser même sans finding


def test_reuse_creds_step_tests_each_password_once_per_protocol():
    reg = load_registry()
    pb = reg.playbooks["reuse-creds"]
    st = _state(Cred(id="a1", user="john", secret="x", kind="mot de passe"))
    st.services = [Service(host="10.10.11.5", protocol="tcp", port=445)]
    step = next(s for s in pb.steps if s.tool == "nxc-auth" and s.options == ["smb"])
    items, reason = expand_step(step, st)
    assert reason == "" and items == [{"user": "john", "password": "x"}]
    st.creds[0].access["smb"] = "ok"
    items, reason = expand_step(step, st)
    assert items == [] and "aucun" in reason


def test_cred_id_limits_the_playbook_to_one_identifier():
    reg = load_registry()
    pb = reg.playbooks["reuse-creds"]
    st = _state(Cred(id="a1", user="john", secret="x", kind="mot de passe"),
               Cred(id="a2", user="mary", secret="y", kind="mot de passe"))
    st.services = [Service(host="10.10.11.5", protocol="tcp", port=445)]
    step = next(s for s in pb.steps if s.tool == "nxc-auth" and s.options == ["smb"])
    items, _ = expand_step(step, st, cred_id="a2")
    assert items == [{"user": "mary", "password": "y"}]


def test_a_working_access_becomes_a_quest_with_the_right_tool():
    st = _state(Cred(id="a1", user="john", secret="x", kind="mot de passe", access={"ssh": "ok"}))
    q = next(q for q in build(st)["quests"] if q["id"] == "enum:access:a1:ssh")
    assert q["tool"] == "ssh-client" and q["cred_id"] == "a1"


def test_an_ntlm_hash_access_opens_the_hash_tool():
    st = _state(Cred(id="a1", user="john", secret="h" * 32, kind="hash NTLM", access={"winrm": "ok"}))
    q = next(q for q in build(st)["quests"] if q["id"] == "enum:access:a1:winrm")
    assert q["tool"] == "evil-winrm-hash"


def test_admin_on_smb_proposes_secretsdump_not_ssh():
    st = _state(Cred(id="a1", user="john", secret="x", kind="mot de passe", access={"smb": "admin"}))
    ids = [q["id"] for q in build(st)["quests"] if q["id"].startswith("enum:access:a1:")]
    assert ids == ["enum:access:a1:smb"]
