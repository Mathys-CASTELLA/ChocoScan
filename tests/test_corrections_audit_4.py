"""Quatrième relecture (décembre 2026) : un test par bug corrigé."""

import os
import socket
import struct
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from chocoscan import cves, exploits, kerberos_clock, osint, report, smbtools
from chocoscan.parsers import get_parser
from chocoscan.registry import Tool
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Finding, Service, State, Workspace

H = {"X-Token": "t"}
posix = pytest.mark.skipif(os.name == "nt", reason="faux binaires sh : POSIX seulement")


# ── Partages SMB ──────────────────────────────────────────────────────────────

def test_smb_listing_keeps_read_only_and_unindexed_entries():
    files, dirs = smbtools.parse_ls("""\
  .                                  DR        0  Sat Jul 21 10:37:44 2018
  Users                              DR        0  Sat Jul 21 10:39:20 2018
  Documents and Settings          DHSrn        0  Sat Jul 21 10:39:20 2018
  web.config                         AR      100  Sat Jul 21 10:39:20 2018
  mes notes.txt                      An       42  Sat Jul 21 10:39:20 2018
  Groups.xml                          A      533  Wed Jul 18 20:46:06 2018

\t\t5217023 blocks of size 4096. 278848 blocks available
""")
    assert dirs == ["Users", "Documents and Settings"]
    assert [(f["name"], f["size"]) for f in files] == [("web.config", 100), ("mes notes.txt", 42), ("Groups.xml", 533)]


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_smb_wrong_password_is_not_an_empty_share(stream, monkeypatch):
    said = {"stdout": "", "stderr": "", stream: "session setup failed: NT_STATUS_LOGON_FAILURE\n"}
    monkeypatch.setattr(smbtools, "_run", lambda argv: subprocess.CompletedProcess(argv, 1, **said))
    plan = smbtools.walk_share("10.0.0.5", "Data", [], [], recurse=True, include_hidden=False, max_bytes=1000)
    assert not plan["accessible"] and "LOGON_FAILURE" in plan["error"]


# ── Mots de passe rejoués avec su ─────────────────────────────────────────────

@posix
@pytest.mark.parametrize("uid, status, ok", [(1000, 200, ["bob"]), (0, 409, None)])
def test_su_replay_reads_through_the_prompt_and_refuses_root(uid, status, ok, tmp_path, monkeypatch):
    fakes = {"id": f"echo {uid}\n",
             # Le vrai su écrit son invite sur stderr, sans retour à la ligne
             "su": 'printf "Password: " >&2; read p; [ "$1:$p" = "bob:Pass1" ] || exit 1; echo "uid=1001(bob)"\n'}
    for name, body in fakes.items():
        (tmp_path / name).write_text("#!/bin/sh\n" + body)
        (tmp_path / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    with TestClient(create_app("t", port=18830)) as c:
        ws, jm = Workspace("box"), c.app.state.jobs
        ws.create("10.0.0.5")

        def seed(st):
            st.creds = [Cred("c1", "eve", "Pass1", "mot de passe")]
            st.privesc = {"os": "linux", "raw": "==USERS==\nbob:1001:/home/bob:/bin/sh\n"}
        ws.update(seed)
        tool = Tool(id="listener", name="x", phase="access", cmd="sh")
        job = c.portal.call(jm.start, ws, tool, ["sh"], jm.new_out_base(ws, tool))
        r = c.post("/api/workspaces/box/quests/creds/c1/test", headers=H, json={"job_id": job.id})
        assert r.status_code == status and r.json().get("ok") == ok
        assert any(x.valid for x in ws.load().creds) is (uid != 0)


def test_hashcat_hex_passwords_are_decoded(tmp_path):
    hashes_ = ["a" * 32, "b" * 32, "c" * 32, "d" * 32]
    st = State("b", "x", creds=[Cred(h[:2], h[0], h, "hash NTLM") for h in hashes_])
    shown = ["$HEX[70613a737331]", "$HEX[c3a974c3a9]", "$HEX[e974e9]", "simple"]
    (tmp_path / "j.cracked").write_text("".join(f"{h}:{p}\n" for h, p in zip(hashes_, shown)), encoding="utf-8")
    assert [p for _h, p in get_parser("hashcat")(tmp_path / "j", "", st).cracked] == ["pa:ss1", "été", "été", "simple"]


# ── Recherche de CVE ──────────────────────────────────────────────────────────

def test_products_found_during_a_cve_lookup_are_searched_too(monkeypatch):
    looked, started, release = [], threading.Event(), threading.Event()

    def lookup(products, force=False, progress=None):
        looked.append([p for _v, p in products])
        started.set()
        release.wait(5)
        return {"status": "ok", "at": time.time(), "products": len(products), "done": 0, "message": "", "errors": []}
    monkeypatch.setattr(cves, "lookup_online", lookup)
    monkeypatch.setattr(cves, "lookup_kev", lambda *a, **k: {"status": "skip", "message": ""})
    with TestClient(create_app("t", port=18831)) as c:
        ws = Workspace("box")
        ws.create("10.0.0.5")
        ws.update(lambda st: st.services.append(Service("10.0.0.5", 80, product="Apache httpd", version="2.4.49")))
        assert c.post("/api/workspaces/box/cves/lookup", headers=H).json()["started"]
        assert started.wait(5)
        ws.update(lambda st: st.services.append(Service("10.0.0.5", 3306, product="MySQL", version="5.7.33")))
        assert not c.post("/api/workspaces/box/cves/lookup", headers=H).json()["started"]
        release.set()
        end = time.monotonic() + 5
        while time.monotonic() < end and (len(looked) < 2 or ws.load().cve_lookup.get("status") == "running"):
            time.sleep(0.05)
        time.sleep(0.3)
    assert len(looked) == 2 and "mysql" not in looked[0] and "mysql" in looked[1]      # et pas de boucle sans fin


# ── Mode IA : la bonne machine ────────────────────────────────────────────────

def test_ai_analyses_the_finding_of_the_chosen_host():
    c = TestClient(create_app("t"))
    ws = Workspace("net")
    ws.create("10.0.0.0/24")

    def seed(st):
        st.ai_mode = True
        st.findings = [Finding("nmap", "x sur le port 80", host=h, port=80) for h in ("10.0.0.5", "10.0.0.7")]
    ws.update(seed)
    r = c.post("/api/workspaces/net/ai", headers=H, json={
        "kind": "finding", "source": "nmap", "title": "x sur le port 80", "host": "10.0.0.7", "port": 80})
    assert "Hôte : 10.0.0.7:80" in r.json()["prompt"]


# ── Horloge, SPF, rapports, exploits ──────────────────────────────────────────

@pytest.mark.parametrize("ahead, word", [(3600, "en retard"), (-3600, "en avance")])
def test_clock_message_says_which_side_is_late(ahead, word, capsys):
    ws = Workspace("box")
    ws.create("10.0.0.5")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))

        def dc():
            _data, addr = s.recvfrom(100)
            now = int(time.time() + ahead + kerberos_clock.NTP_EPOCH_DELTA)
            s.sendto(b"\0" * 32 + struct.pack("!II", now, 0) * 2, addr)
        t = threading.Thread(target=dc, daemon=True)
        t.start()
        kerberos_clock.cmd_clock_check(SimpleNamespace(ws_dir=str(ws.dir), dc="127.0.0.1", port=s.getsockname()[1]))
        t.join(5)
    assert f"Horloge locale {word} de " in capsys.readouterr().out


def test_spf_redirect_is_not_called_permissive():
    check = lambda spf: osint.mail_security("contoso.com", [], [spf], ["v=DMARC1; p=reject"])
    assert not check("v=spf1 redirect=_spf.contoso.com")["spoofable"]
    assert check("v=spf1 include:_spf.contoso.com")["spoofable"]           # ni all ni redirect


def test_report_tables_survive_pipes_and_backticks():
    st = State("b", "10.0.0.5", creds=[Cred("a", "bob", "pa|ss`1", "mot de passe", valid=True)],
               services=[Service("10.0.0.5", 80, name="http", product="a|b")])
    for text in (report.to_markdown(st, []), report.writeup(st, [])):
        rows = [line for line in text.splitlines() if line.startswith("|")]
        assert any(r"`` pa\|ss`1 ``" in r for r in rows) and any(r"a\|b" in r for r in rows)


def test_fetching_an_exploit_again_keeps_the_edited_copy(tmp_path, monkeypatch):
    src = tmp_path / "49757.py"
    src.write_text("RHOST = 'x'\n")
    monkeypatch.setattr(exploits, "locate", lambda edb: src)
    ws = Workspace("box")
    ws.create("10.0.0.5")
    assert "kept" not in exploits.fetch(ws, "49757")
    exploits.save_script(ws, "49757.py", "RHOST = '10.0.0.5'\n")
    assert exploits.fetch(ws, "49757")["kept"]
    assert exploits.read(ws, "49757.py") == "RHOST = '10.0.0.5'\n"
