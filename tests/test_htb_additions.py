"""Les cinq ajouts pour faire une box HTB avec ChocoScan seul :
cassage de fichiers protégés (john), capture/relai NTLM (Responder/ntlmrelayx),
horloge Kerberos (NTP + libfaketime), bureau à distance (xfreerdp), WPScan.
"""
import os
import socket
import struct
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from chocoscan import filecrack, kerberos_clock
from chocoscan.parsers import get_parser
from chocoscan.registry import load_registry
from chocoscan.server import create_app
from chocoscan.workspace import State, Workspace

H = {"X-Token": "t"}


# ── Registre : les sept nouveaux outils sont bien déclarés ───────────────────

@pytest.mark.parametrize("tool_id,needs,phase", [
    ("crack-file", "john", "access"), ("john-hash", "john", "access"),
    ("responder", "responder", "ad"), ("ntlmrelayx", "impacket-ntlmrelayx", "ad"),
    ("clock-check", "", "ad"), ("xfreerdp", "xfreerdp3", "access"), ("wpscan", "wpscan", "recon"),
])
def test_new_tools_registered(tool_id, needs, phase):
    tool = load_registry().get(tool_id)
    assert tool.needs == needs
    assert tool.phase == phase


def test_responder_and_ntlmrelayx_need_root():
    reg = load_registry()
    assert reg.get("responder").root and reg.get("responder").noisy
    assert reg.get("ntlmrelayx").root and reg.get("ntlmrelayx").noisy


# ── Cassage de fichiers protégés ──────────────────────────────────────────────

def test_detect_kind(tmp_path):
    ssh = tmp_path / "id_rsa"
    ssh.write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n")
    assert filecrack.detect_kind(ssh) == "ssh"

    zipf = tmp_path / "a.zip"
    zipf.write_bytes(b"PK\x03\x04" + b"\0" * 20)
    assert filecrack.detect_kind(zipf) == "zip"

    kdbx = tmp_path / "a.kdbx"
    kdbx.write_bytes(b"\x03\xd9\xa2\x9a" + b"\0" * 20)
    assert filecrack.detect_kind(kdbx) == "keepass"

    plain = tmp_path / "plain.txt"
    plain.write_text("rien à voir")
    assert filecrack.detect_kind(plain) is None
    assert filecrack.detect_kind(tmp_path / "absent") is None


def test_filecrack_parser_adds_password(tmp_path):
    st = State(name="b", target="x")
    base = tmp_path / "job"
    console = "$ type détecté : clé privée SSH\n...\nCHOCOSCAN_CRACKED:ssh:id_rsa:Summer2024!\n"
    r = get_parser("filecrack")(base, console, st)
    assert len(r.creds) == 1
    c = r.creds[0]
    assert (c.secret, c.kind, c.service) == ("Summer2024!", "mot de passe", "id_rsa")
    assert "ssh" in c.source


def test_johncrack_parser_feeds_apply_cracked(tmp_path):
    from chocoscan import hashes
    from chocoscan.workspace import Cred
    yescrypt = "$y$j9T$abcdefgh$somehashvalue"
    st = State(name="b", target="x", creds=[Cred(id="a1", user="root", secret=yescrypt, kind="hash")])
    base = tmp_path / "job"
    console = f"$ john ...\n0:Summer2024!\nCHOCOSCAN_CRACKED_HASH:{yescrypt}:Summer2024!\n"
    r = get_parser("johncrack")(base, console, st)
    assert hashes.apply_cracked(st, r.cracked) == 1
    assert ("root", "Summer2024!") in {(c.user, c.secret) for c in st.creds if c.kind == "mot de passe"}


@pytest.mark.skipif(os.name == "nt", reason="faux binaires écrits en script shebang : Linux seulement")
def test_crack_file_real_job_with_fake_converter_and_john(isolated_home, monkeypatch):
    """Job complet (vraie subprocess chocoscan crack-file) avec de faux ssh2john/john, comme un
    vrai john jumbo le ferait : ssh2john imprime un hash, john le casse, --show le confirme."""
    bindir = isolated_home / "bin"
    bindir.mkdir(parents=True)
    (bindir / "ssh2john").write_text(
        "#!/usr/bin/env python3\nimport sys\nprint(f'{sys.argv[1]}:$sshng$fake$hash')\n")
    (bindir / "ssh2john").chmod(0o755)
    john = bindir / "john"
    john.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "if '--show' in sys.argv:\n"
        "    print('id_rsa:Summer2024!')\n"
        "else:\n"
        "    print('1 password hash cracked')\n")
    john.chmod(0o755)

    loot = isolated_home / "workspaces" / "box" / "loot"
    loot.mkdir(parents=True)
    key = loot / "id_rsa"
    key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n")
    wl = isolated_home / "wordlist.txt"
    wl.write_text("Summer2024!\n")

    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.5"})
        files = c.get("/api/workspaces/box/loot", headers=H).json()["files"]
        assert files and files[0]["path"].endswith("id_rsa")
        job = c.post("/api/workspaces/box/jobs", headers=H, json={
            "tool": "crack-file", "values": {"loot_file": files[0]["path"], "wordlist_passwords": str(wl)}}).json()
        for _ in range(100):
            jobs = c.get("/api/workspaces/box/jobs", headers=H).json()
            # « done » dit que john a fini, pas que ses résultats sont rangés : « parsed » vient après
            if jobs[0]["status"] != "running" and jobs[0]["parsed"]:
                break
            time.sleep(0.1)
        assert jobs[0]["status"] == "done", jobs[0]
        creds = Workspace("box").load().creds
        assert ("Summer2024!", "mot de passe") in {(x.secret, x.kind) for x in creds}


# ── Identifiants : bascule automatique vers john quand hashcat n'a pas de mode ─

def test_hashfile_endpoint_falls_back_to_john_for_yescrypt(isolated_home):
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "x"})
        a = c.post("/api/workspaces/box/creds", headers=H,
                   json={"user": "root", "secret": "$y$j9T$abc$def", "kind": "hash"}).json()
        r = c.post(f"/api/workspaces/box/creds/{a['id']}/hashfile", headers=H, json={}).json()
        assert r["mode"] == "" and Path(r["path"]).read_text().strip() == "$y$j9T$abc$def"

        # un identifiant qui n'est pas un hash : toujours refusé
        pw = c.post("/api/workspaces/box/creds", headers=H,
                    json={"user": "bob", "secret": "hunter2", "kind": "mot de passe"}).json()
        assert c.post(f"/api/workspaces/box/creds/{pw['id']}/hashfile", headers=H, json={}).status_code == 400


# ── Responder : hash NetNTLMv2 reconnu dans la console ────────────────────────

def test_responder_parser_extracts_netntlmv2(tmp_path):
    st = State(name="b", target="x")
    console = (
        "[+] Listening for events...\n"
        "[SMB] NTLMv2-SSP Client   : 10.10.11.5\n"
        "[SMB] NTLMv2-SSP Username : CORP\\jdoe\n"
        "[SMB] NTLMv2-SSP Hash     : jdoe::CORP:1122334455667788:9ff1a7"
        "ec7444d0d76a1e1f891f2e30ad:0101000000000000a0d1b2d3e4f5000000000000000000\n"
    )
    r = get_parser("responder")(tmp_path / "job", console, st)
    assert len(r.creds) == 1
    assert r.creds[0].kind == "hash NetNTLMv2" and r.creds[0].user == "jdoe"
    from chocoscan.hashes import detect
    assert detect(r.creds[0].secret, r.creds[0].kind)[0] == 5600       # mode hashcat NetNTLMv2


def test_ntlmrelayx_reuses_secretsdump_parser():
    st = State(name="b", target="x")
    dump = "corp.local\\Administrator:500:aad3b435b51404eeaad3b435b51404ee:32693b11e6aa90eb43d32c72a07ceea6:::\n"
    r = get_parser("secretsdump")(Path("/tmp/x"), dump, st)
    assert [(c.user, c.secret) for c in r.creds] == [("Administrator", "32693b11e6aa90eb43d32c72a07ceea6")]


# ── Horloge Kerberos : vrai client NTP contre un faux serveur NTP local ──────

def _fake_ntp_server(offset: float, stop: threading.Event, ready: list):
    NTP_DELTA = 2208988800
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))              # port éphémère : jamais de conflit entre tests (Windows CI)
    ready.append(s.getsockname()[1])
    s.settimeout(0.3)
    while not stop.is_set():
        try:
            _, addr = s.recvfrom(1024)
        except socket.timeout:
            continue
        now = time.time() + offset
        secs, frac = int(now) + NTP_DELTA, int((now % 1) * 2 ** 32)
        resp = bytearray(48)
        resp[0] = 0x1C
        struct.pack_into("!II", resp, 32, secs, frac)
        struct.pack_into("!II", resp, 40, secs, frac)
        s.sendto(bytes(resp), addr)
    s.close()


@pytest.fixture
def fake_ntp():
    stop = threading.Event()

    def start(offset: float):
        ready: list = []
        t = threading.Thread(target=_fake_ntp_server, args=(offset, stop, ready), daemon=True)
        t.start()
        for _ in range(50):
            if ready:
                return ready[0]
            time.sleep(0.05)
        raise RuntimeError("faux serveur NTP jamais prêt")

    yield start
    stop.set()
    time.sleep(0.3)


def test_ntp_offset_matches_fake_dc(fake_ntp):
    port = fake_ntp(1800.0)          # DC 30 minutes en avance
    offset, rtt = kerberos_clock.ntp_offset("127.0.0.1", port)
    assert abs(offset - 1800.0) < 1.0
    assert rtt >= 0


def test_clock_check_cli_stores_offset_and_triggers_faketime(isolated_home, fake_ntp):
    port = fake_ntp(900.0)           # 15 minutes : au-delà du seuil Kerberos
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "x"})
        ws_dir = Workspace("box").dir
        from chocoscan import cli
        cli.main(["clock-check", "--dc", "127.0.0.1", "--port", str(port), "--dir", str(ws_dir)])
        v = c.get("/api/workspaces/box/clockskew", headers=H).json()
        assert abs(v["offset"] - 900.0) < 1.0 and v["ok"] is False
        c.delete("/api/workspaces/box/clockskew", headers=H)
        assert c.get("/api/workspaces/box/clockskew", headers=H).json()["offset"] == 0.0


def test_faketime_env_scoped_to_ad_tools_only(isolated_home, monkeypatch):
    ws = Workspace("box")
    ws.dir.mkdir(parents=True, exist_ok=True)
    kerberos_clock.save(ws, 900.0, "10.10.10.5")
    monkeypatch.setattr(kerberos_clock, "libfaketime_path", lambda: "/usr/lib/libfaketime.so.1")
    env = kerberos_clock.faketime_env(ws)
    assert env["FAKETIME"] == "+900s"

    kerberos_clock.save(ws, 1.0, "10.10.10.5")               # sous le seuil (2s) : pas de correction
    assert kerberos_clock.faketime_env(ws) == {}

    kerberos_clock.save(ws, -120.0, "10.10.10.5")
    assert kerberos_clock.faketime_env(ws)["FAKETIME"] == "-120s"


@pytest.mark.skipif(os.name == "nt", reason="faux binaire écrit en script #! : Linux seulement")
def test_job_env_injects_faketime_only_for_ad_tools(isolated_home, monkeypatch):
    """Vérifie, par un vrai job, que FAKETIME n'arrive dans l'environnement du process que pour
    un outil « ad » (ex. nxc-spray), jamais pour un outil d'une autre phase (ex. nmap)."""
    monkeypatch.setattr(kerberos_clock, "libfaketime_path", lambda: "/usr/lib/libfaketime.so.1")
    bindir = isolated_home / "bin"
    bindir.mkdir(parents=True)
    echo_env = "#!/usr/bin/env python3\nimport os, sys\nprint('FAKETIME=' + os.environ.get('FAKETIME', ''))\n"
    (bindir / "nxc").write_text(echo_env)
    (bindir / "nxc").chmod(0o755)
    (bindir / "nmap").write_text(echo_env)
    (bindir / "nmap").chmod(0o755)
    wl = isolated_home / "users.txt"
    wl.write_text("admin\n")

    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.5"})
        ws = Workspace("box")
        kerberos_clock.save(ws, 900.0, "10.10.10.5")

        def run(tool, values):
            job = c.post(f"/api/workspaces/box/jobs", headers=H, json={"tool": tool, "values": values}).json()
            for _ in range(100):
                jobs = c.get("/api/workspaces/box/jobs", headers=H).json()
                j = next(x for x in jobs if x["id"] == job["id"])
                if j["status"] != "running":
                    return j
                time.sleep(0.1)
            return j

        ad_job = run("nxc-spray", {"wordlist_users": str(wl), "password": "x"})
        assert ad_job["status"] == "done"
        ad_log = c.get(f"/api/workspaces/box/jobs/{ad_job['id']}/log", headers=H).text
        assert "FAKETIME=+900s" in ad_log

        recon_job = run("nmap-quick", {"target": "10.10.10.5"})
        assert recon_job["status"] == "done"
        recon_log = c.get(f"/api/workspaces/box/jobs/{recon_job['id']}/log", headers=H).text
        assert "FAKETIME=" not in recon_log or "FAKETIME=\n" in recon_log


# ── WPScan : version WordPress + extensions vulnérables + comptes ────────────

def test_wpscan_parser(tmp_path):
    import json
    st = State(name="b", target="x", scope=["127.0.0.1"])
    data = {
        "target_url": "http://127.0.0.1:8099/",
        "version": {"number": "6.4.2", "confidence": 100,
                    "vulnerabilities": [{"title": "WordPress < 6.4.3 - Core SQLi",
                                        "references": {"cve": ["2024-0001"]}}]},
        "plugins": {"akismet": {"version": {"number": "5.3"},
                                "vulnerabilities": [{"title": "Akismet < 5.3.1 - XSS", "references": {}}]}},
        "themes": {},
        "users": {"admin": {"id": 1}},
    }
    base = tmp_path / "job"
    Path(f"{base}.json").write_text(json.dumps(data), encoding="utf-8")
    r = get_parser("wpscan")(base, "", st)
    assert len(r.webapps) == 1
    app = r.webapps[0]
    assert (app.name, app.version, app.cpe) == ("WordPress", "6.4.2", "cpe:/a:wordpress:wordpress")
    titles = {f.title for f in r.findings}
    assert any("Core SQLi" in t for t in titles)
    assert any("Akismet" in t for t in titles)
    assert any("compte" in t and "WordPress" in t for t in titles)


def test_wpscan_parser_out_of_scope_is_dropped(tmp_path):
    import json
    st = State(name="b", target="x", scope=["example.com"])     # la cible scannée n'est pas dans le scope
    data = {"target_url": "http://10.10.10.9/", "version": {"number": "6.4.2"}, "users": {"admin": {}}}
    base = tmp_path / "job"
    Path(f"{base}.json").write_text(json.dumps(data), encoding="utf-8")
    r = get_parser("wpscan")(base, "", st)
    assert r.webapps == [] and r.findings == []


def test_wpscan_parser_no_output_file(tmp_path):
    st = State(name="b", target="x")
    r = get_parser("wpscan")(tmp_path / "missing", "", st)
    assert r.webapps == [] and r.findings == []
