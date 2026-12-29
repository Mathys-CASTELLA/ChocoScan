"""Hashes : détection du mode hashcat, import automatique, cassage."""
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from chocoscan import hashes
from chocoscan.parsers import get_parser
from chocoscan.server import create_app
from chocoscan.workspace import Cred, State, Workspace

H = {"X-Token": "t"}
ASREP = "$krb5asrep$23$svc-alfresco@HTB.LOCAL:3c7f2a$9a1b2c3d4e5f"
TGS = "$krb5tgs$23$*sqlsvc$HTB.LOCAL$htb.local/sqlsvc*$a1b2$c3d4e5"
NT = "aad3b435b51404eeaad3b435b51404ee:58a478135a93ac3bf058a5ea0e8fdb71"


@pytest.mark.parametrize("secret,kind,mode", [
    (ASREP, "hash AS-REP", 18200), (TGS, "hash Kerberoast", 13100),
    ("$krb5tgs$18$user$REALM$*spn*$abc$def", "hash", 19700),
    (NT, "hash NTLM", 1000), ("58a478135a93ac3bf058a5ea0e8fdb71", "hash NTLM", 1000),
    ("5f4dcc3b5aa765d61d8327deb882cf99", "hash", 0),
    ("admin::CORP:1122334455667788:0123456789abcdef0123456789abcdef:0101000000", "hash NetNTLMv2", 5600),
    ("sha256:50000:g4Pzi6q2hN4+0qkXK3M9bQ==:S4xilj5qY8jq1vQ3p2H9c1b5eQKz3f+2oM9v7bN0y3E=", "hash", 10900),
    ("$6$salt$abc", "hash", 1800), ("$2y$10$abcdefghijklmnopqrstuv", "hash", 3200),
    ("$y$j9T$abc$def", "hash", None), ("pas un hash", "hash", None),
])
def test_detect_mode(secret, kind, mode):
    assert hashes.detect(secret, kind)[0] == mode


def test_parsers_import_hashes(tmp_path):
    st = State(name="b", target="10.10.10.161")
    base = tmp_path / "job"
    Path(f"{base}.hashes").write_text(ASREP + "\n")
    r = get_parser("hashes")(base, "[-] User x doesn't have UF_DONT_REQUIRE_PREAUTH set\n" + TGS + "\n", st)
    assert {(c.user, c.kind) for c in r.creds} == {("svc-alfresco", "hash AS-REP"), ("sqlsvc", "hash Kerberoast")}

    dump = ("[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)\n"
            "htb.local\\Administrator:500:aad3b435b51404eeaad3b435b51404ee:32693b11e6aa90eb43d32c72a07ceea6:::\n"
            "Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n")
    r = get_parser("secretsdump")(base, dump, st)
    assert [(c.user, c.secret) for c in r.creds] == [("Administrator", "32693b11e6aa90eb43d32c72a07ceea6"),
                                                     ("Guest", "31d6cfe0d16ae931b73c59d7e0c089c0")]
    assert r.creds[1].note == "mot de passe vide"

    # doublons ignorés
    assert hashes.merge_creds(st, r.creds) == 2 and hashes.merge_creds(st, r.creds) == 0


def test_hashcat_result_adds_password(tmp_path):
    st = State(name="b", target="x", creds=[
        Cred(id="a1", user="svc-alfresco", secret=ASREP, kind="hash AS-REP"),
        Cred(id="a2", user="admin", secret=NT, kind="hash NTLM"),
    ])
    base = tmp_path / "job"
    Path(f"{base}.cracked").write_text(f"{ASREP}:s3rvice\n58A478135A93AC3BF058A5EA0E8FDB71:pass:with:colons\n")
    r = get_parser("hashcat")(base, "", st)
    assert hashes.apply_cracked(st, r.cracked) == 2
    pw = {(c.user, c.secret) for c in st.creds if c.kind == "mot de passe"}
    assert pw == {("svc-alfresco", "s3rvice"), ("admin", "pass:with:colons")}
    assert all("cassé" in c.note for c in st.creds if "hash" in c.kind)


@pytest.mark.skipif(os.name == "nt", reason="faux binaire écrit en script #! : Linux seulement")
def test_hashfile_endpoint_and_real_job(isolated_home, monkeypatch):
    # faux hashcat : écrit « hash:motdepasse » dans le fichier -o, comme le vrai
    bindir = isolated_home / "bin"
    bindir.mkdir(parents=True)
    fake = bindir / "hashcat"
    fake.write_text("#!/usr/bin/env python3\nimport sys\na=sys.argv\nh=open(a[3]).read().split()[0]\n"
                    "open(a[a.index('-o')+1],'w').write(h+':Summer2024!\\n')\nprint('Status...........: Cracked')\n")
    fake.chmod(0o755)
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.161"})
        a = c.post("/api/workspaces/box/creds", headers=H, json={"user": "svc", "secret": ASREP, "kind": "hash AS-REP"}).json()
        c.post("/api/workspaces/box/creds", headers=H, json={"user": "bob", "secret": ASREP.replace("svc-alfresco", "bob"), "kind": "hash AS-REP"})
        p = c.post("/api/workspaces/box/creds/nope/hashfile", headers=H, json={})
        assert p.status_code == 404
        r = c.post(f"/api/workspaces/box/creds/{a['id']}/hashfile", headers=H, json={"all": True}).json()
        assert r["mode"] == "18200" and r["count"] == 2 and Path(r["path"]).read_text().count("$krb5asrep") == 2
        r = c.post(f"/api/workspaces/box/creds/{a['id']}/hashfile", headers=H, json={}).json()
        assert Path(r["path"]).read_text().strip() == ASREP

        c.post("/api/workspaces/box/jobs", headers=H, json={
            "tool": "hashcat", "values": {"hash_mode": r["mode"], "hashfile": r["path"], "wordlist_passwords": "/dev/null"}}).json()
        import time
        for _ in range(100):
            jobs = c.get("/api/workspaces/box/jobs", headers=H).json()
            if jobs[0]["status"] != "running" and jobs[0]["parsed"]:
                break
            time.sleep(0.1)
        assert jobs[0]["parsed"] == "1 mot(s) de passe trouvé(s)", jobs[0]
        creds = Workspace("box").load().creds
        assert ("svc", "Summer2024!") in {(x.user, x.secret) for x in creds if x.kind == "mot de passe"}

        # pas de mode pour un mot de passe
        pw = next(x for x in creds if x.kind == "mot de passe")
        assert c.post(f"/api/workspaces/box/creds/{pw.id}/hashfile", headers=H, json={}).status_code == 400


def test_secretsdump_garde_les_comptes_dont_le_nom_a_un_espace():
    """« Jean Dupont » est un nom de compte Windows permis : son hash disparaissait sans un mot."""
    nt = "0123456789abcdef0123456789abcdef"
    sortie = "\n".join(["[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)"] + [
        f"{nom}:{rid}:aad3b435b51404eeaad3b435b51404ee:{nt}:::" for nom, rid in (
            ("Administrator", 500), ("corp.htb\\Jean Dupont", 1105), ("Compte de Léa", 1106), ("corp.htb\\DC01$", 1000))])
    creds = get_parser("secretsdump")(Path("x"), sortie, None).creds
    assert [c.user for c in creds] == ["Administrator", "Jean Dupont", "Compte de Léa", "DC01$"]
    assert {c.secret for c in creds} == {nt}
