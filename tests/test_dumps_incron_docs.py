"""Hashes d'un dump de base, tâches incron, versions d'applis collées, identifiants dans les documents."""

import argparse
import io
import json
import os
import random
import time
import zipfile
from pathlib import Path

import pytest

from chocoscan import docsecrets, hashes, postexploit, quests, smbtools, webapps
from chocoscan.parsers import gpp
from chocoscan.workspace import Finding, State, Workspace

BCRYPT = "$2y$10$" + "rTJVUNyGGKPlhZFmQm5YHuE7Ff1cZPMBbzU8rvCzZSTXSy5HlA2Tm"[:53]
SHA512 = "$6$saltsalt$" + "a1B2c3D4e5F6g7H8i9J0" * 4 + "abcdef"
PHPASS = "$P$B" + "DfIsGZBXdlTYEG9dbNbUpThKJ6JHV/"
APR1 = "$apr1$abcdefgh$" + "ABCDEFGHIJKLMNOPQRSTUv"
ARGON = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"


def _hashes(text):
    creds = postexploit.findings_to_creds(postexploit.scan_secrets(text))
    return [(c["user"], c["secret"], c["kind"]) for c in creds]


@pytest.mark.parametrize("text, user, digest", [
    (f"| username | password |\n| admin    | {BCRYPT} |", "admin", BCRYPT),
    (f"1\tkevin\t{BCRYPT}\tkevin@box.htb", "kevin", BCRYPT),
    (f"INSERT INTO `users` VALUES (1,'maria','maria@box.htb','{BCRYPT}');", "maria", BCRYPT),
    (f"root:{SHA512}:19000:0:99999:7:::", "root", SHA512),
    (f"webadmin:{APR1}", "webadmin", APR1),
    (f"| 1 | admin | {PHPASS} |", "admin", PHPASS),
    (f"1|bob@box.htb|{ARGON}", "bob@box.htb", ARGON),
    (f'{{"username": "svc", "password": "{BCRYPT}"}}', "svc", BCRYPT),
])
def test_hash_from_a_dump_is_saved_with_its_user(text, user, digest):
    assert _hashes(text) == [(user, digest, "hash")]


def test_shell_variables_and_prices_are_not_hashes():
    assert _hashes('echo "$1$2 costs $5"\nPATH=$HOME/bin') == []


def test_phpass_and_argon2_have_a_cracker():
    assert hashes.detect(PHPASS) == (400, "phpass (WordPress, phpBB)")
    mode, label = hashes.detect(ARGON)
    assert mode is None and "argon2" in label


def test_harvest_reads_mysql_accounts_and_more_config_files():
    blob = " ".join(c["cmd"] for c in postexploit.harvest_commands("linux"))
    assert "information_schema.columns" in blob and "config.inc.php" in blob


# ── incron ────────────────────────────────────────────────────────────────────

INCRON = ("==INCRON==\n"
          "/etc/incron.d/app:/var/spool/app/in IN_CLOSE_WRITE /usr/local/bin/handle.sh $@$#\n"
          "/var/spool/incron/www-data:/tmp/mine IN_CREATE /home/www-data/x.sh\n"
          "==NET==\n")


def _incron(raw):
    return [f for f in postexploit.analyze_linux_priv(raw)["findings"] if f["kind"] == "incron"]


def test_probe_reads_incron_tables():
    assert "/etc/incron.d" in postexploit.privesc_probe_command("linux")


def test_root_incron_rule_is_reported_once():
    [f] = _incron(INCRON)
    assert f["title"] == "Incron root : /usr/local/bin/handle.sh" and f["severity"] == "medium"


def test_incron_rule_on_a_writable_folder_is_high():
    [f] = _incron(INCRON + "==WRITABLEDIR==\n/var/spool/app/in\n")
    assert f["severity"] == "high"


def test_incron_quest_looks_at_the_folder_and_the_script():
    [f] = _incron(INCRON)
    assert quests._finding_command(f) == ("ls -ld /var/spool/app/in /usr/local/bin/handle.sh; "
                                          "cat /usr/local/bin/handle.sh")


# ── Versions d'applis collées (pied de page, --version) ───────────────────────

@pytest.mark.parametrize("text, name, cpe", [
    ("OpenSTAManager Versione 2.7.1", "OpenSTAManager", "cpe:/a:devcode:openstamanager"),
    ("OliveTin version 2025.4.2", "OliveTin", "cpe:/a:olivetin:olivetin"),
    ("FreePBX 16.0.1.5", "FreePBX", "cpe:/a:sangoma:freepbx"),
    ("Powered by Gitea Version: 1.21.0", "Gitea", "cpe:/a:gitea:gitea"),
])
def test_pasted_application_version_becomes_a_cve_target(text, name, cpe):
    assert postexploit.scan_host_software(text) == [
        {"name": name, "version": text.split()[-1], "cpe": cpe}]


def test_servers_and_languages_are_not_offered():
    assert postexploit.scan_host_software("nginx 1.18.0\nPHP 8.1.2\nApache/2.4.52") == []


def test_freepbx_version_is_read_from_its_login_page():
    page = (b'<html><head><title>FreePBX Administration</title>'
            b'<link href="assets/css/a.css?load_version=16.0.1.5" rel="stylesheet"></head></html>')

    def fetch(url):
        return (200, {}, page) if url.endswith(("/", "/admin/config.php")) else (404, {}, b"")

    rows = webapps.probe(fetch, "http://pbx.box.htb")
    assert [(r["name"], r["version"]) for r in rows] == [("FreePBX", "16.0.1.5")]


# ── Identifiants dans les documents d'un partage ──────────────────────────────

def _docx(path, *paragraphs):
    body = "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("word/document.xml", f"<w:document><w:body>{body}</w:body></w:document>")


def _xlsx(path, rows):
    strings = [v for row in rows for v in row]
    shared = "".join(f"<si><t>{v}</t></si>" for v in strings)
    n, sheet = 0, ""
    for row in rows:
        cells = ""
        for _ in row:
            cells += f'<c t="s"><v>{n}</v></c>'
            n += 1
        sheet += f"<row>{cells}</row>"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("xl/sharedStrings.xml", f"<sst>{shared}</sst>")
        z.writestr("xl/worksheets/sheet1.xml", f"<worksheet><sheetData>{sheet}</sheetData></worksheet>")


def _pdf(path, line):
    stream = f"BT /F1 12 Tf 40 700 Td ({line}) Tj ET"
    path.write_bytes((
        "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
        "2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
        "3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R"
        "/Resources<</Font<</F1 5 0 R>>>>>>endobj\n"
        f"4 0 obj<</Length {len(stream)}>>stream\n{stream}\nendstream endobj\n"
        "5 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj\n"
        "trailer<</Root 1 0 R>>\n%%EOF\n").encode("latin-1"))


def test_password_is_found_in_a_word_document(tmp_path):
    _docx(tmp_path / "welcome.docx", "Username: kevin", "Password: W3lcome2026!")
    [hit] = docsecrets.scan_path(tmp_path)
    assert (hit["file"], hit["user"], hit["secret"]) == ("welcome.docx", "kevin", "W3lcome2026!")


def test_password_announced_in_a_sentence_is_found(tmp_path):
    _docx(tmp_path / "onboarding.docx", "Your temporary password is: Summ3r!2026")
    assert [h["secret"] for h in docsecrets.scan_path(tmp_path)] == ["Summ3r!2026"]


def test_account_table_of_a_spreadsheet_gives_pairs(tmp_path):
    _xlsx(tmp_path / "accounts.xlsx",
          [["Name", "Username", "Password"], ["Kevin", "kevin", "Pa55w0rd!"], ["Sara", "sara", "Tr0ub4dor"]])
    assert [(h["user"], h["secret"]) for h in docsecrets.scan_path(tmp_path)] == [
        ("kevin", "Pa55w0rd!"), ("sara", "Tr0ub4dor")]


def test_password_is_found_in_a_pdf(tmp_path):
    if not docsecrets.pdftotext():
        pytest.skip("pdftotext absent")
    _pdf(tmp_path / "note.pdf", "Password: Pdf!Secret9")
    assert [h["secret"] for h in docsecrets.scan_path(tmp_path)] == ["Pdf!Secret9"]


def test_binary_and_prose_give_nothing(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"\x00\x01password=Abc123!\x00")
    (tmp_path / "policy.txt").write_text("The password is required and must be changed regularly.")
    assert docsecrets.scan_path(tmp_path) == []


def test_printed_hits_become_credentials(tmp_path, capsys):
    _docx(tmp_path / "welcome.docx", "Username: kevin", "Password: W3lcome2026!")
    docsecrets.report(docsecrets.scan_path(tmp_path))
    creds = gpp.parse(tmp_path, capsys.readouterr().out, State(name="t", target="10.0.0.1")).creds
    assert [(c.user, c.secret, c.kind) for c in creds] == [("kevin", "W3lcome2026!", "mot de passe")]


def test_a_forged_line_in_a_file_name_is_ignored():
    console = "[SECRET] not json\n[SECRET] " + json.dumps({"secret": "x", "kind": "root"})
    assert gpp.parse(None, console, State(name="t", target="10.0.0.1")).creds == []


def test_password_of_a_connection_string_is_read():
    xml = '<add connectionString="Server=.;User Id=sa;Password=Sql2026!;" />'
    assert ("sa", "Sql2026!", "mot de passe") in _hashes(xml)


def test_a_link_to_a_local_file_is_not_followed(tmp_path):
    secret = tmp_path / "local.txt"
    secret.write_text("password=Mine!123")
    share = tmp_path / "share"
    share.mkdir()
    (share / "trap.txt").symlink_to(secret)
    assert docsecrets.scan_path(share) == []


def test_smb_grab_reads_the_documents_it_downloads(tmp_path, monkeypatch, capsys):
    ws = Workspace("box", tmp_path)
    ws.create("10.0.0.1")
    monkeypatch.setattr(smbtools, "list_shares", lambda *a: [{"name": "HR", "comment": ""}])
    monkeypatch.setattr(smbtools, "walk_share", lambda *a, **k: {
        "accessible": True, "error": "", "unsafe": 0,
        "files": [{"remote": "welcome.docx", "size": 10, "too_big": False}]})

    def download(target, share, auth, nt1, remote, dest):
        dest.parent.mkdir(parents=True, exist_ok=True)
        _docx(dest, "Username: kevin", "Password: W3lcome2026!")
        return True

    monkeypatch.setattr(smbtools, "download", download)
    smbtools.cmd_smb_grab(argparse.Namespace(
        target="10.0.0.1", ws_dir=str(ws.dir), share="", user="", password="", guest=False, nt1=False,
        max_mb=10, no_recurse=False, include_hidden=False))
    [cred] = gpp.parse(tmp_path, capsys.readouterr().out, ws.load()).creds
    assert (cred.user, cred.secret, cred.source) == ("kevin", "W3lcome2026!", "fichier rapatrié (smb/HR/welcome.docx)")


def test_nfs_quest_points_to_the_document_search():
    st = State(name="t", target="10.0.0.1")
    st.findings = [Finding(source="nfs", title="Partage NFS : /srv/share", target="/srv/share", host="10.0.0.1",
                           severity="high")]
    [q] = [q for q in quests.build(st)["quests"] if "NFS" in q["title"]]
    assert "chocoscan secrets /mnt/nfs" in q["why"]


def test_a_trapped_spreadsheet_does_not_hang(tmp_path):
    with zipfile.ZipFile(tmp_path / "trap.xlsx", "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("xl/worksheets/sheet1.xml", "<row><c><v>" * 200_000 + "</row>")
    started = time.monotonic()
    assert docsecrets.scan_path(tmp_path) == []
    assert time.monotonic() - started < 10


def test_empty_cells_keep_the_columns_aligned(tmp_path):
    def cell(ref, text):
        return f'<c r="{ref}" t="inlineStr"><is><t>{text}</t></is></c>'
    sheet = ("<sheetData><row>" + cell("A1", "Username") + cell("C1", "Password") + "</row>"
             + '<row><c r="B2" s="1"/>' + cell("A2", "lea") + cell("C2", "N0tes!2026") + "</row></sheetData>")
    with zipfile.ZipFile(tmp_path / "a.xlsx", "w") as z:
        z.writestr("xl/worksheets/sheet1.xml", sheet)
    assert [(h["user"], h["secret"]) for h in docsecrets.scan_path(tmp_path)] == [("lea", "N0tes!2026")]


@pytest.mark.parametrize("name, member, cell, empty, row", [
    ("a.docx", "word/document.xml", "<w:tc><w:p><w:r><w:t>{}</w:t></w:r></w:p></w:tc>",
     "<w:tc><w:p/></w:tc>", "<w:tr>{}</w:tr>"),
    ("a.ods", "content.xml", "<table:table-cell><text:p>{}</text:p></table:table-cell>",
     '<table:table-cell table:style-name="ce1"/>', "<table:table-row>{}</table:table-row>"),
], ids=["Word", "Calc"])
def test_empty_cells_of_word_and_calc_tables(tmp_path, name, member, cell, empty, row):
    rows = [["Username", "Service", "Site", "Password"], ["lea", "", "", "N0tes!2026"], ["tom", "vpn", "", "Vpn!2026"]]
    xml = "".join(row.format("".join(cell.format(v) if v else empty for v in r)) for r in rows)
    if name.endswith(".ods"):          # Calc regroupe les cellules vides qui se suivent
        xml = xml.replace(empty * 2, '<table:table-cell table:number-columns-repeated="2"/>')
    with zipfile.ZipFile(tmp_path / name, "w") as z:
        z.writestr(member, xml)
    assert [(h["user"], h["secret"]) for h in docsecrets.scan_path(tmp_path)] == [
        ("lea", "N0tes!2026"), ("tom", "Vpn!2026")]


def test_un_document_francais_donne_ses_comptes(tmp_path):
    (tmp_path / "acces.txt").write_bytes("Identifiant : hélène\r\nMot de passe : Été2024!\r\n".encode("cp1252"))
    (tmp_path / "note.txt").write_text("Le mot de passe est Noel#2026\nLe mot de passe est obligatoire\n", encoding="utf-8")
    _docx(tmp_path / "vpn.docx", "Nom d’utilisateur\xa0: paul", "Mdp\xa0: Vpn!2026")      # Word : espace insécable
    assert [(h["user"], h["secret"]) for h in docsecrets.scan_path(tmp_path)] == [
        ("hélène", "Été2024!"), ("", "Noel#2026"), ("paul", "Vpn!2026")]


def test_un_document_abime_n_arrete_pas_la_recherche(tmp_path):
    """Un .docx coupé ou corrompu parmi les fichiers d'un partage : les autres sont lus quand même."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", "<w:p><w:t>Bonjour</w:t></w:p>" * 400)
    good, rng = buf.getvalue(), random.Random(1)
    for i in range(300):
        raw = bytearray(good)
        for _ in range(3):
            raw[rng.randrange(len(raw))] = rng.randrange(256)
        (tmp_path / f"{i:03}.docx").write_bytes(raw)
    (tmp_path / "zz.txt").write_text("password=Trouve456!\n", encoding="utf-8")
    assert [h["secret"] for h in docsecrets.scan_path(tmp_path)] == ["Trouve456!"]


def test_un_dossier_illisible_n_arrete_pas_la_recherche(tmp_path, monkeypatch):
    """Partage NFS monté : certains dossiers se listent sans qu'on puisse ouvrir ce qu'ils contiennent."""
    (tmp_path / "ferme").mkdir()
    (tmp_path / "ferme" / "a.txt").write_text("password=Cache123!\n", encoding="utf-8")
    (tmp_path / "ouvert.txt").write_text("password=Trouve456!\n", encoding="utf-8")
    real = os.lstat, os.stat, Path.stat

    def refuse(which):
        def call(path, *a, **k):
            if "ferme" in str(path) and str(path).endswith(".txt"):
                raise PermissionError(13, "Permission denied", str(path))
            return real[which](path, *a, **k)
        return call
    monkeypatch.setattr(os, "lstat", refuse(0))
    monkeypatch.setattr(os, "stat", refuse(1))
    monkeypatch.setattr(Path, "stat", refuse(2))         # Python 3.10 : pathlib garde sa propre copie d'os.stat
    assert [h["secret"] for h in docsecrets.scan_path(tmp_path)] == ["Trouve456!"]


def test_un_gros_partage_est_lu_plus_loin_et_dit_ou_il_s_arrete(tmp_path, monkeypatch, capsys):
    for i in range(700):
        (tmp_path / f"a{i:04}.txt").write_text("rien\n", encoding="utf-8")
    (tmp_path / "z-comptes.txt").write_text("password: Trouve456!\n", encoding="utf-8")
    docsecrets.cmd_secrets(argparse.Namespace(folder=str(tmp_path)))
    out = capsys.readouterr().out
    assert "Trouve456!" in out and "premiers fichiers" not in out
    monkeypatch.setattr(docsecrets, "MAX_FILES", 600)
    docsecrets.cmd_secrets(argparse.Namespace(folder=str(tmp_path)))
    out = capsys.readouterr().out
    assert "Trouve456!" not in out and "600 premiers fichiers" in out
