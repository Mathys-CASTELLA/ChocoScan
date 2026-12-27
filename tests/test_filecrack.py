"""Extensions de crack-file : documents Office/PDF protégés, volumes LUKS, et le
type forcé (--kind) nécessaire pour VeraCrypt (indétectable par nature)."""
import sys

import pytest

from chocoscan import cracktools, filecrack


def test_detect_kind_office_cfb(tmp_path):
    doc = tmp_path / "rapport.docx"
    doc.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 56)
    assert filecrack.detect_kind(doc) == "office"


def test_detect_kind_pdf(tmp_path):
    pdf = tmp_path / "secret.pdf"
    pdf.write_bytes(b"%PDF-1.7\n" + b"\0" * 56)
    assert filecrack.detect_kind(pdf) == "pdf"


def test_detect_kind_luks(tmp_path):
    for magic in (b"LUKS\xba\xbe\x00\x01", b"LUKS\xba\xbe\x00\x02"):      # LUKS1 et LUKS2 : même signature
        vol = tmp_path / "disk.img"
        vol.write_bytes(magic + b"\0" * 56)
        assert filecrack.detect_kind(vol) == "luks"


def test_detect_kind_veracrypt_is_not_autodetected(tmp_path):
    """Un volume VeraCrypt ressemble à des données aléatoires : aucune signature à reconnaître."""
    vol = tmp_path / "volume.hc"
    vol.write_bytes(bytes(range(64)))
    assert filecrack.detect_kind(vol) is None
    assert "veracrypt" in filecrack.KINDS                 # reste utilisable via --kind


@pytest.mark.parametrize("kind,names", [
    ("office", ("office2john", "office2john.py")),
    ("pdf", ("pdf2john", "pdf2john.pl", "pdf2john.py")),
    ("luks", ("luks2john",)),
    ("veracrypt", ("veracrypt2john", "VeraCrypt2John.py", "veracrypt2john.py")),
])
def test_converter_names(kind, names):
    assert filecrack.converter_names(kind) == names
    assert filecrack.label(kind)


def test_cmd_crack_file_forces_kind(tmp_path, monkeypatch, capsys):
    vol = tmp_path / "volume.hc"
    vol.write_bytes(bytes(range(64)))                     # ne serait pas auto-détecté
    monkeypatch.setattr(filecrack, "find_converter", lambda kind, path_env=None: None)

    args = type("A", (), {"file": str(vol), "kind": "veracrypt", "wordlist": "wl.txt", "rules": ""})()
    with pytest.raises(SystemExit, match="veracrypt2john"):
        cracktools.cmd_crack_file(args)
    assert "type forcé" in capsys.readouterr().out


def test_cmd_crack_file_unknown_forced_kind_exits(tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(b"\0" * 16)
    args = type("A", (), {"file": str(f), "kind": "ransomware-du-dimanche", "wordlist": "wl.txt", "rules": ""})()
    with pytest.raises(SystemExit, match="Type inconnu"):
        cracktools.cmd_crack_file(args)


def test_cmd_crack_file_without_kind_still_autodetects(tmp_path, monkeypatch):
    """`--kind` vide (comportement par défaut) : la détection par contenu marche comme avant."""
    pdf = tmp_path / "x.pdf"
    pdf.write_bytes(b"%PDF-1.4\n" + b"\0" * 16)
    monkeypatch.setattr(filecrack, "find_converter", lambda kind, path_env=None: None)
    args = type("A", (), {"file": str(pdf), "kind": "", "wordlist": "wl.txt", "rules": ""})()
    with pytest.raises(SystemExit, match="pdf2john"):
        cracktools.cmd_crack_file(args)
