"""Déchiffrement hors ligne des mots de passe Chrome/Chromium/Edge/Brave (cas Linux sans
trousseau de bureau, clé fixe "peanuts" — voir chocoscan/chromedecrypt.py)."""

from __future__ import annotations

import pytest

from chocoscan import chromedecrypt as cd
from chrome_fixtures import build_login_data, encrypt_v10


def test_classify_login_data(tmp_path):
    p = tmp_path / "Login Data"
    build_login_data(p, [("https://a.htb", "bob", encrypt_v10(b"s3cret"))])
    assert cd.classify(p) == "chrome_login_data"


def test_classify_renamed_duplicate_still_recognized(tmp_path):
    p = tmp_path / "Login Data.bak"
    build_login_data(p, [])
    assert cd.classify(p) == "chrome_login_data"


def test_classify_unrelated_sqlite_file(tmp_path):
    import sqlite3
    p = tmp_path / "other.sqlite"
    conn = sqlite3.connect(str(p))
    conn.execute("CREATE TABLE autre (x TEXT)")
    conn.commit()
    conn.close()
    assert cd.classify(p) is None


def test_classify_non_sqlite_file(tmp_path):
    p = tmp_path / "notes.txt"
    p.write_text("rien à voir")
    assert cd.classify(p) is None


def test_classify_missing_file(tmp_path):
    assert cd.classify(tmp_path / "absent") is None


def test_decrypt_profile_round_trip(tmp_path):
    p = tmp_path / "Login Data"
    build_login_data(p, [
        ("http://10.10.10.5/login", "admin", encrypt_v10(b"P@ssw0rd!")),
        ("https://internal.htb/", "bob", encrypt_v10("hunter2éà".encode("utf-8"))),
    ])
    assert cd.decrypt_profile(p) == [
        {"url": "http://10.10.10.5/login", "user": "admin", "password": "P@ssw0rd!"},
        {"url": "https://internal.htb/", "user": "bob", "password": "hunter2éà"},
    ]


def test_decrypt_profile_empty_password_value(tmp_path):
    p = tmp_path / "Login Data"
    build_login_data(p, [("https://a.htb", "nopass", b"")])
    assert cd.decrypt_profile(p) == [{"url": "https://a.htb", "user": "nopass", "password": ""}]


def test_decrypt_value_rejects_v11_keyring():
    with pytest.raises(cd.UnsupportedSecret, match="trousseau"):
        cd.decrypt_value(b"v11" + b"X" * 32)


def test_decrypt_value_rejects_v20_windows():
    with pytest.raises(cd.UnsupportedSecret, match="Windows"):
        cd.decrypt_value(b"v20" + b"X" * 32)


def test_decrypt_value_rejects_unknown_prefix():
    with pytest.raises(cd.UnsupportedSecret):
        cd.decrypt_value(b"???" + b"X" * 32)


def test_decrypt_value_rejects_wrong_key_bad_padding():
    """Un vrai v10 mais chiffré avec une autre clé (ex. macOS Keychain) : le dépaddage échoue."""
    with pytest.raises(cd.UnsupportedSecret):
        cd.decrypt_value(b"v10" + b"\x00" * 32)


def test_decrypt_profile_mixed_rows_do_not_block_each_other(tmp_path):
    p = tmp_path / "Login Data"
    build_login_data(p, [
        ("https://ok.htb", "good", encrypt_v10(b"ca-marche")),
        ("https://win.htb", "winuser", b"v20" + b"X" * 32),
    ])
    out = cd.decrypt_profile(p)
    assert out[0] == {"url": "https://ok.htb", "user": "good", "password": "ca-marche"}
    assert out[1]["url"] == "https://win.htb" and "error" in out[1]


def test_decrypt_profile_rejects_non_login_data_file(tmp_path):
    p = tmp_path / "notes.txt"
    p.write_text("rien à voir")
    with pytest.raises(cd.UnrecognizedFile):
        cd.decrypt_profile(p)
