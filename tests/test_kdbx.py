"""Ouverture d'une base KeePass (.kdbx, KDBX4) une fois le mot de passe maître connu."""

from __future__ import annotations

import struct

import pytest

from chocoscan import kdbx
from kdbx_fixtures import build_kdbx4

ENTRIES = [
    {"title": "HTB box", "user": "admin", "password": "S3cr3t!", "url": "http://10.10.10.1"},
    {"title": "Root-me", "user": "bob", "password": "An0therP@ss", "url": ""},
]


def test_is_kdbx(tmp_path):
    p = tmp_path / "vault.kdbx"
    build_kdbx4(p, "pw", ENTRIES)
    assert kdbx.is_kdbx(p)
    other = tmp_path / "notes.txt"
    other.write_text("rien à voir")
    assert not kdbx.is_kdbx(other)


@pytest.mark.parametrize("kdf", ["argon2id", "argon2d", "aeskdf"])
@pytest.mark.parametrize("cipher", ["aes256", "chacha20"])
@pytest.mark.parametrize("compress", [True, False])
def test_open_database_round_trip(tmp_path, kdf, cipher, compress):
    p = tmp_path / "vault.kdbx"
    build_kdbx4(p, "monmotdepasse", ENTRIES, kdf=kdf, cipher=cipher, compress=compress, rounds=3)
    assert kdbx.open_database(p, "monmotdepasse") == ENTRIES


def test_wrong_password_raises(tmp_path):
    p = tmp_path / "vault.kdbx"
    build_kdbx4(p, "bonmotdepasse", ENTRIES)
    with pytest.raises(kdbx.WrongPassword):
        kdbx.open_database(p, "mauvais")


def test_empty_database(tmp_path):
    p = tmp_path / "vault.kdbx"
    build_kdbx4(p, "pw", [])
    assert kdbx.open_database(p, "pw") == []


def test_many_entries(tmp_path):
    entries = [{"title": f"site{i}", "user": f"user{i}", "password": f"pass{i}", "url": ""}
               for i in range(20)]
    p = tmp_path / "vault.kdbx"
    build_kdbx4(p, "pw", entries)
    assert kdbx.open_database(p, "pw") == entries


def test_special_characters_round_trip(tmp_path):
    entries = [{"title": "Unicode", "user": "ééé", "password": "Molé1990!é€ö中文", "url": "ftp://x"}]
    p = tmp_path / "vault.kdbx"
    build_kdbx4(p, "pw", entries)
    assert kdbx.open_database(p, "pw") == entries


def test_kdbx3_header_is_rejected(tmp_path):
    p = tmp_path / "old.kdbx"
    build_kdbx4(p, "pw", ENTRIES)
    data = bytearray(p.read_bytes())
    struct.pack_into("<HH", data, 8, 1, 3)     # force le numéro de version majeure à 3
    p.write_bytes(bytes(data))
    with pytest.raises(kdbx.UnsupportedDatabase, match="KDBX3"):
        kdbx.open_database(p, "pw")


def test_bad_signature_is_rejected(tmp_path):
    p = tmp_path / "notkdbx.kdbx"
    p.write_bytes(b"\x00" * 64)
    with pytest.raises(kdbx.UnsupportedDatabase):
        kdbx.open_database(p, "pw")


def test_truncated_file_is_rejected(tmp_path):
    p = tmp_path / "vault.kdbx"
    build_kdbx4(p, "pw", ENTRIES)
    data = p.read_bytes()
    p.write_bytes(data[: len(data) // 2])
    with pytest.raises(kdbx.UnsupportedDatabase):
        kdbx.open_database(p, "pw")


def test_corrupted_body_raises_wrong_password(tmp_path):
    """Un octet modifié dans les blocs chiffrés doit casser le HMAC, pas planter autrement."""
    p = tmp_path / "vault.kdbx"
    build_kdbx4(p, "pw", ENTRIES)
    data = bytearray(p.read_bytes())
    data[-10] ^= 0xFF
    p.write_bytes(bytes(data))
    with pytest.raises(kdbx.WrongPassword):
        kdbx.open_database(p, "pw")


def test_unknown_kdf_uuid_is_rejected():
    header = kdbx._Header(cipher_id=kdbx.CIPHER_AES256, compressed=False, master_seed=b"S" * 32,
                           iv=b"I" * 16, kdf_params={"$UUID": b"\x00" * 16}, raw=b"")
    with pytest.raises(kdbx.UnsupportedDatabase, match="KDF"):
        kdbx._derive("pw", header)


def test_salsa20_inner_stream_is_rejected():
    inner_header = (
        struct.pack("<BI", 1, 4) + struct.pack("<I", kdbx.STREAM_SALSA20)
        + struct.pack("<BI", 2, 8) + b"A" * 8
        + struct.pack("<BI", 0, 2) + b"\r\n"
    )
    with pytest.raises(kdbx.UnsupportedDatabase, match="Salsa20"):
        kdbx._parse_inner_header(inner_header)


def test_variant_dict_rejects_bad_version():
    with pytest.raises(kdbx.UnsupportedDatabase):
        kdbx._read_variant_dict(struct.pack("<H", 0x0200))
