"""Ouverture d'une base KeePass (.kdbx) une fois le mot de passe maître connu."""

from __future__ import annotations

import hashlib
import json
import struct
import time
from base64 import b64decode
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from chocoscan import kdbx
from kdbx_fixtures import build_kdbx4

ENTRIES = [
    {"title": "HTB box", "user": "admin", "password": "S3cr3t!", "url": "http://10.10.10.1"},
    {"title": "Root-me", "user": "bob", "password": "An0therP@ss", "url": ""},
]


REAL = json.loads((Path(__file__).parent / "fixtures" / "keepass.json").read_text(encoding="utf-8"))
REAL_ENTRIES = [
    {"title": "SSH", "user": "bob", "password": "p@ss&<x>\"'", "url": ""},
    {"title": "Portail", "user": "admin", "password": "Neuf2025!", "url": "http://portail.htb"},
    {"title": "Portail (ancien)", "user": "admin", "password": "Été2024!", "url": "http://portail.htb"},
    {"title": "Vide", "user": "", "password": "", "url": ""},
]


@pytest.mark.parametrize("name", REAL["bases"])
def test_real_database(tmp_path, name):
    """Des bases écrites par KeePassXC et pykeepass, pas par nos propres tests."""
    p = tmp_path / "vraie.kdbx"
    p.write_bytes(b64decode(REAL["bases"][name]))
    assert kdbx.open_database(p, REAL["password"]) == REAL_ENTRIES
    for wrong in ("", "Azerty123e"):
        with pytest.raises(kdbx.WrongPassword):
            kdbx.open_database(p, wrong)


@pytest.mark.parametrize("name", REAL["bases"])
def test_damaged_database(tmp_path, name):
    """Une base coupée ou à l'en-tête abîmé est refusée avec un message, ou bien lue juste : jamais
    d'autre erreur, de faux mot de passe ni de calcul sans fin."""
    raw = b64decode(REAL["bases"][name])
    p = tmp_path / "abimee.kdbx"
    for damaged in [raw[:n] for n in (0, 11, 13, 100, 250, len(raw) // 2)] + [
            raw[:i] + b"\xff" * 8 + raw[i + 8:] for i in range(12, 300, 29)]:
        p.write_bytes(damaged)
        try:
            opened = kdbx.open_database(p, REAL["password"])
        except (kdbx.UnsupportedDatabase, kdbx.WrongPassword):
            continue
        assert opened == REAL_ENTRIES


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


def test_other_versions_are_rejected(tmp_path):
    p = tmp_path / "old.kdbx"
    build_kdbx4(p, "pw", ENTRIES)
    data = bytearray(p.read_bytes())
    struct.pack_into("<HH", data, 8, 1, 5)     # force le numéro de version majeure à 5
    p.write_bytes(bytes(data))
    with pytest.raises(kdbx.UnsupportedDatabase, match="KDBX5"):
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


def test_aes_kdf_is_the_plain_loop_only_faster():
    seed, composite = bytes(range(32)), hashlib.sha256(b"x").digest()
    step, data = Cipher(algorithms.AES(seed), modes.ECB()).encryptor(), composite
    for done in range(1, 9001):
        data = step.update(data)
        if done in (1, 2, 4095, 4096, 4097, 9000):      # autour de la taille d'un bloc de calcul
            assert kdbx._aes_kdf(seed, done, composite) == hashlib.sha256(data).digest()
    started = time.perf_counter()
    kdbx._aes_kdf(seed, 40_000_000, composite)          # une base réglée sur « 1 seconde » dans KeePass
    assert time.perf_counter() - started < 3


def test_unknown_kdf_uuid_is_rejected():
    header = kdbx._Header(cipher_id=kdbx.CIPHER_AES256, compressed=False, master_seed=b"S" * 32,
                           iv=b"I" * 16, kdf_params={"$UUID": b"\x00" * 16}, raw=b"")
    with pytest.raises(kdbx.UnsupportedDatabase, match="KDF"):
        kdbx._derive("pw", header)


def test_unknown_inner_stream_is_rejected():
    with pytest.raises(kdbx.UnsupportedDatabase, match="Flux interne"):
        kdbx._inner_stream(1, b"A" * 32)          # ArcFour, abandonné depuis longtemps


def test_salsa20_long_stream():
    """Plusieurs blocs de 64 octets : suite calculée avec pycryptodome."""
    stream = kdbx._salsa20(bytes(range(32)), bytes(range(8)))
    data = bytes(next(stream) for _ in range(200))
    assert hashlib.sha256(data).hexdigest() == "11786aa6ec3ff8985f3dd9f15bd9e19401270e1a0f32a046fac177a1a213c546"


def test_variant_dict_rejects_bad_version():
    with pytest.raises(kdbx.UnsupportedDatabase):
        kdbx._read_variant_dict(struct.pack("<H", 0x0200))
