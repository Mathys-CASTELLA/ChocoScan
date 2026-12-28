"""Construit une base KDBX4 de bout en bout (sans KeePass), pour essayer beaucoup de contenus.
Elle réemploie kdbx.py : seules les vraies bases de fixtures/keepass.json prouvent le format."""
from __future__ import annotations

import gzip
import hashlib
import hmac as hmac_mod
import os
import struct
import xml.etree.ElementTree as ET
from base64 import b64encode
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from chocoscan import kdbx


def _tlv(ftype: int, data: bytes) -> bytes:
    return struct.pack("<BI", ftype, len(data)) + data


def _variant_dict(entries: list[tuple[str, int, bytes]]) -> bytes:
    out = bytearray(struct.pack("<H", 0x0100))
    for key, vtype, raw in entries:
        kb = key.encode("utf-8")
        out += struct.pack("<Bi", vtype, len(kb)) + kb
        out += struct.pack("<i", len(raw)) + raw
    out += bytes([0])
    return bytes(out)


def _pkcs7(data: bytes, block: int = 16) -> bytes:
    n = block - len(data) % block
    return data + bytes([n]) * n


def build_kdbx4(path: Path, password: str, entries: list[dict], *, kdf: str = "argon2id",
                cipher: str = "aes256", compress: bool = True, rounds: int = 3) -> None:
    """`entries`: [{"title", "user", "password", "url"}, ...] — Password toujours protégé."""
    master_seed = os.urandom(32)
    iv = os.urandom(16) if cipher == "aes256" else os.urandom(12)
    cipher_id = kdbx.CIPHER_AES256 if cipher == "aes256" else kdbx.CIPHER_CHACHA20

    if kdf == "argon2id" or kdf == "argon2d":
        salt = os.urandom(32)
        kdf_params = _variant_dict([
            ("$UUID", 0x42, kdbx.KDF_ARGON2ID if kdf == "argon2id" else kdbx.KDF_ARGON2D),
            ("S", 0x42, salt), ("P", 0x04, struct.pack("<I", 1)),
            ("M", 0x05, struct.pack("<Q", 8 * 1024)), ("I", 0x05, struct.pack("<Q", 2)),
            ("V", 0x04, struct.pack("<I", 0x13)),
        ])
    else:
        seed = os.urandom(32)
        kdf_params = _variant_dict([
            ("$UUID", 0x42, kdbx.KDF_AESKDF), ("S", 0x42, seed), ("R", 0x05, struct.pack("<Q", rounds)),
        ])

    header_body = (
        _tlv(2, cipher_id) + _tlv(3, struct.pack("<I", 1 if compress else 0))
        + _tlv(4, master_seed) + _tlv(7, iv) + _tlv(11, kdf_params) + _tlv(0, b"\r\n")
    )
    raw_header = struct.pack("<IIHH", kdbx.SIG1, kdbx.SIG2, 1, 4) + header_body

    fake_header = kdbx._Header(cipher_id=cipher_id, compressed=compress, master_seed=master_seed,
                                iv=iv, kdf_params=kdbx._read_variant_dict(kdf_params), raw=raw_header)
    master_key, hmac_base = kdbx._derive(password, fake_header)

    # ── Corps : en-tête interne (ChaCha20) + XML avec les Password protégés ────
    stream_key = os.urandom(64)
    h = hashlib.sha512(stream_key).digest()
    inner_key, inner_nonce = h[:32], h[32:44]
    inner_cipher = Cipher(algorithms.ChaCha20(inner_key, b"\x00\x00\x00\x00" + inner_nonce), mode=None)
    inner_enc = inner_cipher.encryptor()

    root = ET.Element("KeePassFile")
    groot = ET.SubElement(ET.SubElement(root, "Root"), "Group")
    for e in entries:
        entry = ET.SubElement(groot, "Entry")
        for key, val, protected in (("Title", e.get("title", ""), False), ("UserName", e.get("user", ""), False),
                                     ("Password", e.get("password", ""), True), ("URL", e.get("url", ""), False)):
            s = ET.SubElement(entry, "String")
            ET.SubElement(s, "Key").text = key
            v = ET.SubElement(s, "Value")
            if protected:
                v.set("Protected", "True")
                v.text = b64encode(inner_enc.update(val.encode("utf-8"))).decode("ascii")
            else:
                v.text = val
    xml_bytes = b'<?xml version="1.0" encoding="utf-8"?>' + ET.tostring(root)

    inner_header = (_tlv(1, struct.pack("<I", kdbx.STREAM_CHACHA20)) + _tlv(2, stream_key)
                    + _tlv(0, b"\r\n"))
    payload = inner_header + xml_bytes
    if compress:
        payload = gzip.compress(payload)

    if cipher == "aes256":
        body_cipher = Cipher(algorithms.AES(master_key), modes.CBC(iv))
        enc = body_cipher.encryptor()
        ciphertext = enc.update(_pkcs7(payload)) + enc.finalize()
    else:
        body_cipher = Cipher(algorithms.ChaCha20(master_key, b"\x00\x00\x00\x00" + iv), mode=None)
        ciphertext = body_cipher.encryptor().update(payload)

    # ── Blocs HMAC (un seul bloc + le bloc terminateur de taille 0) ────────────
    def hmac_block(index: int, data: bytes) -> bytes:
        key = kdbx._hmac_block_key(hmac_base, index)
        msg = struct.pack("<Q", index) + struct.pack("<I", len(data)) + data
        tag = hmac_mod.new(key, msg, hashlib.sha256).digest()
        return tag + struct.pack("<I", len(data)) + data

    blocks = hmac_block(0, ciphertext) + hmac_block(1, b"")

    header_hmac_key = kdbx._hmac_block_key(hmac_base, 0xFFFFFFFFFFFFFFFF)
    header_hmac = hmac_mod.new(header_hmac_key, raw_header, hashlib.sha256).digest()

    path.write_bytes(raw_header + hashlib.sha256(raw_header).digest() + header_hmac + blocks)
