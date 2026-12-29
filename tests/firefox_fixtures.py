"""
Construit des profils Firefox/NSS synthétiques pour les tests : chiffre avec les mêmes
fonctions que `nsscrypt` déchiffre (aller-retour), sans jamais avoir besoin d'un vrai Firefox
ni d'un vrai profil. Pas un test en soi : importé par les fichiers test_*.py.
"""
from __future__ import annotations

import base64
import json
import os
import sqlite3
import warnings
from hashlib import pbkdf2_hmac, sha1
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from chocoscan import nsscrypt

GLOBAL_SALT = b"sel-global-de-test-1234"
ENTRY_SALT_CHECK = b"sel-entree-check"
ENTRY_SALT_KEY = b"sel-entree-clef-"
OID_DES_EDE3_CBC = bytes.fromhex("2a864886f70d0307")   # des-ede3-cbc : algo des entrées logins.json en 3DES


# ── DER minimal, juste assez pour écrire les structures NSS ──────────────────────────────────

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def der_seq(*parts: bytes) -> bytes:
    return der(0x30, b"".join(parts))


def der_oid(raw: bytes) -> bytes:
    return der(0x06, raw)


def der_octets(content: bytes) -> bytes:
    return der(0x04, content)


def der_null() -> bytes:
    return der(0x05, b"")


def der_int(value: int) -> bytes:
    content = value.to_bytes(max((value.bit_length() + 7) // 8, 1), "big")
    if content[0] & 0x80:                 # DER : un entier positif ne commence jamais par un bit à 1
        content = b"\x00" + content
    return der(0x02, content)


def pkcs7_pad(data: bytes, block_bytes: int) -> bytes:
    padder = padding.PKCS7(block_bytes * 8).padder()
    return padder.update(data) + padder.finalize()


# ── Blocs PBE (password-check, clé maîtresse) ────────────────────────────────────────────────

def pbe_3des_blob(password: bytes, entry_salt: bytes, plaintext: bytes) -> bytes:
    """SEQUENCE { SEQUENCE { OID 3DES ; SEQUENCE{sel; 01} } ; OCTETSTRING chiffré }."""
    ciphertext = nsscrypt._encrypt_3des(GLOBAL_SALT, password, entry_salt, plaintext)
    algo = der_seq(der_oid(nsscrypt.OID_PBE_SHA1_3DES), der_seq(der_octets(entry_salt), der_int(1)))
    return der_seq(algo, der_octets(ciphertext))


def pbe_aes_blob(password: bytes, entry_salt: bytes, iterations: int, key_len: int, plaintext: bytes) -> bytes:
    """Même structure, pour PBES2/PBKDF2-SHA256/AES-256-CBC (Firefox >= 75)."""
    k = sha1(GLOBAL_SALT + password).digest()
    key = pbkdf2_hmac("sha256", k, entry_salt, iterations, dklen=key_len)
    iv14 = os.urandom(14)
    enc = Cipher(algorithms.AES(key), modes.CBC(b"\x04\x0e" + iv14)).encryptor()
    ciphertext = enc.update(plaintext) + enc.finalize()
    pbkdf2_params = der_seq(der_octets(entry_salt), der_int(iterations), der_int(key_len))
    kdf = der_seq(der_oid(nsscrypt.OID_PBKDF2), pbkdf2_params)
    enc_scheme = der_seq(der_oid(nsscrypt.OID_AES256_CBC), der_octets(iv14))
    algo = der_seq(der_oid(nsscrypt.OID_PBES2), der_seq(kdf, enc_scheme))
    return der_seq(algo, der_octets(ciphertext))


def login_field(master_key: bytes, value: bytes) -> str:
    """`encryptedUsername` / `encryptedPassword` d'une entrée logins.json : DER + base64."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")   # 3DES : dépréciée par `cryptography`, juste utilisée ici pour le test
        if len(master_key) == 24:
            iv, block, cipher_algo, oid = os.urandom(8), 8, algorithms.TripleDES(master_key), OID_DES_EDE3_CBC
        else:
            iv, block, cipher_algo, oid = os.urandom(16), 16, algorithms.AES(master_key), nsscrypt.OID_AES256_CBC
    enc = Cipher(cipher_algo, modes.CBC(iv)).encryptor()
    ciphertext = enc.update(pkcs7_pad(value, block)) + enc.finalize()
    blob = der_seq(der_octets(nsscrypt.CKA_ID), der_seq(der_oid(oid), der_octets(iv)), der_octets(ciphertext))
    return base64.b64encode(blob).decode()


# ── key4.db (SQLite) ──────────────────────────────────────────────────────────────────────────

def build_key4_db(path: Path, password: str = "", algo: str = "3des") -> bytes:
    """Crée un key4.db synthétique ; renvoie la clé maîtresse en clair (pour chiffrer logins.json)."""
    pw = password.encode()
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE metaData (id TEXT PRIMARY KEY, item1 BLOB, item2 BLOB)")
        conn.execute("CREATE TABLE nssPrivate (a11 BLOB, a102 BLOB)")
        if algo == "3des":
            item2 = pbe_3des_blob(pw, ENTRY_SALT_CHECK, nsscrypt.CHECK_PLAINTEXT)
            master_key = os.urandom(24)
            a11 = pbe_3des_blob(pw, ENTRY_SALT_KEY, pkcs7_pad(master_key, 8))
        else:
            item2 = pbe_aes_blob(pw, ENTRY_SALT_CHECK, 10, 32, nsscrypt.CHECK_PLAINTEXT)
            master_key = os.urandom(32)
            a11 = pbe_aes_blob(pw, ENTRY_SALT_KEY, 10, 32, pkcs7_pad(master_key, 16))
        conn.execute("INSERT INTO metaData (id, item1, item2) VALUES ('password', ?, ?)", (GLOBAL_SALT, item2))
        conn.execute("INSERT INTO nssPrivate (a11, a102) VALUES (?, ?)", (a11, nsscrypt.CKA_ID))
        conn.commit()
    finally:
        conn.close()
    return master_key


def build_logins_json(path: Path, master_key: bytes, entries: list[tuple[str, str, str]], enc_type: int = 1) -> None:
    """`entries` = [(hostname, utilisateur, mot de passe), ...]."""
    logins = []
    for i, (host, user, pwd) in enumerate(entries):
        if enc_type == 0:
            enc_user = base64.b64encode(user.encode()).decode()
            enc_pass = base64.b64encode(pwd.encode()).decode()
        else:
            enc_user = login_field(master_key, user.encode())
            enc_pass = login_field(master_key, pwd.encode())
        logins.append({"id": i + 1, "hostname": host, "httpRealm": None, "formSubmitURL": host,
                       "usernameField": "", "passwordField": "", "encryptedUsername": enc_user,
                       "encryptedPassword": enc_pass, "guid": f"{{{i}}}", "encType": enc_type,
                       "timeCreated": 0, "timeLastUsed": 0, "timePasswordChanged": 0, "timesUsed": 1})
    path.write_text(json.dumps({"logins": logins, "nextId": len(entries) + 1,
                                "potentiallyVulnerablePasswords": [],
                                "dismissedBreachAlertsByLoginGUID": {}, "version": 1}), encoding="utf-8")


# ── key3.db (Berkeley DB 1.85 "hash") + signons.sqlite (vieux profils) ───────────────────────

def _bsddb_file(records: dict[bytes, bytes]) -> bytes:
    """Le minimum d'une base Berkeley DB 1.85 (hash), tout sur une seule page : juste assez pour
    que `nsscrypt._read_legacy_db` la relise."""
    items = list(records.items())
    nkeys = len(items)
    pagesize = 1 << 16
    header = bytearray(4 * 15)
    header[0:4] = nsscrypt.BSD_HASH_MAGIC.to_bytes(4, "big")
    header[4:8] = (2).to_bytes(4, "big")
    header[12:16] = pagesize.to_bytes(4, "big")
    header[0x38:0x3C] = nkeys.to_bytes(4, "big")

    page = bytearray(pagesize)
    cursor = pagesize
    offsets: list[tuple[int, int]] = []
    for key, value in items:
        # Rempli depuis la fin de la page, comme BSD DB : la VALEUR se retrouve à l'offset le
        # plus bas de la paire, la CLÉ au plus haut (lue en ordre croissant : valeur puis clé —
        # c'est ce que `nsscrypt._read_legacy_db` attend, `db[cle] = valeur`).
        cursor -= len(key)
        key_off = cursor
        page[cursor:cursor + len(key)] = key
        cursor -= len(value)
        val_off = cursor
        page[cursor:cursor + len(value)] = value
        offsets.append((key_off, val_off))

    table = bytearray((nkeys + 1) * 4 + 2)
    i = 0
    for idx, (key_off, val_off) in enumerate(offsets):
        next_val = offsets[idx + 1][1] if idx + 1 < len(offsets) else val_off   # égal au dernier -> arrêt
        table[2 + i:4 + i] = key_off.to_bytes(2, "little")
        table[4 + i:6 + i] = val_off.to_bytes(2, "little")
        table[8 + i:10 + i] = next_val.to_bytes(2, "little")
        i += 4
    page[:len(table)] = table

    return bytes(header).ljust(pagesize, b"\x00") + bytes(page)   # page 0 = en-tête, page 1 = nos données


def build_key3_db(path: Path, password: str = "", master_key: bytes | None = None) -> bytes:
    """key3.db synthétique (toujours 3DES : PBES2/AES n'existe que depuis key4.db)."""
    pw = password.encode()
    encrypted_check = nsscrypt._encrypt_3des(GLOBAL_SALT, pw, ENTRY_SALT_CHECK, nsscrypt.CHECK_PLAINTEXT)
    # byte[0] et byte[2] : ignorés par `_legacy_check_blob` (même en-tête à 3 octets que l'entrée
    # CKA_ID ci-dessous) ; byte[1] = longueur du sel ; le sel commence à l'offset 3.
    pwd_check_record = bytes([0, len(ENTRY_SALT_CHECK), 0]) + ENTRY_SALT_CHECK + encrypted_check

    master_key = master_key or os.urandom(24)
    n = int.from_bytes(master_key, "big")
    # SEQUENCE(9 INTEGER, forme RSA) : seul l'index 3 ("privateExponent") est réel, le reste est factice.
    pr_key_seq = der_seq(*(der_int(0) for _ in range(3)), der_int(n), *(der_int(0) for _ in range(5)))
    priv_key_plain = der_seq(der_int(0), der_seq(der_oid(nsscrypt.OID_PKCS1), der_null()), der_octets(pr_key_seq))
    priv_data = nsscrypt._encrypt_3des(GLOBAL_SALT, pw, ENTRY_SALT_KEY, pkcs7_pad(priv_key_plain, 8))
    wrapped = der_seq(der_seq(der_oid(nsscrypt.OID_PBE_SHA1_3DES), der_seq(der_octets(ENTRY_SALT_KEY), der_int(1))),
                      der_octets(priv_data))
    cka_entry = bytes([0, 0, 0]) + wrapped          # sel vide, nom vide : le corps commence à l'offset 3

    path.write_bytes(_bsddb_file({
        b"password-check": pwd_check_record,
        b"global-salt": GLOBAL_SALT,
        nsscrypt.CKA_ID: cka_entry,
    }))
    return master_key


def build_signons_sqlite(path: Path, master_key: bytes, entries: list[tuple[str, str, str]],
                         enc_type: int = 1) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE moz_logins (id INTEGER PRIMARY KEY, hostname TEXT, httpRealm TEXT, "
                    "formSubmitURL TEXT, usernameField TEXT, passwordField TEXT, encryptedUsername TEXT, "
                    "encryptedPassword TEXT, guid TEXT, encType INTEGER, timeCreated INTEGER, "
                    "timeLastUsed INTEGER, timePasswordChanged INTEGER, timesUsed INTEGER)")
        for host, user, pwd in entries:
            if enc_type == 0:
                enc_user = base64.b64encode(user.encode()).decode()
                enc_pass = base64.b64encode(pwd.encode()).decode()
            else:
                enc_user = login_field(master_key, user.encode())
                enc_pass = login_field(master_key, pwd.encode())
            conn.execute("INSERT INTO moz_logins (hostname, encryptedUsername, encryptedPassword, encType) "
                        "VALUES (?, ?, ?, ?)", (host, enc_user, enc_pass, enc_type))
        conn.commit()
    finally:
        conn.close()
