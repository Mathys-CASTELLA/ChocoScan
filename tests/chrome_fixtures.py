"""Construit un faux fichier « Login Data » Chrome/Chromium, pour valider chromedecrypt.py par
aller-retour : même approche que firefox_fixtures.py et kdbx_fixtures.py."""
from __future__ import annotations

import sqlite3
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from chocoscan import chromedecrypt as cd


def encrypt_v10(plaintext: bytes) -> bytes:
    """Chiffre comme le ferait un Chrome Linux sans trousseau (clé fixe "peanuts")."""
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(cd._derive_key()), modes.CBC(cd._IV)).encryptor()
    return b"v10" + enc.update(padded) + enc.finalize()


def build_login_data(path: Path, rows: list[tuple[str, str, bytes]]) -> None:
    """`rows`: `[(origin_url, username_value, password_value_blob), ...]` — passer le résultat de
    `encrypt_v10(...)`, ou n'importe quel blob brut pour simuler un schéma hors sujet (v11/v20)."""
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB)")
        conn.execute("CREATE TABLE meta (key TEXT, value TEXT)")
        conn.executemany("INSERT INTO logins VALUES (?,?,?)", rows)
        conn.commit()
    finally:
        conn.close()
