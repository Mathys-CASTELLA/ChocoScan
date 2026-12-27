"""
Ouvre une base KeePass (.kdbx, format KDBX4) déjà cassée ou dont le mot de passe est connu, et
liste les identifiants dedans : titre, utilisateur, mot de passe, URL.

`crack-file` (filecrack.py/cracktools.py) trouve déjà le mot de passe maître avec
keepass2john + john : ce module fait l'étape suivante, qu'aucun outil intégré ne faisait —
ouvrir la base avec ce mot de passe et en sortir les identifiants, sans réinstaller KeePass.

Portée volontaire (voir Hors sujet dans le design doc) :
- KDBX4 seulement (format par défaut depuis KeePass 2.35+, Argon2 ou AES-KDF). KDBX3.1
  (l'ancien format, Salsa20 pour le flux interne) n'est pas géré : convertis la base en KDBX4
  avec KeePass/KeePassXC d'abord (Base de données > Changer le mot de passe principal, ou
  Fichier > Enregistrer sous en choisissant KDBX 4).
- Mot de passe maître seul (pas de fichier de clé, pas de compte Windows, pas de clé matérielle).
- Identifiants seulement (titre/utilisateur/mot de passe/URL) : les pièces jointes binaires ne
  sont pas extraites.

Format : spec officielle KeePass (keepass.info/help/kb/kdbx.html) et le format KDBX4 documenté
par la communauté (ex. dépôt GitHub keepassxreboot/keepassxc, lu pour comprendre le format,
jamais copié). Nouvelle dépendance : `argon2-cffi`, pour l'étape Argon2d/Argon2id de dérivation
de clé (ni `hashlib` ni `cryptography` ne la fournissent). Le reste (AES-KDF, AES-256-CBC,
ChaCha20, HMAC-SHA256, DER... pardon, TLV) est fait à la main, comme pour nsscrypt.py.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac as hmac_mod
import struct
import xml.etree.ElementTree as ET
from base64 import b64decode
from dataclasses import dataclass
from pathlib import Path

from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SIG1 = 0x9AA2D903
SIG2 = 0xB54BFB67
KDBX4_MAJOR = 4

CIPHER_AES256 = bytes.fromhex("31c1f2e6bf713450be5805216afc5aff")
CIPHER_CHACHA20 = bytes.fromhex("d6038a2b8b6f4cb5a524339a31dbb59a")
KDF_AESKDF = bytes.fromhex("c9d9f39a628a4460bf740d08c18a4fea")
KDF_ARGON2D = bytes.fromhex("ef636ddf8c29444b91f7a9a403e30a0c")
KDF_ARGON2ID = bytes.fromhex("9e298b1956db4773b23dfc3ec6f0a1e6")

MAX_FILE = 200 * 1024 * 1024    # une base KeePass tient largement là-dedans ; au-delà, pas la peine


class WrongPassword(ValueError):
    pass


class UnsupportedDatabase(ValueError):
    pass


def scan_loot(loot_dir: Path) -> list[str]:
    """Fichiers du butin reconnus comme une base KeePass (.kdbx, par leur CONTENU — un doublon
    renommé est reconnu pareil que l'original), chemins relatifs au butin."""
    if not loot_dir.is_dir():
        return []
    return [p.relative_to(loot_dir).as_posix() for p in sorted(loot_dir.rglob("*"))
            if p.is_file() and not p.is_symlink() and is_kdbx(p)]


def is_kdbx(path: Path) -> bool:
    try:
        head = path.read_bytes()[:8]
    except OSError:
        return False
    return len(head) == 8 and struct.unpack("<II", head) == (SIG1, SIG2)


# ── VariantDictionary (paramètres du KDF) ─────────────────────────────────────

def _read_variant_dict(data: bytes) -> dict[str, object]:
    if len(data) < 2 or struct.unpack("<H", data[:2])[0] >> 8 != 1:
        raise UnsupportedDatabase("KdfParameters : VariantDictionary non reconnu")
    out: dict[str, object] = {}
    pos = 2
    while True:
        if pos >= len(data):
            raise UnsupportedDatabase("VariantDictionary tronqué")
        vtype = data[pos]
        pos += 1
        if vtype == 0:
            return out
        if pos + 4 > len(data):
            raise UnsupportedDatabase("VariantDictionary tronqué")
        (klen,) = struct.unpack_from("<i", data, pos); pos += 4
        if klen < 0 or pos + klen > len(data):
            raise UnsupportedDatabase("VariantDictionary tronqué")
        key = data[pos:pos + klen].decode("utf-8", "replace"); pos += klen
        (vlen,) = struct.unpack_from("<i", data, pos); pos += 4
        if vlen < 0 or pos + vlen > len(data):
            raise UnsupportedDatabase("VariantDictionary tronqué")
        raw = data[pos:pos + vlen]; pos += vlen
        if vtype == 0x04:
            out[key] = struct.unpack("<I", raw)[0]
        elif vtype == 0x05:
            out[key] = struct.unpack("<Q", raw)[0]
        elif vtype == 0x08:
            out[key] = bool(raw[0]) if raw else False
        elif vtype == 0x0C:
            out[key] = struct.unpack("<i", raw)[0]
        elif vtype == 0x0D:
            out[key] = struct.unpack("<q", raw)[0]
        elif vtype == 0x18:
            out[key] = raw.decode("utf-8", "replace")
        elif vtype == 0x42:
            out[key] = raw
        else:
            raise UnsupportedDatabase(f"VariantDictionary : type inconnu 0x{vtype:02x}")


def _write_variant_dict(items: dict[str, tuple[int, bytes]]) -> bytes:
    """Mirroir d'écriture, utilisé par les fixtures de test (construit un KdfParameters valide)."""
    out = bytearray(struct.pack("<H", 0x0100))
    for key, (vtype, raw) in items.items():
        kb = key.encode("utf-8")
        out += struct.pack("<B i", vtype, len(kb)) + kb
        out += struct.pack("<i", len(raw)) + raw
    out += bytes([0])
    return bytes(out)


# ── En-tête externe (TLV, 4 octets de longueur en KDBX4) ──────────────────────

_FIELD_CIPHER_ID = 2
_FIELD_COMPRESSION = 3
_FIELD_MASTER_SEED = 4
_FIELD_IV = 7
_FIELD_KDF_PARAMS = 11


@dataclass
class _Header:
    cipher_id: bytes
    compressed: bool
    master_seed: bytes
    iv: bytes
    kdf_params: dict[str, object]
    raw: bytes             # les 12 octets de signature + tous les champs, HMAC d'en-tête inclus


def _parse_header(data: bytes) -> _Header:
    if len(data) < 12:
        raise UnsupportedDatabase("Fichier trop court")
    sig1, sig2, minor, major = struct.unpack_from("<IIHH", data, 0)
    if (sig1, sig2) != (SIG1, SIG2):
        raise UnsupportedDatabase("Signature KDBX absente")
    if major != KDBX4_MAJOR:
        raise UnsupportedDatabase(
            f"KDBX{major}.{minor} non géré (seul KDBX4 l'est) : réenregistre la base en KDBX4 "
            "avec KeePass/KeePassXC (Base de données > Changer le mot de passe principal, ou "
            "Enregistrer sous)")
    pos = 12
    fields: dict[int, bytes] = {}
    while True:
        if pos + 5 > len(data):
            raise UnsupportedDatabase("En-tête tronqué")
        ftype = data[pos]
        (flen,) = struct.unpack_from("<I", data, pos + 1)
        pos += 5
        if flen < 0 or pos + flen > len(data):
            raise UnsupportedDatabase("En-tête tronqué")
        fdata = data[pos:pos + flen]
        pos += flen
        if ftype == 0:                 # EndOfHeader
            break
        fields[ftype] = fdata
    for needed in (_FIELD_CIPHER_ID, _FIELD_MASTER_SEED, _FIELD_IV, _FIELD_KDF_PARAMS):
        if needed not in fields:
            raise UnsupportedDatabase(f"En-tête incomplet (champ {needed} manquant)")
    cipher_id = fields[_FIELD_CIPHER_ID]
    if cipher_id not in (CIPHER_AES256, CIPHER_CHACHA20):
        raise UnsupportedDatabase("Chiffrement du corps non reconnu (ni AES-256 ni ChaCha20)")
    compression = struct.unpack("<I", fields.get(_FIELD_COMPRESSION, b"\0\0\0\0"))[0]
    return _Header(cipher_id=cipher_id, compressed=bool(compression),
                   master_seed=fields[_FIELD_MASTER_SEED], iv=fields[_FIELD_IV],
                   kdf_params=_read_variant_dict(fields[_FIELD_KDF_PARAMS]), raw=data[:pos])


# ── Dérivation de la clé ───────────────────────────────────────────────────────

def _aes_kdf(seed: bytes, rounds: int, composite: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(seed), modes.ECB())
    enc = cipher.encryptor()
    data = composite
    for _ in range(rounds):
        data = enc.update(data)
    return hashlib.sha256(data).digest()


def _argon2_kdf(params: dict[str, object], composite: bytes) -> bytes:
    salt = params.get("S")
    if not isinstance(salt, (bytes, bytearray)):
        raise UnsupportedDatabase("Argon2 : sel manquant")
    argon_type = Argon2Type.ID if params["$UUID"] == KDF_ARGON2ID else Argon2Type.D
    return hash_secret_raw(
        secret=composite, salt=bytes(salt),
        time_cost=int(params.get("I", 2)), memory_cost=max(8, int(params.get("M", 65536)) // 1024),
        parallelism=int(params.get("P", 1)), hash_len=32, type=argon_type,
        version=int(params.get("V", 0x13)))


def _derive(password: str, header: _Header) -> tuple[bytes, bytes]:
    """`(master_key32, hmac_key_base64)` — lève `UnsupportedDatabase` si le KDF est inconnu."""
    composite = hashlib.sha256(password.encode("utf-8")).digest()
    kdf_uuid = header.kdf_params.get("$UUID")
    if kdf_uuid == KDF_AESKDF:
        seed = header.kdf_params.get("S")
        rounds = int(header.kdf_params.get("R", 0))
        if not isinstance(seed, (bytes, bytearray)) or rounds <= 0:
            raise UnsupportedDatabase("AES-KDF : paramètres manquants")
        derived = _aes_kdf(bytes(seed), rounds, composite)
    elif kdf_uuid in (KDF_ARGON2D, KDF_ARGON2ID):
        derived = _argon2_kdf(header.kdf_params, composite)
    else:
        raise UnsupportedDatabase("KDF non reconnu (ni AES-KDF, ni Argon2d/Argon2id)")
    master_key = hashlib.sha256(header.master_seed + derived).digest()
    hmac_base = hashlib.sha512(header.master_seed + derived + b"\x01").digest()
    return master_key, hmac_base


def _hmac_block_key(hmac_base: bytes, index: int) -> bytes:
    return hashlib.sha512(struct.pack("<Q", index) + hmac_base).digest()


# ── Blocs authentifiés (HMAC-SHA256) qui enveloppent le texte chiffré ──────────

def _read_hmac_blocks(data: bytes, hmac_base: bytes) -> bytes:
    out = bytearray()
    pos, index = 0, 0
    while True:
        if pos + 32 + 4 > len(data):
            raise UnsupportedDatabase("Blocs HMAC tronqués")
        block_hmac = data[pos:pos + 32]
        (size,) = struct.unpack_from("<I", data, pos + 32)
        pos += 36
        if pos + size > len(data):
            raise UnsupportedDatabase("Blocs HMAC tronqués")
        block_data = data[pos:pos + size]
        pos += size
        key = _hmac_block_key(hmac_base, index)
        msg = struct.pack("<Q", index) + struct.pack("<I", size) + block_data
        if not hmac_mod.compare_digest(hmac_mod.new(key, msg, hashlib.sha256).digest(), block_hmac):
            raise WrongPassword("mot de passe incorrect pour cette base KeePass")
        if size == 0:
            return bytes(out)
        out += block_data
        index += 1


def _decrypt_body(header: _Header, key: bytes, ciphertext: bytes) -> bytes:
    if header.cipher_id == CIPHER_AES256:
        cipher = Cipher(algorithms.AES(key), modes.CBC(header.iv))
        dec = cipher.decryptor()
        raw = dec.update(ciphertext) + dec.finalize()
        pad = raw[-1] if raw else 0
        return raw[:-pad] if 0 < pad <= 16 else raw
    # ChaCha20 : nonce RFC7539 = compteur initial (4 octets, 0) + les 12 octets de l'IV du header
    cipher = Cipher(algorithms.ChaCha20(key, b"\x00\x00\x00\x00" + header.iv), mode=None)
    dec = cipher.decryptor()
    return dec.update(ciphertext)


# ── En-tête interne (flux protégé) + XML ───────────────────────────────────────

_INNER_STREAM_ID = 1
_INNER_STREAM_KEY = 2
STREAM_CHACHA20 = 3
STREAM_SALSA20 = 2


def _parse_inner_header(data: bytes) -> tuple[int, bytes, bytes]:
    pos = 0
    stream_id, stream_key = None, None
    while True:
        if pos + 5 > len(data):
            raise UnsupportedDatabase("En-tête interne tronqué")
        ftype = data[pos]
        (flen,) = struct.unpack_from("<I", data, pos + 1)
        pos += 5
        if pos + flen > len(data):
            raise UnsupportedDatabase("En-tête interne tronqué")
        fdata = data[pos:pos + flen]
        pos += flen
        if ftype == 0:
            break
        if ftype == _INNER_STREAM_ID:
            stream_id = struct.unpack("<I", fdata)[0]
        elif ftype == _INNER_STREAM_KEY:
            stream_key = fdata
    if stream_id is None or stream_key is None:
        raise UnsupportedDatabase("En-tête interne incomplet")
    if stream_id != STREAM_CHACHA20:
        raise UnsupportedDatabase(
            "Flux interne non géré (seul ChaCha20 l'est — Salsa20, format KDBX3.1 historique, "
            "n'est pas supporté)")
    return stream_id, stream_key, data[pos:]


def _chacha20_inner_stream(stream_key: bytes) -> bytes:
    h = hashlib.sha512(stream_key).digest()
    key, nonce = h[:32], h[32:44]
    cipher = Cipher(algorithms.ChaCha20(key, b"\x00\x00\x00\x00" + nonce), mode=None)
    return cipher  # l'appelant crée un seul encryptor/decryptor pour tout le document (flux continu)


def _decrypt_protected_fields(root: ET.Element, stream_key: bytes) -> None:
    """Déchiffre en place chaque <Value Protected="True"> : le keystream avance dans l'ordre du
    document sur tous les champs protégés (pas un flux par champ)."""
    cipher = _chacha20_inner_stream(stream_key)
    dec = cipher.decryptor()
    for value in root.iter("Value"):
        if value.get("Protected") != "True" or not value.text:
            continue
        try:
            ciphertext = b64decode(value.text, validate=True)
        except Exception:
            continue
        value.text = dec.update(ciphertext).decode("utf-8", "replace")


# ── API ────────────────────────────────────────────────────────────────────────

def open_database(path: Path, password: str = "") -> list[dict]:
    """Ouvre un .kdbx (KDBX4) et renvoie `[{title, user, password, url}]`.

    Lève `WrongPassword` si le mot de passe ne convient pas, `UnsupportedDatabase` si le
    fichier n'est pas un KDBX4 géré (vieux format KDBX3.1, KDF ou chiffrement inconnu…).
    """
    data = path.read_bytes()
    if len(data) > MAX_FILE:
        raise UnsupportedDatabase("Fichier trop volumineux pour une base KeePass")
    header = _parse_header(data)
    master_key, hmac_base = _derive(password, header)

    header_hmac_key = _hmac_block_key(hmac_base, 0xFFFFFFFFFFFFFFFF)
    stored_hmac = data[len(header.raw):len(header.raw) + 32]
    computed = hmac_mod.new(header_hmac_key, header.raw, hashlib.sha256).digest()
    if not hmac_mod.compare_digest(computed, stored_hmac):
        raise WrongPassword("mot de passe incorrect pour cette base KeePass")

    ciphertext = _read_hmac_blocks(data[len(header.raw) + 32:], hmac_base)
    payload = _decrypt_body(header, master_key, ciphertext)
    if header.compressed:
        payload = gzip.decompress(payload)
    _, stream_key, xml_bytes = _parse_inner_header(payload)

    root = ET.fromstring(xml_bytes)
    _decrypt_protected_fields(root, stream_key)

    out = []
    for entry in root.iter("Entry"):
        fields = {s.findtext("Key"): (s.findtext("Value") or "") for s in entry.findall("String")}
        out.append({"title": fields.get("Title", ""), "user": fields.get("UserName", ""),
                    "password": fields.get("Password", ""), "url": fields.get("URL", "")})
    return out
