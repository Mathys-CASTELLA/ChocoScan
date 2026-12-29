"""
Ouvre une base KeePass (.kdbx, KDBX 3.1 et 4) déjà cassée ou dont le mot de passe est connu, et
liste les identifiants dedans : titre, utilisateur, mot de passe, URL.

`crack-file` (filecrack.py/cracktools.py) trouve déjà le mot de passe maître avec
keepass2john + john : ce module fait l'étape suivante, qu'aucun outil intégré ne faisait —
ouvrir la base avec ce mot de passe et en sortir les identifiants, sans réinstaller KeePass.

Les deux formats comptent : KeePass 2 n'écrit du KDBX 4 que si la base le demande (Argon2,
ChaCha20, données d'un greffon) et reste en KDBX 3.1 sinon (https://keepass.info/help/kb/kdbx_4.html),
comme `keepassxc-cli db-create`.

Portée volontaire (voir Hors sujet dans le design doc) :
- Mot de passe maître seul (pas de fichier de clé, pas de compte Windows, pas de clé matérielle).
- Identifiants seulement (titre/utilisateur/mot de passe/URL) : les pièces jointes binaires ne
  sont pas extraites.
- Chiffrement AES-256 ou ChaCha20 (Twofish demande un greffon côté KeePass).

Format : https://keepass.info/help/kb/kdbx.html. Vérifié sur des bases écrites par KeePassXC et
pykeepass (tests/fixtures/keepass.json) : une base fabriquée par nos propres tests ferait les
mêmes erreurs que ce module. Dépendance : `argon2-cffi`, pour l'étape Argon2d/Argon2id de
dérivation de clé (ni `hashlib` ni `cryptography` ne la fournissent). Le reste (AES-KDF, blocs
HMAC, champs TLV, Salsa20) est fait à la main, comme pour nsscrypt.py.
"""

from __future__ import annotations

import hashlib
import hmac as hmac_mod
import re
import struct
import xml.etree.ElementTree as ET
import zlib
from base64 import b64decode
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from argon2.exceptions import Argon2Error
from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from chocoscan.workspace import shown_name

SIG1 = 0x9AA2D903
SIG2 = 0xB54BFB67
KDBX3_MAJOR = 3
KDBX4_MAJOR = 4

CIPHER_AES256 = bytes.fromhex("31c1f2e6bf714350be5805216afc5aff")
CIPHER_CHACHA20 = bytes.fromhex("d6038a2b8b6f4cb5a524339a31dbb59a")
KDF_AESKDF = bytes.fromhex("c9d9f39a628a4460bf740d08c18a4fea")
KDF_ARGON2D = bytes.fromhex("ef636ddf8c29444b91f7a9a403e30a0c")
KDF_ARGON2ID = bytes.fromhex("9e298b1956db4773b23dfc3ec6f0a1e6")

MAX_FILE = 200 * 1024 * 1024    # une base KeePass tient largement là-dedans ; au-delà, pas la peine
# Environ une minute de calcul ; KeePass vise 1 s. Au-delà, l'en-tête est abîmé (ou piégé).
MAX_ROUNDS = 500_000_000        # AES-KDF : tours
MAX_ARGON2 = 64 * 1024 ** 3     # Argon2 : mémoire × itérations, en octets


class WrongPassword(ValueError):
    pass


class UnsupportedDatabase(ValueError):
    pass


def scan_loot(loot_dir: Path) -> list[str]:
    """Fichiers du butin reconnus comme une base KeePass (.kdbx, par leur CONTENU — un doublon
    renommé est reconnu pareil que l'original), chemins relatifs au butin."""
    if not loot_dir.is_dir():
        return []
    return [shown_name(p.relative_to(loot_dir).as_posix()) for p in sorted(loot_dir.rglob("*"))
            if p.is_file() and not p.is_symlink() and is_kdbx(p)]


def is_kdbx(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            head = f.read(8)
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
    raw: bytes             # les 12 octets de signature + tous les champs


def _version(data: bytes) -> int:
    """Version majeure (3 ou 4) ; lève `UnsupportedDatabase` si ce n'est pas une base gérée."""
    if len(data) < 12:
        raise UnsupportedDatabase("Fichier trop court")
    sig1, sig2, minor, major = struct.unpack_from("<IIHH", data, 0)
    if (sig1, sig2) != (SIG1, SIG2):
        raise UnsupportedDatabase("Signature KDBX absente")
    if major not in (KDBX3_MAJOR, KDBX4_MAJOR):
        raise UnsupportedDatabase(f"KDBX{major}.{minor} non géré (seuls KDBX 3.1 et 4 le sont)")
    return major


def _read_fields(data: bytes, length: str, needed: tuple[int, ...]) -> tuple[dict[int, bytes], int]:
    """Champs de l'en-tête externe (`length` : taille écrite sur 2 octets en KDBX 3, 4 en KDBX 4)
    et position de la suite."""
    size = struct.calcsize(length)
    pos = 12
    fields: dict[int, bytes] = {}
    while True:
        if pos + 1 + size > len(data):
            raise UnsupportedDatabase("En-tête tronqué")
        ftype = data[pos]
        (flen,) = struct.unpack_from(length, data, pos + 1)
        pos += 1 + size
        if pos + flen > len(data):
            raise UnsupportedDatabase("En-tête tronqué")
        fdata = data[pos:pos + flen]
        pos += flen
        if ftype == 0:                 # EndOfHeader
            break
        fields[ftype] = fdata
    for number in needed:
        if number not in fields:
            raise UnsupportedDatabase(f"En-tête incomplet (champ {number} manquant)")
    return fields, pos


def _parse_header(data: bytes) -> _Header:
    fields, pos = _read_fields(data, "<I", (_FIELD_CIPHER_ID, _FIELD_MASTER_SEED, _FIELD_IV, _FIELD_KDF_PARAMS))
    cipher_id = fields[_FIELD_CIPHER_ID]
    if cipher_id not in (CIPHER_AES256, CIPHER_CHACHA20):
        raise UnsupportedDatabase("Chiffrement du corps non reconnu (ni AES-256 ni ChaCha20)")
    compression = struct.unpack("<I", fields.get(_FIELD_COMPRESSION, b"\0\0\0\0"))[0]
    return _Header(cipher_id=cipher_id, compressed=bool(compression),
                   master_seed=fields[_FIELD_MASTER_SEED], iv=fields[_FIELD_IV],
                   kdf_params=_read_variant_dict(fields[_FIELD_KDF_PARAMS]), raw=data[:pos])


# ── Dérivation de la clé ───────────────────────────────────────────────────────

def _composite(password: str) -> bytes:
    """Clé composite : SHA-256 de la suite des clés, ici une seule, le SHA-256 du mot de passe."""
    return hashlib.sha256(hashlib.sha256(password.encode("utf-8")).digest()).digest()


def _aes_kdf(seed: bytes, rounds: int, composite: bytes) -> bytes:
    if not 0 < rounds <= MAX_ROUNDS:
        raise UnsupportedDatabase("Nombre de tours AES-KDF impossible : en-tête abîmé")
    # Chiffrer des zéros en CBC enchaîne les tours tout seul (chaque bloc chiffre le précédent) : 5 fois plus
    # rapide qu'un appel par tour.
    zeros, out = memoryview(bytes(16 * 4096)), b""
    for half in (composite[:16], composite[16:]):
        enc, left = Cipher(algorithms.AES(seed), modes.CBC(half)).encryptor(), rounds
        while left:
            count = min(left, 4096)
            half = enc.update(zeros[:16 * count])[-16:]
            left -= count
        out += half
    return hashlib.sha256(out).digest()


def _argon2_kdf(params: dict[str, object], composite: bytes) -> bytes:
    salt = params.get("S")
    if not isinstance(salt, (bytes, bytearray)):
        raise UnsupportedDatabase("Argon2 : sel manquant")
    if not 0 < int(params.get("M", 65536)) * int(params.get("I", 2)) <= MAX_ARGON2:
        raise UnsupportedDatabase("Coût Argon2 impossible : en-tête abîmé")
    argon_type = Argon2Type.ID if params["$UUID"] == KDF_ARGON2ID else Argon2Type.D
    return hash_secret_raw(
        secret=composite, salt=bytes(salt),
        time_cost=int(params.get("I", 2)), memory_cost=max(8, int(params.get("M", 65536)) // 1024),
        parallelism=int(params.get("P", 1)), hash_len=32, type=argon_type,
        version=int(params.get("V", 0x13)))


def _derive(password: str, header: _Header) -> tuple[bytes, bytes]:
    """`(master_key32, hmac_key_base64)` — lève `UnsupportedDatabase` si le KDF est inconnu."""
    composite = _composite(password)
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
    return stream_id, stream_key, data[pos:]


_SALSA_ROUND = ((0, 4, 8, 12), (5, 9, 13, 1), (10, 14, 2, 6), (15, 3, 7, 11),      # colonnes
                (0, 1, 2, 3), (5, 6, 7, 4), (10, 11, 8, 9), (15, 12, 13, 14))      # lignes


def _salsa20(key: bytes, nonce: bytes) -> Iterator[int]:
    """Octets du flux de clé Salsa20 : `cryptography` ne le fournit pas."""
    k, n, c = struct.unpack("<8I", key), struct.unpack("<2I", nonce), struct.unpack("<4I", b"expand 32-byte k")
    block = 0
    while True:
        start = [c[0], *k[:4], c[1], *n, block & 0xFFFFFFFF, block >> 32, c[2], *k[4:], c[3]]
        x = start[:]
        for _ in range(10):
            for q in _SALSA_ROUND:
                for i, shift in enumerate((7, 9, 13, 18)):
                    total = (x[q[i]] + x[q[i - 1]]) & 0xFFFFFFFF
                    x[q[(i + 1) % 4]] ^= (total << shift | total >> (32 - shift)) & 0xFFFFFFFF
        yield from struct.pack("<16I", *((u + v) & 0xFFFFFFFF for u, v in zip(x, start)))
        block += 1


def _inner_stream(stream_id: int, stream_key: bytes) -> Callable[[bytes], bytes]:
    """Le flux continu qui déchiffre, dans l'ordre du document, les champs protégés."""
    if stream_id == STREAM_CHACHA20:
        h = hashlib.sha512(stream_key).digest()
        return Cipher(algorithms.ChaCha20(h[:32], b"\x00\x00\x00\x00" + h[32:44]), mode=None).decryptor().update
    if stream_id == STREAM_SALSA20:
        stream = _salsa20(hashlib.sha256(stream_key).digest(), bytes.fromhex("e830094b97205d2a"))
        return lambda data: bytes(b ^ next(stream) for b in data)
    raise UnsupportedDatabase("Flux interne non géré (ni Salsa20 ni ChaCha20)")


def _decrypt_protected_fields(root: ET.Element, decrypt: Callable[[bytes], bytes]) -> None:
    """Déchiffre en place chaque élément `Protected="True"`. Le flux est commun à tout le document :
    les pièces jointes d'une base KDBX 3.1, avant les entrées, l'avancent aussi."""
    for element in root.iter():
        if element.get("Protected") == "True" and element.text:
            element.text = decrypt(b64decode(element.text)).decode("utf-8", "replace")


# ── KDBX 3.1 : AES-KDF seul, ni HMAC ni en-tête interne ────────────────────────

_FIELD_TRANSFORM_SEED = 5
_FIELD_TRANSFORM_ROUNDS = 6
_FIELD_STREAM_KEY = 8
_FIELD_STREAM_START = 9
_FIELD_STREAM_ID = 10


def _open_v3(data: bytes, password: str) -> tuple[bytes, Callable[[bytes], bytes]]:
    """`(xml, flux des champs protégés)` d'une base KDBX 3.x."""
    fields, end = _read_fields(data, "<H", (_FIELD_CIPHER_ID, _FIELD_MASTER_SEED, _FIELD_TRANSFORM_SEED,
                                            _FIELD_TRANSFORM_ROUNDS, _FIELD_IV, _FIELD_STREAM_KEY,
                                            _FIELD_STREAM_START, _FIELD_STREAM_ID))
    if fields[_FIELD_CIPHER_ID] != CIPHER_AES256:
        raise UnsupportedDatabase("Chiffrement du corps non reconnu (KDBX 3.1 : seul AES-256 est géré)")
    (rounds,) = struct.unpack("<Q", fields[_FIELD_TRANSFORM_ROUNDS])
    derived = _aes_kdf(fields[_FIELD_TRANSFORM_SEED], rounds, _composite(password))
    dec = Cipher(algorithms.AES(hashlib.sha256(fields[_FIELD_MASTER_SEED] + derived).digest()),
                 modes.CBC(fields[_FIELD_IV])).decryptor()
    plain = dec.update(data[end:])
    if plain[:32] != fields[_FIELD_STREAM_START]:       # 32 octets témoins, au début du texte clair
        raise WrongPassword("mot de passe incorrect pour cette base KeePass")

    out, pos = bytearray(), 32                          # blocs : numéro, SHA-256, taille, données
    while pos + 40 <= len(plain):
        (size,) = struct.unpack_from("<I", plain, pos + 36)
        if size == 0:
            break
        block = plain[pos + 40:pos + 40 + size]
        if hashlib.sha256(block).digest() != plain[pos + 4:pos + 36]:
            raise UnsupportedDatabase("Base KeePass abîmée ou tronquée")
        out += block
        pos += 40 + size
    xml = bytes(out)
    if any(fields.get(_FIELD_COMPRESSION, b"")):
        xml = zlib.decompress(xml, wbits=31)
    header_hash = re.search(rb"<HeaderHash>([^<]+)</HeaderHash>", xml)
    if header_hash and b64decode(header_hash[1]) != hashlib.sha256(data[:end]).digest():
        raise UnsupportedDatabase("Base KeePass abîmée : son en-tête a changé")
    (stream_id,) = struct.unpack("<I", fields[_FIELD_STREAM_ID])
    return xml, _inner_stream(stream_id, fields[_FIELD_STREAM_KEY])


def _open_v4(data: bytes, password: str) -> tuple[bytes, Callable[[bytes], bytes]]:
    """`(xml, flux des champs protégés)` d'une base KDBX 4.x."""
    header = _parse_header(data)
    master_key, hmac_base = _derive(password, header)

    # Après l'en-tête : son SHA-256 (32 octets), son HMAC (32 octets), puis les blocs
    end = len(header.raw)
    header_hmac = hmac_mod.new(_hmac_block_key(hmac_base, 0xFFFFFFFFFFFFFFFF), header.raw, hashlib.sha256)
    if not hmac_mod.compare_digest(header_hmac.digest(), data[end + 32:end + 64]):
        raise WrongPassword("mot de passe incorrect pour cette base KeePass")

    payload = _decrypt_body(header, master_key, _read_hmac_blocks(data[end + 64:], hmac_base))
    if header.compressed:
        payload = zlib.decompress(payload, wbits=31)
    stream_id, stream_key, xml = _parse_inner_header(payload)
    return xml, _inner_stream(stream_id, stream_key)


# ── API ────────────────────────────────────────────────────────────────────────

def open_database(path: Path, password: str = "") -> list[dict]:
    """Ouvre un .kdbx (KDBX 3.1 ou 4) et renvoie `[{title, user, password, url}]`. Les anciens mots
    de passe gardés par la base suivent leur entrée, « (ancien) » au bout du titre.

    Lève `WrongPassword` si le mot de passe ne convient pas, `UnsupportedDatabase` si le fichier
    n'est pas une base gérée (KDF ou chiffrement inconnu, base abîmée…).
    """
    data = path.read_bytes()
    if len(data) > MAX_FILE:
        raise UnsupportedDatabase("Fichier trop volumineux pour une base KeePass")
    try:
        xml, decrypt = (_open_v3 if _version(data) == KDBX3_MAJOR else _open_v4)(data, password)
        root = ET.fromstring(xml)
        _decrypt_protected_fields(root, decrypt)
    except (WrongPassword, UnsupportedDatabase):
        raise
    except (ValueError, KeyError, TypeError, OverflowError, MemoryError, struct.error, zlib.error, ET.ParseError, Argon2Error) as e:
        raise UnsupportedDatabase("Base KeePass abîmée ou tronquée") from e

    out: list[dict] = []
    for group in root.iter("Group"):
        for entry in group.findall("Entry"):
            seen = set()
            for i, version in enumerate([entry, *reversed(entry.findall("History/Entry"))]):
                fields = {s.findtext("Key"): (s.findtext("Value") or "") for s in version.findall("String")}
                login = (fields.get("UserName", ""), fields.get("Password", ""))
                if i and (login in seen or not login[1]):
                    continue                            # ancienne version sans autre mot de passe
                seen.add(login)
                out.append({"title": fields.get("Title", "") + (" (ancien)" if i else ""), "user": login[0],
                            "password": login[1], "url": fields.get("URL", "")})
    return out
