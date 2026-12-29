"""
Déchiffrement NSS d'un profil Firefox rapatrié dans le butin : key4.db + logins.json (profil
récent), ou key3.db + signons.sqlite (profil plus vieux qu'environ Firefox 58, 2018).

Aucune dépendance à libnss (pas de `ctypes`, pas de binaire externe) : l'algorithme NSS est
réimplémenté ici à partir de sa documentation publique. La dérivation 3DES historique vient de
http://www.drh-consultancy.demon.co.uk/key3.html (ce n'est pas un PBE PKCS#12 standard, NSS a sa
propre recette SHA1/HMAC) ; le format PBES2/AES-256/PBKDF2 utilisé depuis Firefox 75 est documenté
dans le dépôt NSS de Mozilla (hg.mozilla.org/projects/nss, révision fc636973ad06). Seul le
chiffrement symétrique (3DES-CBC, AES-256-CBC) manque à la bibliothèque standard : fourni par
`cryptography`. Le DER (ASN.1) est lu à la main (4 types utilisés : SEQUENCE / OCTET STRING /
INTEGER / OBJECT IDENTIFIER) pour éviter une deuxième dépendance (`pyasn1`).

`cert8.db` / `cert9.db` ne servent pas au déchiffrement des mots de passe (seulement aux
certificats et à leur confiance) : ChocoScan ne les lit pas, et n'en a pas besoin.
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import pbkdf2_hmac, sha1, sha384
from hmac import new as hmac_new
from itertools import islice
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.primitives.ciphers.algorithms import AES
try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:                       # cryptography 42 : pas encore déplacé
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

from chocoscan.workspace import shown_name

MAX_FILE = 64 * 1024 * 1024
CRACK_BATCH = 512                         # mots essayés entre deux points d'avancement
# Identifiant fixe (CKA_ID) de la « clé de déballage » maîtresse NSS, le même depuis key3.db
CKA_ID = bytes.fromhex("f8000000000000000000000000000001")
# Valeur en clair connue de l'entrée « password-check » : la retrouver confirme le mot de passe
# sans jamais déchiffrer un vrai secret pour le vérifier.
CHECK_PLAINTEXT = b"password-check\x02\x02"

# OID (encodage DER) des algorithmes NSS rencontrés ; http://oid-info.com pour le détail.
OID_PBE_SHA1_3DES = bytes.fromhex("2a864886f70d010c050103")   # pbeWithSha1AndTripleDES-CBC
OID_PBES2 = bytes.fromhex("2a864886f70d01050d")                # pkcs5 PBES2
OID_PBKDF2 = bytes.fromhex("2a864886f70d01050c")                # pkcs5 PBKDF2
OID_AES256_CBC = bytes.fromhex("60864801650304012a")            # aes256-CBC
OID_DES_EDE3_CBC = bytes.fromhex("2a864886f70d0307")             # des-ede3-cbc (identifiants, avant Firefox 144)
OID_PKCS1 = bytes.fromhex("2a864886f70d010101")                  # pkcs-1 (key3.db : clé planquée dans un faux PKCS#1)

# Ce qui chiffre chaque identifiant : (taille de la clé, algorithme, bourrage en bits)
LOGIN_CIPHERS = {OID_DES_EDE3_CBC: (24, TripleDES, 64), OID_AES256_CBC: (32, AES, 128)}

BSD_HASH_MAGIC = 0x00061561   # Berkeley DB 1.85, access method "hash" (key3.db, cert8.db)

# mozilla2hashcat (-m 26000 / 26100 / 26150) sait casser le Primary Password avec un GPU à partir
# de ce même "password-check" ; non câblé dans ChocoScan pour l'instant (voir le design), gardé ici
# en commentaire pour une PR suivante si une wordlist CPU devient trop lente :
#   3DES   : $mozilla$*3DES*<sel_global_hex>*<sel_entrée_hex>*<chiffré_hex>              -> -m 26000
#   AES    : $mozilla$*AES*<sel_global_hex>*<sel_entrée_hex>*<itérations>*<iv_hex>*<chiffré_hex>
#            sel global 20 octets (SHA1)  -> -m 26100 ; sel global 48 octets (SHA384) -> -m 26150


class WrongPassword(ValueError):
    """Le Primary Password donné (ou vide) ne déchiffre pas ce profil."""


class UnrecognizedProfile(ValueError):
    """Fichier(s) pas reconnus comme un profil Firefox/NSS exploitable."""


@contextmanager
def _reading(path: Path):
    """Le fichier vient de la cible : abîmé, il donne `UnrecognizedProfile`, jamais une erreur interne."""
    try:
        yield
    except (WrongPassword, UnrecognizedProfile):
        raise
    except (ValueError, IndexError, KeyError, TypeError, AttributeError, OverflowError, sqlite3.Error, OSError) as e:
        raise UnrecognizedProfile(f"{path.name} est abîmé ou incomplet ({e})") from e


# ── DER minimal : SEQUENCE / OCTET STRING / INTEGER / OID / NULL ─────────────────────────────

@dataclass
class Der:
    tag: int
    raw: bytes                          # octets de contenu (sans tag ni longueur)
    children: "list[Der] | None"        # None sauf pour un type constructed (SEQUENCE)

    def octets(self) -> bytes:
        return self.raw

    def int_value(self) -> int:
        return int.from_bytes(self.raw, "big") if self.raw else 0

    def __getitem__(self, i: int) -> "Der":
        if not self.children or i >= len(self.children):
            raise ValueError("structure ASN.1 NSS inattendue (champ manquant)")
        return self.children[i]


def _read_length(data: bytes, i: int) -> tuple[int, int]:
    first = data[i]
    if first & 0x80 == 0:
        return first, i + 1
    n = first & 0x7F
    if n == 0 or n > 4 or i + 1 + n > len(data):
        raise ValueError("longueur ASN.1 invalide")
    return int.from_bytes(data[i + 1:i + 1 + n], "big"), i + 1 + n


def _parse_der(data: bytes, i: int, depth: int) -> tuple[Der, int]:
    if depth > 20:
        raise ValueError("ASN.1 trop imbriqué")
    if i >= len(data):
        raise ValueError("ASN.1 tronqué")
    tag = data[i]
    length, j = _read_length(data, i + 1)
    end = j + length
    if end > len(data):
        raise ValueError("ASN.1 tronqué")
    content = data[j:end]
    children = None
    if tag & 0x20:                      # bit « constructed » : SEQUENCE (ou SET)
        children = []
        k = 0
        while k < len(content):
            child, k = _parse_der(content, k, depth + 1)
            children.append(child)
    return Der(tag, content, children), end


def parse_der(data: bytes) -> Der:
    if not data or len(data) > MAX_FILE:
        raise ValueError("ASN.1 vide ou trop gros")
    node, _ = _parse_der(data, 0, 0)
    return node


# ── Dérivation de clé NSS (PBE) ───────────────────────────────────────────────────────────────

def _password_hash(global_salt: bytes, password: bytes) -> bytes:
    """Départ de toutes les dérivations. Le sel global dit quel hachage NSS a pris : SHA-384 pour les
    48 octets que ses versions récentes écrivent avec un Primary Password, SHA-1 sinon."""
    return (sha384 if len(global_salt) == 48 else sha1)(global_salt + password).digest()


def _derive_3des(global_salt: bytes, password: bytes, entry_salt: bytes) -> tuple[bytes, bytes]:
    """Clé (24 octets) et IV (8 octets) de pbeWithSha1AndTripleDES-CBC : la recette maison NSS,
    pas un PBE PKCS#12 standard (voir drh-consultancy.demon.co.uk/key3.html)."""
    hp = _password_hash(global_salt, password)
    pes = entry_salt[:20] if len(entry_salt) >= 20 else entry_salt + b"\x00" * (20 - len(entry_salt))
    chp = sha1(hp + entry_salt).digest()
    k1 = hmac_new(chp, pes + entry_salt, sha1).digest()
    tk = hmac_new(chp, pes, sha1).digest()
    k2 = hmac_new(chp, tk + entry_salt, sha1).digest()
    k = k1 + k2
    return k[:24], k[-8:]


def decrypt_cbc(algorithm: AES | TripleDES, iv: bytes, ciphertext: bytes) -> bytes:
    """Déchiffrement CBC, bourrage encore au bout. Sert aussi aux GPP et aux sessions Roundcube."""
    dec = Cipher(algorithm, modes.CBC(iv)).decryptor()
    return dec.update(ciphertext) + dec.finalize()


def _decrypt_3des(global_salt: bytes, password: bytes, entry_salt: bytes, ciphertext: bytes) -> bytes:
    key, iv = _derive_3des(global_salt, password, entry_salt)
    return decrypt_cbc(TripleDES(key), iv, ciphertext)


def _encrypt_3des(global_salt: bytes, password: bytes, entry_salt: bytes, plaintext: bytes) -> bytes:
    """Sens inverse de `_decrypt_3des` : sert aux tests (construire un profil synthétique)."""
    key, iv = _derive_3des(global_salt, password, entry_salt)
    enc = Cipher(TripleDES(key), modes.CBC(iv)).encryptor()
    return enc.update(plaintext) + enc.finalize()


def _decrypt_pbes2_aes(kdf_params: Der, enc_scheme: Der, password: bytes, global_salt: bytes,
                       ciphertext: bytes) -> bytes:
    """`kdf_params` = SEQUENCE { OCTETSTRING sel ; INTEGER itérations ; INTEGER taille_clé ; ... PRF }.
    NSS n'écrit que PBKDF2-HMAC-SHA256 ici (toujours assorti d'aes256-CBC) : le PRF n'est pas
    revérifié, comme dans les implémentations de référence."""
    entry_salt = kdf_params[0].octets()
    iterations = kdf_params[1].int_value()
    key_len = kdf_params[2].int_value()
    if not (1 <= iterations <= 10_000_000 and 1 <= key_len <= 64):
        raise ValueError("paramètres PBKDF2 NSS invalides")
    # NSS colle les 2 octets d'en-tête DER (tag 0x04 OCTETSTRING, longueur 0x0e) devant l'IV
    # stocké (14 octets) : un détail d'implémentation NSS repris tel quel (voir le lien ci-dessus).
    iv = b"\x04\x0e" + enc_scheme[1].octets()
    key = pbkdf2_hmac("sha256", _password_hash(global_salt, password), entry_salt, iterations, dklen=key_len)
    return decrypt_cbc(AES(key), iv, ciphertext)


def _decrypt_pbe(der: Der, password: bytes, global_salt: bytes) -> bytes:
    """
    der = SEQUENCE { SEQUENCE { OID algo ; paramètres... } ; OCTETSTRING chiffré }
    Déchiffre un bloc protégé par le Primary Password : « password-check », ou une clé maîtresse
    (encore suivie de son bourrage PKCS#7).
    """
    algo_id = der[0][0].octets()
    ciphertext = der[1].octets()
    if algo_id == OID_PBE_SHA1_3DES:
        entry_salt = der[0][1][0].octets()
        return _decrypt_3des(global_salt, password, entry_salt, ciphertext)
    if algo_id == OID_PBES2:
        kdf = der[0][1][0]                      # SEQUENCE { OID PBKDF2 ; paramètres }
        if kdf[0].octets() != OID_PBKDF2:
            raise ValueError("PBES2 sans PBKDF2 : format NSS non géré")
        enc_scheme = der[0][1][1]                # SEQUENCE { OID aes256-CBC ; OCTETSTRING iv(14) }
        if enc_scheme[0].octets() != OID_AES256_CBC:
            raise ValueError("PBES2 sans AES-256-CBC : format NSS non géré")
        return _decrypt_pbes2_aes(kdf[1], enc_scheme, password, global_salt, ciphertext)
    raise ValueError(f"algorithme NSS non géré ({algo_id.hex()})")


# ── key4.db (SQLite, Firefox ≥ 58) ───────────────────────────────────────────────────────────

def _key4_check_blob(conn: sqlite3.Connection) -> tuple[bytes, Der]:
    """(sel global, bloc « password-check » chiffré) d'un key4.db."""
    row = conn.execute("SELECT item1, item2 FROM metaData WHERE id = 'password'").fetchone()
    if row is None:
        raise UnrecognizedProfile("key4.db : pas de ligne « password » dans metaData")
    return row[0], parse_der(row[1])


def _key4_master_keys(conn: sqlite3.Connection, password: bytes) -> dict[int, bytes]:
    """Les clés qui chiffrent les identifiants, par taille : 24 octets (3DES) ou 32 (AES-256).

    La taille ne dépend pas de l'algorithme qui les emballe : de Firefox 75 à 143, une clé 3DES est
    emballée en AES. Firefox 144 en ajoute une deuxième, AES, sous le même CKA_ID.
    """
    global_salt, check = _key4_check_blob(conn)
    if _decrypt_pbe(check, password, global_salt) != CHECK_PLAINTEXT:
        raise WrongPassword("mot de passe principal incorrect (ou absent) pour ce profil")
    keys = {}
    for (blob,) in conn.execute("SELECT a11 FROM nssPrivate WHERE a102 = ?", (CKA_ID,)):
        if blob:
            padded = _decrypt_pbe(parse_der(blob), password, global_salt)
            key = padded[:-padded[-1]]
            keys[len(key)] = key
    if not keys:
        raise UnrecognizedProfile("key4.db : aucun mot de passe enregistré dans ce profil")
    return keys


# ── key3.db (Berkeley DB 1.85 « hash », Firefox < 58) ────────────────────────────────────────

def _read_legacy_db(path: Path) -> dict[bytes, bytes]:
    """Lit une base Berkeley DB 1.85 (mode « hash ») : le format de key3.db (et cert8.db), avant
    que NSS passe à SQLite. Pas de dépendance `bsddb3` (qui lierait `libdb`) : le format de page
    est documenté publiquement (db.1.85, 1991) et ne bouge plus depuis."""
    data = path.read_bytes()
    if len(data) < 4 * 15 or int.from_bytes(data[0:4], "big") != BSD_HASH_MAGIC:
        raise UnrecognizedProfile("key3.db : en-tête Berkeley DB 1.85 non reconnu")
    if int.from_bytes(data[4:8], "big") != 2:
        raise UnrecognizedProfile("key3.db : version Berkeley DB non gérée (seule 1.85 l'est)")
    pagesize = int.from_bytes(data[12:16], "big")
    nkeys = int.from_bytes(data[0x38:0x3C], "big")
    if pagesize < 512 or not (0 < nkeys <= 100_000):
        raise UnrecognizedProfile("key3.db : en-tête incohérent")
    records: list[bytes] = []
    read_keys = 0
    page = 1
    while read_keys < nkeys:
        base = pagesize * page
        table_len = (nkeys + 1) * 4 + 2
        if base + table_len > len(data):
            raise UnrecognizedProfile("key3.db : page tronquée")
        table = data[base:base + table_len]
        bounds: list[int] = []
        i = 0
        n_val, val, keys_here = 0, 1, 0
        while n_val != val:
            if read_keys >= nkeys or 10 + i > len(table):
                raise UnrecognizedProfile("key3.db : table de page incohérente")
            key_off = int.from_bytes(table[2 + i:4 + i], "little")
            val_off = val = int.from_bytes(table[4 + i:6 + i], "little")   # « val » pilote la condition du while
            n_val = int.from_bytes(table[8 + i:10 + i], "little")
            bounds += [key_off + base, val_off + base]
            keys_here += 1
            read_keys += 1
            i += 4
        bounds.append(pagesize * (page + 1))
        bounds.sort()
        if bounds[-1] > len(data) or bounds[0] < 0:
            raise UnrecognizedProfile("key3.db : enregistrement hors fichier")
        for k in range(keys_here * 2):
            records.append(data[bounds[k]:bounds[k + 1]])
        page += 1
    out = {records[k + 1]: records[k] for k in range(0, len(records) - 1, 2)}
    if b"password-check" not in out or b"global-salt" not in out:
        raise UnrecognizedProfile("key3.db : structure inattendue (password-check/global-salt absents) — "
                                  "profil trop ancien, corrompu, ou base non reconnue")
    return out


def _legacy_check_blob(db: dict[bytes, bytes]) -> tuple[bytes, bytes, bytes]:
    """(sel_global, sel_entrée, chiffré) de l'entrée « password-check » d'un key3.db."""
    pwd_check = db[b"password-check"]
    entry_salt_len = pwd_check[1]
    entry_salt = pwd_check[3:3 + entry_salt_len]
    encrypted = pwd_check[-16:]
    return db[b"global-salt"], entry_salt, encrypted


def _legacy_master_key(db: dict[bytes, bytes], password: bytes) -> bytes:
    global_salt, entry_salt, encrypted = _legacy_check_blob(db)
    if _decrypt_3des(global_salt, password, entry_salt, encrypted) != CHECK_PLAINTEXT:
        raise WrongPassword("mot de passe principal incorrect (ou absent) pour ce profil")
    if CKA_ID not in db:
        raise UnrecognizedProfile("key3.db : pas de clé privée enregistrée (aucun mot de passe sauvegardé ?)")
    entry = db[CKA_ID]
    if len(entry) < 3:
        raise UnrecognizedProfile("key3.db : entrée de clé privée illisible")
    salt_len, name_len = entry[1], entry[2]
    body = entry[3 + salt_len + name_len:]
    if not body:
        raise UnrecognizedProfile("key3.db : entrée de clé privée illisible")
    wrapped = parse_der(body)                       # SEQUENCE { SEQUENCE{OID 3DES; SEQUENCE{sel; 01}} ; OCTETSTRING }
    entry_salt2 = wrapped[0][1][0].octets()
    priv_data = wrapped[1].octets()
    priv_key_der = _decrypt_3des(global_salt, password, entry_salt2, priv_data)
    # SEQUENCE { INTEGER 0 ; SEQUENCE{OID pkcs-1; NULL} ; OCTETSTRING prKey } — un déguisement en
    # clé privée RSA historique : seule la « clé » nous intéresse, pas de vraie RSA ici.
    pr_key_bytes = parse_der(priv_key_der)[2].octets()
    # SEQUENCE(9 INTEGER, format RSA) : le champ « privateExponent » (index 3) EST la vraie clé.
    key_node = parse_der(pr_key_bytes)[3]
    n = key_node.int_value()
    return n.to_bytes(max((n.bit_length() + 7) // 8, 24), "big")      # le nombre a perdu les zéros de tête de la clé 3DES


# ── Reconnaissance des fichiers (par contenu, jamais par nom) ────────────────────────────────

def classify(path: Path) -> str | None:
    """
    Reconnaît un fichier de profil Firefox par son CONTENU : un doublon renommé par le butin
    (`key4-2.db`, `logins-2.json`…) est reconnu pareil que l'original.
    Renvoie "key4" / "key3" / "logins_json" / "signons_sqlite", ou None.
    """
    try:
        if not path.is_file() or path.stat().st_size > MAX_FILE:
            return None
        with path.open("rb") as f:
            head = f.read(16)
    except OSError:
        return None
    if head == b"SQLite format 3\x00":
        try:
            conn = sqlite3.connect(str(path))
            try:
                tables = {str(r[0]).lower() for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'")}
            finally:
                conn.close()
        except (sqlite3.Error, UnicodeError):       # UnicodeError : le message de SQLite cite des octets abîmés
            return None
        if {"metadata", "nssprivate"} <= tables:
            return "key4"
        if "moz_logins" in tables:
            return "signons_sqlite"
        return None
    if len(head) >= 4 and int.from_bytes(head[:4], "big") == BSD_HASH_MAGIC:
        return "key3"
    if not head.lstrip().startswith(b"{"):          # le butin peut être gros : ne lire en entier que du JSON
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    return "logins_json" if isinstance(data, dict) and isinstance(data.get("logins"), list) else None


# ── Primary Password ──────────────────────────────────────────────────────────────────────────

def _checker(key_path: Path) -> Callable[[str], bool]:
    """Fonction qui dit si un Primary Password est le bon : ne déchiffre que le petit bloc de
    vérification (rapide, sans toucher aux identifiants)."""
    kind = classify(key_path)
    with _reading(key_path):
        if kind == "key4":
            conn = sqlite3.connect(str(key_path))
            try:
                global_salt, check = _key4_check_blob(conn)
            finally:
                conn.close()

            def decrypt(password: bytes) -> bytes:
                return _decrypt_pbe(check, password, global_salt)
        elif kind == "key3":
            global_salt, entry_salt, encrypted = _legacy_check_blob(_read_legacy_db(key_path))

            def decrypt(password: bytes) -> bytes:
                return _decrypt_3des(global_salt, password, entry_salt, encrypted)
        else:
            raise UnrecognizedProfile("fichier non reconnu comme key3.db ou key4.db")
        decrypt(b"")                              # un fichier abîmé se voit tout de suite, pas après la wordlist
    return lambda password: decrypt(password.encode("utf-8")) == CHECK_PLAINTEXT


def check_password(key_path: Path, password: str) -> bool:
    """Essaie un Primary Password. True si c'est le bon."""
    return _checker(key_path)(password)


def crack_wordlist(key_path: Path, wordlist: Path, progress: Callable[[int], None] = lambda done: None) -> str | None:
    """Essaie chaque ligne de la wordlist comme Primary Password ; renvoie le premier qui marche,
    None si aucun. `progress` reçoit de temps en temps le nombre de lignes déjà essayées."""
    check = _checker(key_path)
    done = 0
    # PBKDF2 (key4.db) laisse la place aux autres threads : la vitesse suit le nombre de cœurs
    with wordlist.open("r", encoding="utf-8", errors="ignore") as f, ThreadPoolExecutor(os.cpu_count()) as pool:
        while lines := list(islice(f, CRACK_BATCH)):
            words = [w for line in lines if (w := line.rstrip("\r\n"))]
            for word, found in zip(words, pool.map(check, words), strict=True):
                if found:
                    return word
            done += len(lines)
            progress(done)
    return None


# ── Identifiants (logins.json / signons.sqlite) ──────────────────────────────────────────────

def _login_entries(path: Path, kind: str) -> list[dict]:
    if kind == "logins_json":
        data = json.loads(path.read_text(encoding="utf-8"))
        # sans ces champs : un identifiant supprimé, dont Firefox Sync ne garde que la trace
        return [r for r in data["logins"] if isinstance(r, dict) and {"encryptedUsername", "encryptedPassword"} <= r.keys()]
    if kind == "signons_sqlite":
        conn = sqlite3.connect(str(path))
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT hostname, encryptedUsername, encryptedPassword, encType "
                                "FROM moz_logins").fetchall()
        finally:
            conn.close()
        return [{"hostname": r["hostname"], "encryptedUsername": r["encryptedUsername"],
                 "encryptedPassword": r["encryptedPassword"], "encType": r["encType"]} for r in rows]
    raise UnrecognizedProfile("fichier d'identifiants non reconnu (logins.json / signons.sqlite attendus)")


def _decode_login_field(b64_value: str, keys: dict[int, bytes]) -> str:
    """
    DER : SEQUENCE { OCTETSTRING id_clé ; SEQUENCE { OID algo ; OCTETSTRING iv } ; OCTETSTRING chiffré }
    L'algorithme est celui de l'entrée, pas celui du profil : après une mise à jour de Firefox, les deux
    se côtoient dans le même fichier.
    """
    der = parse_der(base64.b64decode(b64_value, validate=True))
    if der[0].octets() != CKA_ID:
        raise ValueError("identifiant de clé inattendu dans cette entrée (profil corrompu ?)")
    algo = der[1][0].octets()
    if algo not in LOGIN_CIPHERS:
        raise ValueError(f"chiffrement non géré ({algo.hex()})")
    size, algorithm, block_bits = LOGIN_CIPHERS[algo]
    if size not in keys:
        raise ValueError(f"la clé {algorithm.name} de ce profil manque dans le fichier clé")
    dec = Cipher(algorithm(keys[size]), modes.CBC(der[1][1].octets())).decryptor()
    unpadder = padding.PKCS7(block_bits).unpadder()
    padded = dec.update(der[2].octets()) + dec.finalize()
    return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8", "replace")


def decrypt_profile(key_path: Path, logins_path: Path, password: str = "") -> list[dict]:
    """
    Déchiffre tous les identifiants d'un profil Firefox : `[{hostname, user, password}]`, ou
    `[{hostname, error}]` pour une entrée illisible (ne bloque pas les autres).
    Lève `WrongPassword` si le Primary Password (donné, ou vide par défaut) ne convient pas,
    `UnrecognizedProfile` si les fichiers ne sont pas ceux attendus.
    """
    key_kind = classify(key_path)
    logins_kind = classify(logins_path)
    if key_kind not in ("key4", "key3"):
        raise UnrecognizedProfile(f"{key_path.name} n'est pas un key4.db/key3.db reconnu")
    if logins_kind not in ("logins_json", "signons_sqlite"):
        raise UnrecognizedProfile(f"{logins_path.name} n'est pas un logins.json/signons.sqlite reconnu")
    pw = password.encode("utf-8")
    with _reading(key_path):
        if key_kind == "key4":
            conn = sqlite3.connect(str(key_path))
            try:
                keys = _key4_master_keys(conn, pw)
            finally:
                conn.close()
        else:
            key = _legacy_master_key(_read_legacy_db(key_path), pw)
            keys = {len(key): key}
    with _reading(logins_path):
        entries = _login_entries(logins_path, logins_kind)

    out: list[dict] = []
    for entry in entries:
        hostname = str(entry.get("hostname") or "")
        try:
            enc_type = int(entry.get("encType") if entry.get("encType") is not None else 1)
            if enc_type == 0:                 # ENCTYPE_BASE64 (obsolète) : pas de chiffrement du tout
                user = base64.b64decode(entry["encryptedUsername"], validate=True).decode("utf-8", "replace")
                secret = base64.b64decode(entry["encryptedPassword"], validate=True).decode("utf-8", "replace")
            else:                             # ENCTYPE_SDR : le format NSS habituel
                user = _decode_login_field(entry["encryptedUsername"], keys)
                secret = _decode_login_field(entry["encryptedPassword"], keys)
        except (ValueError, IndexError, TypeError) as e:
            out.append({"hostname": hostname, "error": f"identifiant illisible ({e})"})
            continue
        out.append({"hostname": hostname, "user": user, "password": secret})
    return out


# ── Regroupement du butin ─────────────────────────────────────────────────────────────────────

PROFILE_KINDS = ("key4", "key3", "logins_json", "signons_sqlite")


def scan_loot(loot_dir: Path) -> dict[str, list[str]]:
    """
    Fichiers du butin reconnus comme un profil Firefox, groupés par rôle — reconnus par leur
    CONTENU, jamais par leur nom : un deuxième rapatriement renommé en double (`key4-2.db`,
    `logins-2.json`…) est reconnu pareil que l'original, et classé dans le même groupe.
    """
    out: dict[str, list[str]] = {k: [] for k in PROFILE_KINDS}
    if not loot_dir.is_dir():
        return out
    for path in sorted(loot_dir.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        kind = classify(path)
        if kind in out:
            out[kind].append(shown_name(path.relative_to(loot_dir).as_posix()))
    return out
