"""Déchiffrement NSS d'un profil Firefox (key4.db/key3.db + logins.json/signons.sqlite)."""

from __future__ import annotations

import base64
import json
import sqlite3
import warnings
import zlib
from pathlib import Path

import pytest

from chocoscan import nsscrypt
from firefox_fixtures import build_key3_db, build_key4_db, build_logins_json, build_signons_sqlite


# ── Vrais profils : écrits par la bibliothèque NSS de Mozilla ────────────────────────────────
# Les profils de `firefox_fixtures` sont écrits par ce dépôt : une erreur sur le format s'y
# retrouverait des deux côtés, et le test passerait quand même.

REAL = json.loads((Path(__file__).parent / "fixtures" / "firefox_nss.json").read_text(encoding="utf-8"))["profils"]


def real_profile(folder: Path, name: str) -> tuple[Path, Path, str, list[dict]]:
    """(fichier clé, identifiants, Primary Password, résultat attendu) d'un vrai profil."""
    p = REAL[name]
    paths = []
    for filename, packed in (p["key"], p["logins"]):
        paths.append(folder / filename)
        paths[-1].write_bytes(zlib.decompress(base64.b85decode(packed)))
    return paths[0], paths[1], p["password"], p["attendu"]


@pytest.mark.parametrize("name", REAL)
def test_vrai_profil_dechiffre(tmp_path, name):
    key, logins, password, expected = real_profile(tmp_path, name)
    with warnings.catch_warnings():
        warnings.simplefilter("error")        # 3DES pris là où `cryptography` compte le garder
        assert nsscrypt.decrypt_profile(key, logins, password) == expected
    if password:
        with pytest.raises(nsscrypt.WrongPassword):
            nsscrypt.decrypt_profile(key, logins, "")


@pytest.mark.parametrize("name", [n for n in REAL if REAL[n]["password"]])
def test_vrai_profil_mot_de_passe_retrouve(tmp_path, name):
    key, _, password, _ = real_profile(tmp_path, name)
    wordlist = tmp_path / "mots.txt"
    wordlist.write_text("\n".join([f"mot{i}" for i in range(40)] + ["", password, "apres"]) + "\n", encoding="utf-8")
    assert nsscrypt.crack_wordlist(key, wordlist) == password
    assert nsscrypt.check_password(key, password) and not nsscrypt.check_password(key, "faux")


def test_cle_manquante_ne_cache_pas_les_autres_identifiants(tmp_path):
    """Firefox 144 garde deux clés : s'il en manque une, l'autre moitié des identifiants se lit."""
    key, logins, password, expected = real_profile(tmp_path, "firefox-144-mdp")
    with sqlite3.connect(key) as conn:
        conn.execute("DELETE FROM nssPrivate WHERE a100 = x'0000001F'")          # CKK_AES
    conn.close()
    out = nsscrypt.decrypt_profile(key, logins, password)
    assert out[0] == expected[0]
    assert "error" in out[1] and "clé" in out[1]["error"]


@pytest.mark.parametrize("change", [
    "UPDATE metaData SET item1 = NULL", "UPDATE metaData SET item2 = 'texte'", "UPDATE metaData SET item2 = x'30'",
    "UPDATE metaData SET item1 = 12", "UPDATE nssPrivate SET a11 = 'texte'", "UPDATE nssPrivate SET a11 = x'3082'",
    "DELETE FROM nssPrivate", "DROP TABLE metaData", "ALTER TABLE nssPrivate RENAME COLUMN a11 TO autre"])
def test_key4_abime_est_refuse_proprement(tmp_path, change):
    """Le fichier vient de la cible : abîmé, il donne un message, jamais une erreur interne."""
    key, logins, password, _ = real_profile(tmp_path, "firefox-75")
    with sqlite3.connect(key) as conn:
        conn.execute(change)
    conn.close()
    with pytest.raises(nsscrypt.UnrecognizedProfile):
        nsscrypt.decrypt_profile(key, logins, password)
    wordlist = tmp_path / "mots.txt"
    wordlist.write_text("mot\n", encoding="utf-8")
    if "nssPrivate" not in change:
        with pytest.raises(nsscrypt.UnrecognizedProfile):
            nsscrypt.crack_wordlist(key, wordlist)


def test_logins_abimes_restent_lisibles(tmp_path):
    key, logins, password, expected = real_profile(tmp_path, "firefox-75")
    data = json.loads(logins.read_text(encoding="utf-8"))
    supprime = {"guid": "{x}", "deleted": True, "syncCounter": 1}
    abime = {"encryptedUsername": 5, "encryptedPassword": None, "hostname": 3}
    data["logins"] = [None, "texte", supprime, abime, *data["logins"]]
    logins.write_text(json.dumps(data), encoding="utf-8")
    out = nsscrypt.decrypt_profile(key, logins, password)
    assert out[1:] == expected and out[0]["hostname"] == "3" and "error" in out[0]


def test_cassage_dit_ou_il_en_est(tmp_path):
    key, _, _, _ = real_profile(tmp_path, "firefox-75")             # sans mot de passe : une itération par mot
    wordlist = tmp_path / "mots.txt"
    wordlist.write_text("".join(f"mot{i}\n" for i in range(1200)), encoding="utf-8")
    seen = []
    assert nsscrypt.crack_wordlist(key, wordlist, seen.append) is None
    assert seen == [512, 1024, 1200]


# ── classify : par contenu, jamais par nom ───────────────────────────────────────────────────

def test_classify_key4(tmp_path):
    build_key4_db(tmp_path / "key4-2.db")                    # nom « doublon du butin », volontairement
    assert nsscrypt.classify(tmp_path / "key4-2.db") == "key4"


def test_classify_logins_json(tmp_path):
    p = tmp_path / "logins-2.json"
    build_logins_json(p, b"x" * 24, [("https://a.htb", "bob", "s3cret")])
    assert nsscrypt.classify(p) == "logins_json"


def test_classify_key3(tmp_path):
    build_key3_db(tmp_path / "anything.bin")
    assert nsscrypt.classify(tmp_path / "anything.bin") == "key3"


def test_classify_signons_sqlite(tmp_path):
    p = tmp_path / "old.sqlite"
    build_signons_sqlite(p, b"x" * 24, [])
    assert nsscrypt.classify(p) == "signons_sqlite"


def test_classify_unrelated_file(tmp_path):
    p = tmp_path / "notes.txt"
    p.write_text("rien à voir")
    assert nsscrypt.classify(p) is None


def test_classify_missing_file(tmp_path):
    assert nsscrypt.classify(tmp_path / "absent.db") is None


# ── decrypt_profile : key4.db, sans Primary Password ─────────────────────────────────────────

@pytest.mark.parametrize("algo", ["3des", "aes"])
def test_decrypt_profile_key4_no_password(tmp_path, algo):
    key4 = tmp_path / "key4.db"
    logins = tmp_path / "logins.json"
    master = build_key4_db(key4, password="", algo=algo)
    build_logins_json(logins, master, [
        ("https://site.htb", "admin", "P@ssw0rd!"),
        ("https://autre.htb", "bob", "hunter2"),
    ])
    out = nsscrypt.decrypt_profile(key4, logins, "")
    assert out == [
        {"hostname": "https://site.htb", "user": "admin", "password": "P@ssw0rd!"},
        {"hostname": "https://autre.htb", "user": "bob", "password": "hunter2"},
    ]


def test_decrypt_profile_key4_with_primary_password(tmp_path):
    key4 = tmp_path / "key4.db"
    logins = tmp_path / "logins.json"
    master = build_key4_db(key4, password="correct horse", algo="aes")
    build_logins_json(logins, master, [("https://a.htb", "root", "toor")])
    with pytest.raises(nsscrypt.WrongPassword):
        nsscrypt.decrypt_profile(key4, logins, "")
    with pytest.raises(nsscrypt.WrongPassword):
        nsscrypt.decrypt_profile(key4, logins, "mauvais")
    out = nsscrypt.decrypt_profile(key4, logins, "correct horse")
    assert out == [{"hostname": "https://a.htb", "user": "root", "password": "toor"}]


def test_decrypt_profile_enc_type_0_is_plain_base64(tmp_path):
    """Vu par Mathys sur un profil HTB : encType 0, juste du base64, sans aucun chiffrement."""
    key4 = tmp_path / "key4.db"
    logins = tmp_path / "logins.json"
    master = build_key4_db(key4)
    build_logins_json(logins, master, [("https://x.htb", "user", "pwd123")], enc_type=0)
    out = nsscrypt.decrypt_profile(key4, logins, "")
    assert out == [{"hostname": "https://x.htb", "user": "user", "password": "pwd123"}]


def test_decrypt_profile_unicode_password(tmp_path):
    key4 = tmp_path / "key4.db"
    logins = tmp_path / "logins.json"
    master = build_key4_db(key4, algo="aes")
    build_logins_json(logins, master, [("https://é.htb", "ùser", "mötdepassé€")])
    out = nsscrypt.decrypt_profile(key4, logins, "")
    assert out == [{"hostname": "https://é.htb", "user": "ùser", "password": "mötdepassé€"}]


def test_decrypt_profile_bad_entry_does_not_block_others(tmp_path):
    key4 = tmp_path / "key4.db"
    logins = tmp_path / "logins.json"
    master = build_key4_db(key4)
    build_logins_json(logins, master, [("https://ok.htb", "a", "b")])
    import json as json_mod
    data = json_mod.loads(logins.read_text())
    data["logins"].append({"hostname": "https://corrompu.htb",
                           "encryptedUsername": "pas de base64 valable !!",
                           "encryptedPassword": "non plus", "encType": 1})
    logins.write_text(json_mod.dumps(data))
    out = nsscrypt.decrypt_profile(key4, logins, "")
    assert {"hostname": "https://ok.htb", "user": "a", "password": "b"} in out
    assert any("error" in e for e in out)


def test_decrypt_profile_no_logins(tmp_path):
    key4 = tmp_path / "key4.db"
    logins = tmp_path / "logins.json"
    master = build_key4_db(key4)
    build_logins_json(logins, master, [])
    assert nsscrypt.decrypt_profile(key4, logins, "") == []


def test_decrypt_profile_rejects_unrecognized_files(tmp_path):
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_text("x")
    b.write_text("y")
    with pytest.raises(nsscrypt.UnrecognizedProfile):
        nsscrypt.decrypt_profile(a, b, "")


# ── key3.db / signons.sqlite (vieux profils) ─────────────────────────────────────────────────

def test_decrypt_profile_key3_signons_sqlite(tmp_path):
    key3 = tmp_path / "key3.db"
    signons = tmp_path / "signons.sqlite"
    master = build_key3_db(key3, password="")
    build_signons_sqlite(signons, master, [("https://vieux.htb", "legacy", "ancien-mdp")])
    out = nsscrypt.decrypt_profile(key3, signons, "")
    assert out == [{"hostname": "https://vieux.htb", "user": "legacy", "password": "ancien-mdp"}]


def test_cle_key3_qui_commence_par_un_octet_nul(tmp_path):
    """La clé est rangée comme un nombre : une fois sur 256, son premier octet est 0 et le nombre l'oublie."""
    key3, signons = tmp_path / "key3.db", tmp_path / "signons.sqlite"
    master = build_key3_db(key3, master_key=b"\0\0" + bytes(range(1, 23)))
    build_signons_sqlite(signons, master, [("https://vieux.htb", "legacy", "ancien-mdp")])
    assert nsscrypt.decrypt_profile(key3, signons, "")[0]["password"] == "ancien-mdp"


def test_decrypt_profile_key3_with_primary_password(tmp_path):
    key3 = tmp_path / "key3.db"
    signons = tmp_path / "signons.sqlite"
    master = build_key3_db(key3, password="hunter2")
    build_signons_sqlite(signons, master, [("https://vieux.htb", "legacy", "ancien-mdp")])
    with pytest.raises(nsscrypt.WrongPassword):
        nsscrypt.decrypt_profile(key3, signons, "")
    out = nsscrypt.decrypt_profile(key3, signons, "hunter2")
    assert out[0]["password"] == "ancien-mdp"


def test_legacy_db_rejects_garbage(tmp_path):
    p = tmp_path / "key3.db"
    p.write_bytes(b"\x00" * 4096)
    assert nsscrypt.classify(p) is None


# ── Primary Password : vérification seule et cassage par wordlist ────────────────────────────

def test_check_password(tmp_path):
    key4 = tmp_path / "key4.db"
    build_key4_db(key4, password="monmotdepasse", algo="3des")
    assert nsscrypt.check_password(key4, "monmotdepasse") is True
    assert nsscrypt.check_password(key4, "faux") is False
    assert nsscrypt.check_password(key4, "") is False


def test_crack_wordlist_finds_password(tmp_path):
    key4 = tmp_path / "key4.db"
    build_key4_db(key4, password="hunter2", algo="aes")
    wordlist = tmp_path / "rockyou.txt"
    wordlist.write_text("123456\npassword\nhunter2\nqwerty\n")
    assert nsscrypt.crack_wordlist(key4, wordlist) == "hunter2"


def test_crack_wordlist_not_found(tmp_path):
    key4 = tmp_path / "key4.db"
    build_key4_db(key4, password="secretquinestpasdanslaliste")
    wordlist = tmp_path / "wl.txt"
    wordlist.write_text("123456\npassword\n")
    assert nsscrypt.crack_wordlist(key4, wordlist) is None


# ── scan_loot : regroupement par contenu ──────────────────────────────────────────────────────

def test_scan_loot_groups_by_content_even_when_renamed(tmp_path):
    loot = tmp_path / "loot"
    loot.mkdir()
    master = build_key4_db(loot / "key4-2.db")              # nom de doublon, comme le donnerait loot.save()
    build_logins_json(loot / "logins-2.json", master, [("https://a.htb", "u", "p")])
    (loot / "notes.txt").write_text("rien à voir")
    groups = nsscrypt.scan_loot(loot)
    assert groups["key4"] == ["key4-2.db"]
    assert groups["logins_json"] == ["logins-2.json"]
    assert groups["key3"] == [] and groups["signons_sqlite"] == []


def test_scan_loot_missing_dir(tmp_path):
    groups = nsscrypt.scan_loot(tmp_path / "pas-la")
    assert all(v == [] for v in groups.values())


def test_crack_wordlist_key3(tmp_path):
    key3 = tmp_path / "key3.db"
    build_key3_db(key3, password="vieux-mdp")
    wordlist = tmp_path / "wl.txt"
    wordlist.write_text("azerty\nvieux-mdp\n")
    assert nsscrypt.crack_wordlist(key3, wordlist) == "vieux-mdp"


def test_schema_illisible(tmp_path):
    """Le message d'erreur de SQLite reprend les octets abîmés, et Python échoue à le décoder."""
    signons = tmp_path / "signons.sqlite"
    build_signons_sqlite(signons, bytes(24), [])
    signons.write_bytes(signons.read_bytes().replace(b"CREATE TABLE moz_logins", b"CREATE \xffABLE moz_logins"))
    assert nsscrypt.classify(signons) is None
