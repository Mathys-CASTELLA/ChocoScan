"""Décodeur : mot de passe de session Roundcube, chiffré ici comme le fait Roundcube."""

import base64
import shutil
import subprocess

import pytest

from chocoscan import codec

KEY = "abcdefghijklmnopqrstuvwx"       # 24 caractères : DES-EDE3-CBC


def _encrypt(password: str) -> str:
    """Même format que `rcube::encrypt()` : IV (8 octets) + chiffré, en base64."""
    iv = b"12345678"
    out = subprocess.run(["openssl", "enc", "-des-ede3-cbc", "-K", KEY.encode().hex(), "-iv", iv.hex()],
                         input=password.encode(), capture_output=True, check=True).stdout
    return base64.b64encode(iv + out).decode()


pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl absent")


def test_encrypted_field_alone_is_decrypted():
    assert codec.transform("roundcube", _encrypt("Winter2024!"), secret=KEY)["output"] == "Winter2024!"


def test_whole_session_line_gives_password_and_username():
    enc = _encrypt("Winter2024!")
    session = f'language|s:5:"en_US";username|s:5:"carol";password|s:{len(enc)}:"{enc}";'
    res = codec.transform("roundcube", session, secret=KEY)
    assert res["output"] == "Winter2024!"
    assert res["notes"] == ["Utilisateur : carol"]


def test_base64_wrapped_session_is_also_accepted():
    enc = _encrypt("hunter2xx")
    session = f'username|s:3:"bob";password|s:{len(enc)}:"{enc}";'
    res = codec.transform("roundcube", base64.b64encode(session.encode()).decode(), secret=KEY)
    assert res["output"] == "hunter2xx" and res["notes"] == ["Utilisateur : bob"]


def test_wrong_key_length_is_explained():
    with pytest.raises(ValueError, match="24"):
        codec.transform("roundcube", "AAAA", secret="trop court")


def test_wrong_key_is_rejected_not_garbage():
    enc = _encrypt("Winter2024!")
    with pytest.raises(ValueError):
        codec.transform("roundcube", enc, secret="zzzzzzzzzzzzzzzzzzzzzzzz")


def test_session_without_password_field_is_explained():
    with pytest.raises(ValueError, match="password"):
        codec.transform("roundcube", 'username|s:3:"bob";', secret=KEY)
