"""Atelier JWT : alg=none, préparation du cassage, et forge avec un secret connu."""

import base64
import hmac
import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from chocoscan import codec
from chocoscan.server import create_app

H = {"X-Token": "t"}


def _b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def make_token(secret: str = "s3cret", alg: str = "HS256", **payload) -> str:
    signing = f"{_b64({'alg': alg, 'typ': 'JWT'})}.{_b64({'sub': 'bob', **payload})}"
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    sig = hmac.new(secret.encode(), signing.encode(), digest).digest()
    return f"{signing}.{base64.urlsafe_b64encode(sig).rstrip(b'=').decode()}"


def test_alg_none_variants_have_no_signature_and_keep_the_payload():
    variants = codec.jwt_none_variants(make_token())
    assert {v["alg"] for v in variants} == {"none", "None", "NONE", "nOnE"}
    for v in variants:
        head, body, *rest = v["token"].split(".")
        assert json.loads(base64.urlsafe_b64decode(body + "==")) == {"sub": "bob"}
        assert rest in ([], [""])                         # pas de troisième partie, ou vide
    assert any(v["note"].startswith("avec point final") for v in variants)


def test_crack_command_refuses_a_non_hmac_algorithm():
    rs_token = f"{_b64({'alg': 'RS256', 'typ': 'JWT'})}." + make_token().split(".", 1)[1]
    with pytest.raises(ValueError, match="RS256"):
        codec.jwt_crack_command(rs_token)


@pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
def test_crack_command_uses_the_only_jwt_mode_of_hashcat(alg):
    """16600 et 16700 existent, mais ce sont Electrum et FileVault : hashcat y refuse un JWT."""
    cmd = codec.jwt_crack_command(make_token(alg=alg))
    assert cmd["mode"] == 16500 and "hashcat -m 16500 jwt.txt" in cmd["cmd"]


def test_forge_with_known_secret_changes_the_payload_and_verifies():
    tok = make_token()
    forged = codec.jwt_forge(tok, "s3cret", '{"sub": "admin", "role": "admin"}')["token"]
    head_b64, body_b64, sig_b64 = forged.split(".")
    assert json.loads(base64.urlsafe_b64decode(body_b64 + "==")) == {"sub": "admin", "role": "admin"}
    expected = hmac.new(b"s3cret", f"{head_b64}.{body_b64}".encode(), hashlib.sha256).digest()
    assert base64.urlsafe_b64decode(sig_b64 + "==") == expected


def test_forge_can_switch_algorithm_for_rs256_to_hs256_confusion():
    tok = make_token(alg="HS256")
    rs_header = _b64({"alg": "RS256", "typ": "JWT"})
    tok = rs_header + "." + tok.split(".")[1] + "." + tok.split(".")[2]
    forged = codec.jwt_forge(tok, "-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----", alg="HS256")["token"]
    head = json.loads(base64.urlsafe_b64decode(forged.split(".")[0] + "=="))
    assert head["alg"] == "HS256"


def test_forge_without_secret_or_bad_payload_is_refused():
    tok = make_token()
    with pytest.raises(ValueError, match="(?i)secret"):
        codec.jwt_forge(tok, "", "")
    with pytest.raises(ValueError, match="(?i)payload"):
        codec.jwt_forge(tok, "x", "{not json")


def test_codec_endpoint_exposes_the_three_jwt_operations():
    with TestClient(create_app("t")) as client:
        tok = make_token()
        r = client.post("/api/codec", headers=H, json={"op": "jwt_none", "text": tok})
        assert r.status_code == 200 and len(r.json()["variants"]) == 5
        r = client.post("/api/codec", headers=H, json={"op": "jwt_crack", "text": tok})
        assert r.status_code == 200 and r.json()["mode"] == 16500
        r = client.post("/api/codec", headers=H,
                        json={"op": "jwt_forge", "text": tok, "secret": "s3cret", "payload": '{"sub": "x"}'})
        assert r.status_code == 200 and r.json()["token"].count(".") == 2
        r = client.post("/api/codec", headers=H, json={"op": "jwt_forge", "text": tok})
        assert r.status_code == 400
