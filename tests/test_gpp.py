"""Déchiffrement GPP cpassword (MS14-025 / CVE-2014-1812) : clé AES publique Microsoft."""

import base64
import shutil
import subprocess

import pytest

from chocoscan.gpp import GPP_KEY_HEX, decrypt_cpassword, find_cpasswords

needs_openssl = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl non installé")


def _encrypt(plain: str) -> str:
    """Reproduit ce que fait un contrôleur de domaine pour produire un cpassword, afin de
    fabriquer un vecteur de test sans dépendre d'une chaîne recopiée de mémoire."""
    pt = plain.encode("utf-16-le")
    pad = 16 - (len(pt) % 16)
    pt += bytes([pad]) * pad
    proc = subprocess.run(
        ["openssl", "enc", "-e", "-aes-256-cbc", "-K", GPP_KEY_HEX, "-iv", "0" * 32, "-nopad"],
        input=pt, capture_output=True)
    assert proc.returncode == 0, proc.stderr
    return base64.urlsafe_b64encode(proc.stdout).decode().rstrip("=")


def test_vrai_cpassword():
    """Celui de la machine HTB « Active » (retirée), écrit par un vrai contrôleur de domaine."""
    assert decrypt_cpassword("edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+ZGMeXOsQbCpZ3xUjTLfCuNH8pG5aSVYdYw/NglVmQ"
                             ) == "GPPstillStandingStrong2k18"


@needs_openssl
def test_decrypt_cpassword_round_trip():
    cp = _encrypt("Sup3rS3cr3t!")
    assert decrypt_cpassword(cp) == "Sup3rS3cr3t!"


@needs_openssl
def test_decrypt_cpassword_entree_invalide_renvoie_none():
    assert decrypt_cpassword("") is None
    assert decrypt_cpassword("pas du tout du base64 valide @@@@") is None


@needs_openssl
def test_find_cpasswords_extrait_user_et_mot_de_passe():
    cp = _encrypt("Ticket123!")
    xml = (f'<Groups><User name="active.htb\\SVC_TGS">'
           f'<Properties action="U" cpassword="{cp}" userName="active.htb\\SVC_TGS"/>'
           f'</User></Groups>')
    hits = find_cpasswords(xml)
    assert hits == [{"user": "active.htb\\SVC_TGS", "password": "Ticket123!"}]


def test_find_cpasswords_sans_cpassword_ne_trouve_rien():
    assert find_cpasswords("<Groups></Groups>") == []
    assert find_cpasswords("") == []
