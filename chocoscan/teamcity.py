"""
Mots de passe enregistrés dans la configuration de TeamCity (dépôts Git, connexions, paramètres).

Sans clé personnalisée, TeamCity les « brouille » : 3DES avec une clé fixe, la même partout. JetBrains le dit
dans sa documentation (Security Notes) : qui lit le dossier de données lit ces mots de passe. C'est le même cas
que les GPP (voir gpp.py).

    <param name="secure:password" value="zxx…" />       config/projects/<projet>/vcsRoots/*.xml
    {"<id>": "zxx…"}                                     config/projects/<projet>/pluginData/secure/credentials.json
"""

from __future__ import annotations

import html
import re

from cryptography.hazmat.primitives.ciphers import Cipher, modes

from chocoscan.nsscrypt import TripleDES

KEY = bytes.fromhex("3d160b396e59ecff00636f883704f70a0b2d47a7159d3633")

_VALUE = re.compile(r"(?<![0-9A-Za-z])zxx((?:[0-9a-fA-F]{16}){1,64})(?![0-9A-Za-z])")
_USER = re.compile(r'(?i)<param\b[^<>]{0,200}?\bname="(?:[\w.\-]{0,60}[:.])?(?:user(?:name)?|login)"[^<>]{0,200}?\bvalue="([^"%<>]{1,200})"')
_GREP = re.compile(r'((?:[A-Za-z]:)?[^:<>"]{1,400}\.(?:xml|json|properties)):')         # « fichier:ligne » de grep et findstr


def unscramble(value: str) -> str | None:
    """Le mot de passe en clair, ou None (autre valeur, ou serveur avec une clé personnalisée)."""
    m = _VALUE.fullmatch((value or "").strip())
    if not m:
        return None
    dec = Cipher(TripleDES(KEY), modes.ECB()).decryptor()
    data = dec.update(bytes.fromhex(m[1])) + dec.finalize()
    pad = data[-1]                                      # bourrage PKCS5 : il trahit une autre clé
    if not 1 <= pad <= 8 or data[-pad:] != bytes([pad]) * pad:
        return None
    try:
        plain = data[:-pad].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return plain if plain and plain.isprintable() else None


def _blocks(text: str):
    """Un bloc par élément XML, et par fichier quand plusieurs se suivent (cat, grep, findstr)."""
    file, block = "", []
    for line in text.splitlines():
        m = _GREP.match(line)
        here = m[1] if m else ""
        if block and (here != file or "<?xml" in line):
            yield "\n".join(block)
            block = []
        file = here
        block.append(line)
        if line.lstrip().startswith("</"):
            yield "\n".join(block)
            block = []
    yield "\n".join(block)


def accounts(text: str) -> list[tuple[str, str]]:
    """`(compte, mot de passe)` de chaque valeur « zxx… » lisible. Le compte est celui du même élément, ou vide."""
    out: list[tuple[str, str]] = []
    if "zxx" not in text:
        return out
    for block in _blocks(text):
        users = list(_USER.finditer(block)) if "zxx" in block else []
        for m in _VALUE.finditer(block):
            plain = unscramble(m[0])
            if plain is None:
                continue
            near = min(users, key=lambda u: abs(u.start() - m.start()), default=None)
            found = (html.unescape(near[1]) if near else "", plain)
            if found not in out:
                out.append(found)
    return out
