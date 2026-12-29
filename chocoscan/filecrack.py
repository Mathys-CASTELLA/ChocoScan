"""
Détection du type d'un fichier protégé et recherche du bon convertisseur « *2john »,
pour l'outil intégré « chocoscan crack-file » : clé privée SSH, archive .zip,
base KeePass (.kdbx), document Office (legacy .doc/.xls/.ppt ou .docx/.xlsx/.pptx
protégé par mot de passe), PDF, volume LUKS.

Ces convertisseurs (ssh2john, zip2john, keepass2john, office2john, pdf2john, luks2john…)
viennent du paquet « john » en version « jumbo » (fourni tel quel par Kali ; ailleurs,
les scripts peuvent être récupérés depuis le dépôt openwall/john). ChocoScan ne les
réimplémente pas : il les cherche dans le PATH et explique quoi installer s'ils manquent.

VeraCrypt n'est pas dans cette liste de détection : un volume VeraCrypt est conçu pour
être indiscernable de données aléatoires (déni plausible), donc rien dans ses octets ne
permet de le reconnaître automatiquement. Il reste utilisable via `--kind veracrypt`
(forcé), qui marche aussi pour corriger un fichier mal détecté.
"""

from __future__ import annotations

import shutil
from pathlib import Path

# kind -> (libellé, noms de binaires à essayer dans l'ordre)
KINDS: dict[str, tuple[str, tuple[str, ...]]] = {
    "ssh": ("clé privée SSH", ("ssh2john", "ssh2john.py")),
    "zip": ("archive .zip", ("zip2john",)),
    "keepass": ("base KeePass (.kdbx)", ("keepass2john",)),
    "office": ("document Office (.doc/.docx/.xls/.xlsx/.ppt/.pptx)", ("office2john", "office2john.py")),
    "pdf": ("PDF", ("pdf2john", "pdf2john.pl", "pdf2john.py")),
    "luks": ("volume LUKS", ("luks2john",)),
    "veracrypt": ("volume VeraCrypt (type forcé, non auto-détecté)", ("veracrypt2john", "VeraCrypt2John.py", "veracrypt2john.py")),
}

# Signature OLE2/CFB : legacy .doc/.xls/.ppt (protégé ou non) ET .docx/.xlsx/.pptx
# protégé par mot de passe (Office les enveloppe dans un conteneur CFB chiffré). Un CFB
# non chiffré fait échouer office2john proprement (message « pas de hash » existant).
_CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_LUKS_MAGIC = b"LUKS\xba\xbe"                   # identique pour l'en-tête LUKS1 et LUKS2


def detect_kind(path: Path) -> str | None:
    """Sniffe les premiers octets du fichier. None si le type n'est pas reconnu."""
    try:
        with path.open("rb") as f:
            head = f.read(64)
    except OSError:
        return None
    if head.startswith(b"-----BEGIN ") and b"PRIVATE KEY" in head:
        return "ssh"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if head[:4] == b"\x03\xd9\xa2\x9a":        # signature KDBX (0x9AA2D903, petit-boutiste)
        return "keepass"
    if head[:8] == _CFB_MAGIC:
        return "office"
    if head[:5] == b"%PDF-":
        return "pdf"
    if head[:6] == _LUKS_MAGIC:
        return "luks"
    return None


def label(kind: str) -> str:
    return KINDS[kind][0]


def converter_names(kind: str) -> tuple[str, ...]:
    return KINDS[kind][1]


def find_converter(kind: str, path_env: str | None = None) -> str | None:
    """Chemin du binaire *2john pour ce type, ou None s'il manque."""
    for candidate in converter_names(kind):
        found = shutil.which(candidate, path=path_env)
        if found:
            return found
    return None
