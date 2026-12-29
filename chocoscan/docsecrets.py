"""
Identifiants écrits dans les fichiers rapatriés d'un partage (SMB, NFS, sauvegarde) :
texte, Word, Excel, PowerPoint, LibreOffice et PDF.

Les fichiers viennent de la cible : rien n'est exécuté, aucun XML n'est interprété (les
balises sont juste retirées), les liens symboliques ne sont pas suivis et tout est plafonné.
"""

from __future__ import annotations

import html
import json
import os
import re
import shutil
import subprocess
import zipfile
from itertools import islice
from pathlib import Path

from chocoscan import postexploit, teamcity

MAX_FILE = 5 * 1024 * 1024
MAX_FILES = 5000                          # une quinzaine de secondes de lecture
MAX_PARTS = 500                           # fichiers d'un document Word, Excel…
MAX_HITS = 100
OFFICE = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".odt", ".ods", ".odp"}
TAG = "[SECRET] "
HOST_TAG = "[HOTE] "
_LABEL = r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"(?i)(?<![a-z0-9._\-])({_LABEL}(?:\.{_LABEL}){{1,8}})(?![a-z0-9_\-])")
_LAB_TLD = frozenset({"htb", "thm", "vl", "lab"})

_WORD_PARTS = re.compile(r"^(?:word/(?:document|header\d*|footer\d*)|ppt/slides/slide\d+|content)\.xml$")
_SHEET = re.compile(r"^xl/worksheets/sheet\d+\.xml$")
_USER_HEAD = re.compile(r"(?i)^(?:user ?name|user|login|account|utilisateur|identifiant)s?$")
_PASS_HEAD = re.compile(r"(?i)^(?:(?:default|temporary|initial) )?(?:password|passwd|pass|pwd|mot de passe)s?$")
_SENTENCE = re.compile(r"(?i)\b(?:pass(?:word|code)[ \t]+(?:is|set to)|mot de passe[ \t]+est)\b[ \t]*(?::[ \t]*)?[\"']?([^\s\"'<>]{6,64})")


def hostnames(text: str, domain: str = "") -> set[str]:
    """Noms d'hôte d'un texte, candidats pour `/etc/hosts`. Seuls sont gardés les noms d'un TLD de
    lab (.htb, .thm…) et ceux du domaine de la cible : un lien vers un site public ou un fichier
    « config.local.php » n'ont rien à faire dans le fichier hosts."""
    domain = domain.lower().rstrip(".")
    found = (m.group(1).lower() for m in _HOST.finditer(text))
    return {h for h in found if h.rsplit(".", 1)[-1] in _LAB_TLD
            or (domain and (h == domain or h.endswith(f".{domain}")))}


def pdftotext() -> str | None:
    return shutil.which("pdftotext")


def _empty_cells(cell: re.Match) -> str:
    repeated = re.search(r'number-columns-repeated="(\d{1,2})"', cell[1])
    return "\t" * int(repeated[1] if repeated else 1)


def _plain(xml: str) -> str:
    """Le texte d'un XML bureautique, une ligne par paragraphe, les cellules séparées par une tabulation."""
    # Une cellule vide garde sa colonne ; Calc écrit « number-columns-repeated » pour celles qui se suivent
    xml = re.sub(r"<table:table-cell\b([^<>]*)/>", _empty_cells, xml)
    xml = re.sub(r"(?:</(?:w:p|text:p)>|<(?:w|text):p\b[^<>]*/>)\s*</(?:w:tc|table:table-cell)>", "\t", xml)
    xml = re.sub(r"</(?:w:p|w:tr|a:p|text:p|text:h|table:table-row)>", "\n", xml)
    return html.unescape(re.sub(r"<[^<>]*>", "", xml))


def _column(ref: str) -> int:
    n = 0
    for c in ref:
        n = n * 26 + ord(c) - 64
    return n - 1


def _sheet(xml: str, shared: list[str]) -> str:
    """Les lignes d'une feuille Excel, chaque cellule à sa colonne (les cellules vides sont absentes du XML).
    Découpage par balises fermantes : un XML piégé, sans fin de cellule, reste lu en un seul passage."""
    lines = []
    for row in xml.split("</row>")[:-1]:
        cells: list[str] = []
        for chunk in row.split("</c>")[:-1]:
            attrs, _, body = chunk[max(chunk.rfind("<c "), chunk.rfind("<c>"), 0):].partition(">")
            m = re.search(r"<(?:v|t)\b[^<>]*>([^<]*)<", body)
            value = m.group(1) if m else ""
            if 't="s"' in attrs and value.isdecimal() and len(value) < 8:
                value = shared[int(value)] if int(value) < len(shared) else ""
            ref = re.search(r'\br="([A-Z]{1,3})\d', attrs)
            if ref:
                cells += [""] * min(_column(ref.group(1)) - len(cells), 200)
            cells.append(html.unescape(value))
        lines.append("\t".join(cells))
    return "\n".join(lines)


def _office(path: Path) -> str:
    with zipfile.ZipFile(path) as z:
        def read(name: str) -> str:
            with z.open(name) as f:                       # plafond : une archive piégée ne remplit pas la mémoire
                return f.read(MAX_FILE).decode("utf-8", errors="replace")

        names = z.namelist()[:MAX_PARTS]
        shared = []
        if "xl/sharedStrings.xml" in names:
            shared = [_plain(s).strip() for s in read("xl/sharedStrings.xml").split("</si>")[:-1]]
        parts: list[str] = []
        for name in names:
            if sum(map(len, parts)) >= MAX_FILE:
                break
            if _SHEET.match(name):
                parts.append(_sheet(read(name), shared))
            elif _WORD_PARTS.match(name):
                parts.append(_plain(read(name)))
    return "\n".join(parts)[:MAX_FILE]


def _text(path: Path) -> str:
    """Le texte d'un fichier, "" s'il est binaire, trop gros ou illisible."""
    suffix = path.suffix.lower()
    try:
        if path.stat().st_size > MAX_FILE:
            return ""
        if suffix in OFFICE:
            return _office(path)
        if suffix == ".pdf":
            tool = pdftotext()
            if not tool:
                return ""
            done = subprocess.run([tool, "-q", "-layout", "-l", "50", str(path.resolve()), "-"],
                                  capture_output=True, timeout=30)
            return done.stdout[:MAX_FILE].decode("utf-8", errors="replace")
        data = path.read_bytes()[:MAX_FILE]
    except Exception:               # chiffré, coupé, corrompu, piégé : un fichier illisible n'arrête pas les autres
        return ""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if b"\x00" in data:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:                      # Bloc-notes d'un Windows français : « é » sur un octet
        return data.decode("cp1252", errors="replace")


def _table_accounts(text: str):
    """`(login, mot de passe)` d'un tableau dont l'en-tête nomme les deux colonnes."""
    columns = None
    for line in text.splitlines():
        line = line.strip()
        if "\t" not in line and "  " not in line:            # une seule colonne : presque toutes les lignes
            columns = None
            continue
        cells = [c.strip() for c in re.split(r"\t| {2,}", line)]
        user = next((i for i, c in enumerate(cells) if _USER_HEAD.match(c)), None)
        password = next((i for i, c in enumerate(cells) if _PASS_HEAD.match(c)), None)
        if user is not None and password is not None:
            columns = (user, password)
        elif columns and len(cells) > max(columns) and all(cells[i] for i in columns):
            yield cells[columns[0]], cells[columns[1]]
        else:
            columns = None


def _sentence_passwords(text: str):
    """« Your temporary password is: X » : seulement si X a l'air d'un mot de passe."""
    for m in _SENTENCE.finditer(text):
        value = m.group(1).rstrip(".,;)")
        if len(value) >= 6 and re.search(r"[0-9!@#$%^&*_+=]", value):
            yield value


def scan_text(text: str) -> list[tuple[str, str, str]]:
    """`(utilisateur, secret, type)` : mots de passe et hashes d'un document."""
    out: list[tuple[str, str, str]] = []
    seen: set[str] = set()

    def add(user: str, secret: str, kind: str = "mot de passe") -> None:
        # un « mot de passe » qui commence par $, % ou < est une variable ou un modèle, pas une valeur
        if secret and secret not in seen and (kind == "hash" or not secret.startswith(("$", "%", "<"))):
            seen.add(secret)
            out.append((user, secret, kind))

    for user, secret in teamcity.accounts(text):            # relu en clair : c'est une valeur, même si elle commence par $
        seen.add(secret)
        out.append((user, secret, "mot de passe"))
    for user, secret in _table_accounts(text):
        add(user, secret)
    for c in postexploit.findings_to_creds(postexploit.scan_secrets(text)):
        if c["kind"] in ("mot de passe", "hash"):
            # sans login apparié, l'identifiant d'une ligne « Password: x » est le nom du champ
            user = "" if re.fullmatch(r"(?i)[\w.\-]*(?:password|passwd|pass|pwd)", c["user"]) else c["user"]
            add(user, c["secret"], c["kind"])
    sentences = list(_sentence_passwords(text))
    user = postexploit.login_finder(text)("password") if sentences else ""
    for secret in sentences:
        add(user, secret)
    return out


def files_in(root: Path):
    """Fichiers lisibles d'un dossier, triés, sans suivre les liens."""
    if root.is_file():
        yield root
        return
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(names):
            path = Path(folder) / name
            try:
                readable = not path.is_symlink() and path.is_file()   # un lien du partage pourrait viser ta machine
            except OSError:                                # NFS : dossier listé, mais interdit d'accès
                continue
            if readable:
                yield path


def scan_path(root: Path, files: list[Path] | None = None, hosts: set[str] | None = None,
              domain: str = "") -> list[dict]:
    """Mots de passe et hashes des fichiers d'un dossier : `{file, user, secret, kind}`.
    `hosts`, si fourni, est complété avec les noms d'hôte mentionnés dans ces mêmes fichiers."""
    root = Path(root)
    hits: list[dict] = []
    for count, path in enumerate(files if files is not None else files_in(root)):
        if count >= MAX_FILES or (len(hits) >= MAX_HITS and hosts is None):
            break
        text = _text(path)
        rel = path.relative_to(root).as_posix() if path != root else path.name
        if len(hits) < MAX_HITS:
            for user, secret, kind in scan_text(text):
                hits.append({"file": rel, "user": user, "secret": secret, "kind": kind})
        if hosts is not None:
            hosts |= hostnames(text, domain)
    return hits[:MAX_HITS]


def report(hits: list[dict], hosts: set[str] | frozenset[str] = frozenset()) -> None:
    """Une ligne JSON par identifiant et par nom d'hôte : relues par ChocoScan (Identifiants, /etc/hosts)."""
    for hit in hits:
        print(TAG + json.dumps(hit, ensure_ascii=False), flush=True)
    for host in sorted(hosts):
        print(HOST_TAG + host, flush=True)


def cmd_secrets(args) -> None:
    root = Path(args.folder)
    if not root.exists():
        raise SystemExit(f"Dossier introuvable : {root}")
    files = list(islice(files_in(root), MAX_FILES + 1))
    hosts: set[str] = set()
    hits = scan_path(root, files=files[:MAX_FILES], hosts=hosts)
    report(hits, hosts)
    print(f"[+] {len(hits)} mot(s) de passe ou hash(es) trouvé(s) dans {root}" if hits
          else f"Aucun mot de passe reconnu dans {root}", flush=True)
    if hosts:
        print(f"[+] {len(hosts)} nom(s) d'hôte mentionné(s) : " + ", ".join(sorted(hosts)[:15]), flush=True)
    if len(files) > MAX_FILES:
        print(f"[!] Seuls les {MAX_FILES} premiers fichiers ont été lus : relance sur un sous-dossier "
              "pour la suite.", flush=True)
    if len(hits) >= MAX_HITS:
        print(f"[!] Affichage arrêté à {MAX_HITS} trouvailles : relance sur un sous-dossier pour voir les autres.", flush=True)
    if not pdftotext():
        print("PDF non lus : installe poppler-utils (pdftotext).", flush=True)


def add_parsers(sub) -> None:
    p = sub.add_parser("secrets", help="Cherche des mots de passe dans un dossier (partage monté, butin) : "
                                       "texte, Word, Excel, PDF")
    p.add_argument("folder", help="dossier ou fichier à fouiller")
    p.set_defaults(func=cmd_secrets)
