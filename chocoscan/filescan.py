"""
Outil intégré « chocoscan file-scan » : dit ce qu'est un fichier (par son contenu, pas son nom) et ce qu'il cache.

- capture réseau : identifiants en clair, hashes NetNTLM, fichiers transférés (pcap.py) ;
- image, son : commentaires, données ajoutées après la fin, bits de poids faible, hauteur truquée, steghide ;
- programme : protections (NX, PIE, canari…), fonctions dangereuses, chaînes intéressantes ;
- archive, document, texte : contenu, mots de passe.

Le fichier est seulement lu, jamais exécuté. Les identifiants sortent en lignes [SECRET], les noms d'hôte en
[HOTE] (docsecrets.py) et le reste en [PISTE] {json}, relus par parsers/pistes.py.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import io
import json
import re
import shlex
import shutil
import sqlite3
import string
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

from chocoscan import docsecrets, loot, pcap
from chocoscan.postexploit import LAB_FLAG

HINT_TAG = "[PISTE] "
SOURCE = "fichier"
MAX_READ = 300 * 1024 * 1024
MAX_PIXELS = 60_000_000
MAX_LSB = 4_000_000                        # pixels lus pour les bits faibles
MAX_HEIGHT = 10_000

_NAME = rb"(?i:(?<![a-z0-9])(?:[a-z]{0,12}ctf|htb|rm|thm|flag|root-?me))"
_BODY = rb"[\x20-\x7a\x7c\x7e]{3,150}\}"
FLAG = re.compile(_NAME + rb"\{" + _BODY)
# Chercher d'abord l'accolade, puis lire le nom devant : cent fois plus rapide que de tester un nom à chaque octet.
# [befgm] : la dernière lettre des noms connus.
_BRACES = re.compile(rb"\{(?<=[A-Z0-9befgm]\{)" + _BODY)
_BRACES_16 = re.compile(rb"\{\0(?:[\x20-\x7a\x7c\x7e]\0){3,150}\}\0")
_NAME_16 = re.compile(rb"(?:[\x20-\x7a]\0){0,17}\Z")
_NAMED = re.compile(_NAME + rb"\Z")
_LAB = re.compile(LAB_FLAG.encode())                                    # `DANTE{…}`, `JET{…}`
_CAPITALS = re.compile(rb"[A-Z][A-Z0-9]{1,15}\Z")
_ROT13 = bytes.maketrans(string.ascii_letters.encode(), codecs.encode(string.ascii_letters, "rot13").encode())
_B64 = re.compile(rb"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX = re.compile(rb"(?:[0-9a-fA-F]{2}){6,}")

# (signature, position, type)
MAGIC = [
    (b"\x89PNG\r\n\x1a\n", 0, "png"), (b"\xff\xd8\xff", 0, "jpeg"), (b"GIF87a", 0, "gif"), (b"GIF89a", 0, "gif"),
    (b"\x7fELF", 0, "elf"), (b"PK\x03\x04", 0, "zip"), (b"PK\x05\x06", 0, "zip"), (b"\x1f\x8b\x08", 0, "gzip"),
    (b"BZh", 0, "bzip2"), (b"\xfd7zXZ\0", 0, "xz"), (b"7z\xbc\xaf\x27\x1c", 0, "7z"), (b"Rar!\x1a\x07", 0, "rar"),
    (b"ustar", 257, "tar"), (b"%PDF-", 0, "pdf"), (b"SQLite format 3\0", 0, "sqlite"), (b"ElfFile\0", 0, "evtx"),
    (b"regf", 0, "registre"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "ole"), (b"\x03\xd9\xa2\x9a", 0, "keepass"),
    (b"LUKS\xba\xbe", 0, "luks"), (b"-----BEGIN ", 0, "pem"), (b"\xca\xfe\xba\xbe", 0, "class"),
    (b"MDMP", 0, "minidump"), (b"PAGEDU", 0, "crash"), (b"OggS", 0, "ogg"), (b"ID3", 0, "mp3"), (b"fLaC", 0, "flac"),
    (b"NTFS    ", 3, "disque"), (b"\x53\xef", 1080, "disque"), (b"EVF\x09", 0, "disque"), (b"BM", 0, "bmp"), (b"MZ", 0, "pe"),
]
LABELS = {
    "png": "image PNG", "jpeg": "image JPEG", "gif": "image GIF", "bmp": "image BMP", "wav": "son WAV", "elf": "programme Linux (ELF)",
    "pe": "programme Windows (PE)", "zip": "archive ZIP", "gzip": "archive gzip", "bzip2": "archive bzip2", "xz": "archive xz",
    "7z": "archive 7-Zip", "rar": "archive RAR", "tar": "archive tar", "pdf": "document PDF", "sqlite": "base SQLite",
    "evtx": "journal d'événements Windows", "registre": "ruche du registre Windows", "ole": "ancien document Office ou protégé",
    "keepass": "base KeePass", "luks": "volume chiffré LUKS", "pem": "clé ou certificat", "class": "classe Java",
    "minidump": "mémoire d'un processus Windows", "crash": "mémoire d'un Windows entier", "ogg": "son Ogg", "mp3": "son MP3",
    "flac": "son FLAC", "disque": "image de disque", "capture": "capture réseau", "office": "document Office", "apk": "application Android",
    "jar": "programme Java (JAR)", "texte": "texte", "": "type inconnu",
}
EXT = {"jpeg": "jpg", "gzip": "gz", "bzip2": "bz2", "elf": "elf", "pe": "exe", "sqlite": "db", "texte": "txt", "": "bin", "office": "zip",
       "apk": "apk", "jar": "jar", "registre": "hiv", "ole": "doc", "disque": "img", "minidump": "dmp", "keepass": "kdbx", "capture": "pcap"}
# Ce qui se fait avec un autre outil : (titre, commande ou conseil)
NEXT = {
    "minidump": ("Mémoire d'un processus", "si c'est lsass : pypykatz lsa minidump {file}"),
    "crash": ("Mémoire d'un Windows entier", "vol -f {file} windows.pslist, puis windows.cmdline et windows.hashdump"),
    "disque": ("Image de disque", "fls -r {file} liste les fichiers, effacés compris (*) ; icat {file} NUMERO en sort un"),
    "evtx": ("Journal d'événements", "chainsaw hunt {file}, ou evtx_dump.py {file} pour tout lire en XML"),
    "registre": ("Ruche du registre", "SAM et SYSTEM ensemble donnent les hashes : outil « secretsdump (SAM + SYSTEM) » ; sinon regripper"),
    "keepass": ("Base KeePass", "bouton « Casser » de ce fichier, puis « Ouvrir une base KeePass »"),
    "luks": ("Volume chiffré", "bouton « Casser » de ce fichier"),
    "7z": ("Archive 7-Zip", "7z l {file} ; si elle demande un mot de passe : 7z2john {file}"),
    "rar": ("Archive RAR", "unrar l {file} ; si elle demande un mot de passe : rar2john {file}"),
    "class": ("Classe Java", "jadx {file} retrouve le code source"),
    "apk": ("Application Android", "jadx-gui {file} retrouve le code source"),
    "jar": ("Programme Java", "jadx-gui {file} retrouve le code source"),
}
ERRORS = (ValueError, IndexError, KeyError, struct.error, zlib.error, OSError, EOFError, RuntimeError, NotImplementedError,
          zipfile.BadZipFile, sqlite3.Error, MemoryError)


def clean(text: str, size: int = 300) -> str:
    """Affichable sans risque : un fichier piégé ne doit pas envoyer de séquence au terminal."""
    return "".join(c if c.isprintable() else "·" for c in text)[:size]


def identify(data: bytes) -> str:
    if pcap.is_capture(data[:12]):
        return "capture"
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    for sig, at, kind in MAGIC:
        if data[at:at + len(sig)] == sig:
            if kind == "bmp" and data[6:10] != b"\0\0\0\0":
                continue
            if kind == "pe" and data[(at := int.from_bytes(data[60:64], "little")):at + 4] != b"PE\0\0":
                continue
            return kind
    sample = data[:8192]
    if sample and sum(c < 9 or 13 < c < 32 for c in sample) == 0:
        return "texte"
    return ""


class Report:
    """Ce que l'analyse d'un fichier raconte : la console, et des lignes relues par ChocoScan."""

    def __init__(self, path: Path, name: str, out_dir: Path | None = None):
        self.path, self.name, self.out_dir = path, name, out_dir
        self.arg = shlex.quote(str(path))               # dans une commande à copier
        self.hints: list[dict] = []
        self.secrets: list[dict] = []
        self.hosts: set[str] = set()
        self.saved: list[Path] = []
        self._flags: set[str] = set()

    def say(self, text: str = "") -> None:
        print(clean(text, 1000), flush=True)

    def hint(self, title: str, detail: str = "", severity: str = "medium") -> None:
        title, detail = clean(title, 160), clean(detail, 1500)
        if any(h["title"] == title for h in self.hints):
            return
        self.hints.append({"title": title, "detail": detail, "severity": severity})
        print(f"[{'+' if severity in ('high', 'medium') else 'i'}] {title}" + (f" : {detail}" if detail else ""), flush=True)

    def secret(self, user: str, secret: str, kind: str = "mot de passe", **more) -> None:
        hit = {"file": self.name, "user": user, "secret": secret, "kind": kind, **more}
        if hit not in self.secrets:
            self.secrets.append(hit)

    def flags(self, data: bytes, where: str) -> None:
        for raw in find_flags(data):
            if raw not in self._flags and len(self._flags) < 20:
                self._flags.add(raw)
                self.hint(f"Flag : {raw}", where, "high")

    def save(self, name: str, data: bytes) -> Path | None:
        if self.out_dir is None or len(self.saved) >= pcap.MAX_FILES:
            return None
        self.out_dir.mkdir(parents=True, exist_ok=True)
        base = loot.safe_name(name)
        dest = self.out_dir / base
        for i in range(2, 1000):
            if not dest.exists() or dest.read_bytes() == data:
                break
            dest = self.out_dir / f"{Path(base).stem}-{i}{Path(base).suffix}"
        dest.write_bytes(data)
        dest.chmod(0o600)
        self.saved.append(dest)
        return dest

    def end(self) -> None:
        for h in self.hints:
            print(HINT_TAG + json.dumps({"source": SOURCE, "target": self.name, **h}, ensure_ascii=False), flush=True)
        docsecrets.report(self.secrets, self.hosts)


# ── Partout : flags, chaînes ──────────────────────────────────────────────────

def _printable(data: bytes) -> bool:
    return bool(data) and all(c in (9, 10, 13) or 32 <= c < 127 for c in data)


def find_flags(data: bytes) -> list[str]:
    """Flags en clair, ou cachés par un encodage simple : UTF-16, base64, hexadécimal, ROT13, texte à l'envers."""
    def search(text: bytes, labs: bool = True) -> list[bytes]:
        out = []
        for m in _BRACES.finditer(text):
            at = m.start()
            before = text[max(0, at - 17):at]                    # le nom, et l'octet d'avant
            if name := _NAMED.search(before):
                out.append(name[0] + m[0])
            elif labs and (name := _CAPITALS.search(before)) and (lab := _LAB.match(text, at - len(name[0]))):
                out.append(lab[0])
        return [f for f in out if not f.startswith(b"rm{")]      # « \rm{…} » en LaTeX

    found = search(data)
    small = data[:20 * 1024 * 1024]
    for m in _BRACES_16.finditer(small):
        found += search((_NAME_16.search(small, max(0, m.start() - 34), m.start())[0] + m[0])[::2])
    for m in _B64.finditer(small[:5 * 1024 * 1024]):
        raw = m[0].rstrip(b"=").replace(b"-", b"+").replace(b"_", b"/")
        for _ in range(3):                                       # base64 de base64
            try:
                raw = base64.b64decode(raw + b"=" * (-len(raw) % 4), validate=True)
            except (binascii.Error, ValueError):
                break
            if b"{" in raw:
                found += search(raw)
            raw = raw.strip().rstrip(b"=")
    for m in _HEX.finditer(small[:5 * 1024 * 1024]):
        found += search(binascii.unhexlify(m[0]))
    if b"{" in small and b"}" in small:
        found += search(small[::-1], labs=False)
        turned = [f for f in search(small.translate(_ROT13), labs=False) if not f.lower().startswith(b"rm{")]   # « ez{ » : trop courant
        found = [f for f in found if f.translate(_ROT13) not in turned] + turned                # `UGO{…}` n'est pas le labo UGO
    return list(dict.fromkeys(f.decode("latin-1") for f in found))


_STRING = re.compile(rb"[\x20-\x7e]{5,400}")
_STRING_16 = re.compile(rb"(?:[\x20-\x7e]\0){5,400}")
_WANTED = [
    ("mot de passe", re.compile(r"(?i)pass(?:word|wd|phrase)?\b|\bpwd\b|secret|api_?key|token|credential")),
    ("adresse", re.compile(r"(?i)(?:https?|ftp|ldap|smb|mysql|postgres|mongodb)://[^\s/]{3,}|\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("commande", re.compile(r"^(?:/bin/|/usr/bin/|/sbin/)[\w.\-]+|(?:cmd\.exe|powershell|/bin/sh|bash -)", re.I)),
    ("chemin", re.compile(r"^(?:/home/|/root/|/etc/|/opt/|/var/|/tmp/|C:\\Users\\)[\w./\\\-]{3,}")),
]
_NOISE = re.compile(r"(?i)w3\.org|schemas\.|xmlns|gnu\.org|openssl|\.debug|GCC|_ZN|crtstuff|bugs\.|mozilla\.org/MPL|digicert|verisign|"
                    r"microsoft\.com|sectigo|apache\.org|dynamic.string|string.token")


def interesting_strings(data: bytes, limit: int = 12) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    strings = [m[0].decode("ascii") for m in _STRING.finditer(data)]
    strings += [m[0][::2].decode("ascii") for m in _STRING_16.finditer(data)]
    for s in dict.fromkeys(strings):
        for label, pat in _WANTED:
            if pat.search(s) and not _NOISE.search(s):
                kept = out.setdefault(label, [])
                if len(kept) < limit:
                    kept.append(s.strip()[:160])
                break
    return out


def text_secrets(rep: Report, text: str) -> None:
    for user, secret, kind in docsecrets.scan_text(text)[:docsecrets.MAX_HITS]:
        if not re.match(r"[)\]};,]", secret):                     # suite d'une ligne de code, pas une valeur
            rep.secret(user, secret, kind)
    rep.hosts |= docsecrets.hostnames(text)


# ── Capture réseau ────────────────────────────────────────────────────────────

def scan_capture(rep: Report, data: bytes) -> None:
    cap = pcap.read(rep.path)
    if cap.wifi and not cap.conversations:
        rep.hint("Capture Wi-Fi", "Onglet Wi-Fi : « Convertir pour hashcat », puis casse la clé", "medium")
        return
    rep.say(f"{cap.packets} paquets, {len(cap.conversations)} conversations TCP"
            + (" (capture très longue : le début seulement)" if cap.truncated else ""))
    if cap.protocols:
        rep.say("Protocoles : " + ", ".join(f"{p} ({n})" for p, n in cap.protocols.most_common(12)))
    if cap.talkers:
        rep.say("Machines : " + ", ".join(ip for ip, _ in cap.talkers.most_common(12)))
    for hit in pcap.credentials(cap):
        kind = "Hash NetNTLM" if hit["kind"] == "hash" else "Mot de passe"
        shown = "" if hit["kind"] == "hash" else f" / {hit['secret']}"
        rep.hint(f"{kind} de {hit['user'] or '(sans nom)'} ({hit['service'] or 'port ' + str(hit['port'])}, {hit['host']}){shown}",
                 "Hash à casser depuis Identifiants" if hit["kind"] == "hash" else "", "high")
        rep.secret(hit["user"], hit["secret"], hit["kind"], service=hit["service"], host=hit["host"])
    names = pcap.dns_names(cap)
    if names:
        rep.hint(f"{len(names)} nom(s) demandé(s) au DNS", ", ".join(names[:40]), "info")
        rep.hosts |= docsecrets.hostnames(" ".join(names))
        long = [n for n in names if len(n.split(".")[0]) >= 30]
        if len(long) >= 3:
            rep.hint("Données sorties par le DNS", f"{len(long)} noms très longs, ex. {long[0]} : recolle les morceaux et décode-les")
    for conv in cap.conversations:
        rep.flags(conv.sent, "envoyé au " + f"{conv.server[0]}:{conv.server[1]}")
        rep.flags(conv.received, "reçu de " + f"{conv.server[0]}:{conv.server[1]}")
    for where, text in list(pcap.plain_texts(cap))[:200]:
        if where.rsplit(":", 1)[1] in ("21", "23", "25", "110", "143"):      # port du serveur : déjà lu par son protocole
            continue
        for user, secret, kind in docsecrets.scan_text(text)[:20]:
            rep.secret(user, secret, kind)
            rep.hint(f"{'Hash' if kind == 'hash' else 'Mot de passe'} dans un échange en clair", where, "high")
        if re.search(r"(?m)^uid=\d+\(|(?:^|\n)[\w.\-]+@[\w.\-]+:[^\n]{0,60}[$#] |Microsoft Windows \[Version", text):
            rep.hint("Session de commandes en clair", f"{where} : lis les commandes tapées (Wireshark, Suivre le flux TCP)", "high")
    kept = [rep.save(name, body) for name, body in pcap.files(cap)]
    kept = [p for p in kept if p]
    if kept:
        rep.hint(f"{len(kept)} fichier(s) transféré(s)", ", ".join(p.name for p in kept[:30]) + f" (dans loot/{kept[0].parent.parent.name}/{kept[0].parent.name}/)")
        for p in kept:
            rep.flags(p.read_bytes(), f"dans {p.name}")


# ── Images et sons ────────────────────────────────────────────────────────────

def png_chunks(data: bytes):
    at = 8
    while at + 12 <= len(data):
        size, kind = struct.unpack(">I4s", data[at:at + 8])
        if at + 12 + size > len(data):
            return
        yield kind, at, data[at + 8:at + 8 + size]
        at += 12 + size
        if kind == b"IEND":
            return


def real_end(kind: str, data: bytes) -> int:
    """Position où le format s'arrête vraiment (0 : inconnue). Ce qui suit a été ajouté."""
    if kind == "png":
        return next((at + 12 for k, at, _ in png_chunks(data) if k == b"IEND"), 0)
    if kind == "jpeg":
        at = 2
        while at + 4 <= len(data):
            if data[at] != 0xFF:
                return 0
            marker = data[at + 1]
            if marker == 0xFF:                                   # octet de remplissage
                at += 1
            elif marker == 0xD9:
                return at + 2
            elif marker == 1 or 0xD0 <= marker <= 0xD8:
                at += 2
            else:
                at += 2 + struct.unpack(">H", data[at + 2:at + 4])[0]
                if marker == 0xDA:                               # image compressée : jusqu'au prochain vrai marqueur
                    m = re.compile(rb"\xff[^\x00\xd0-\xd7\xff]").search(data, at)
                    if not m:
                        return 0
                    at = m.start()
        return at + 2 if data[at:at + 2] == b"\xff\xd9" else 0
    if kind == "gif":
        at = 13 + (3 * 2 ** ((data[10] & 7) + 1) if data[10] & 0x80 else 0)
        while at < len(data):
            if data[at] == 0x3B:
                return at + 1
            if data[at] == 0x21:
                at += 2
            elif data[at] == 0x2C:
                at += 11 + (3 * 2 ** ((data[at + 9] & 7) + 1) if data[at + 9] & 0x80 else 0)
            else:
                return 0
            while data[at]:
                at += data[at] + 1
            at += 1
        return 0
    if kind == "bmp":
        return struct.unpack("<I", data[2:6])[0]
    if kind == "wav":
        size = struct.unpack("<I", data[4:8])[0] + 8
        return size + size % 2 if size + size % 2 <= len(data) else size
    if kind == "zip":
        at = data.rfind(b"PK\x05\x06")
        return at + 22 + struct.unpack("<H", data[at + 20:at + 22])[0] if at >= 0 else 0
    if kind == "pdf":
        at = data.rfind(b"%%EOF")
        return at + 5 if at >= 0 else 0
    if kind == "pe":
        pe = struct.unpack("<I", data[60:64])[0]
        count, opt = struct.unpack("<H", data[pe + 6:pe + 8])[0], struct.unpack("<H", data[pe + 20:pe + 22])[0]
        rows = [struct.unpack("<II", data[p + 16:p + 24]) for p in range(pe + 24 + opt, pe + 24 + opt + 40 * count, 40)]
        end = max((offset + size for size, offset in rows if size), default=0)
        dirs = pe + 24 + (112 if data[pe + 24:pe + 26] == b"\x0b\x02" else 96)
        cert_at, cert_size = struct.unpack("<II", data[dirs + 32:dirs + 40])     # signature : après les sections, normal
        return max(end, cert_at + cert_size)
    if kind == "elf":
        e = _elf(data)
        return max([e["shoff"] + e["shentsize"] * e["shnum"], *(s["offset"] + s["size"] for s in e["sections"] if s["type"] != 8),
                    *(p["offset"] + p["filesz"] for p in e["segments"])], default=0)
    return 0


def scan_appended(rep: Report, kind: str, data: bytes) -> None:
    end = real_end(kind, data)
    extra = data[end:] if 0 < end < len(data) else b""
    if len(extra.strip(b"\0\r\n \xff")) < 4:
        return
    inside = identify(extra)
    dest = rep.save(f"{Path(rep.name).stem}-suite.{EXT.get(inside, inside)}", extra)
    detail = f"{len(extra)} octets, {LABELS[inside]}" + (f", rangé dans loot/{dest.parent.parent.name}/{dest.parent.name}/{dest.name}" if dest else "")
    if inside == "texte":
        detail += f" : {extra[:200].decode('latin-1').strip()}"
    rep.hint("Données ajoutées après la fin du fichier", detail, "high")
    if inside == "zip":
        scan_zip(rep, extra)


def png_pixels(data: bytes, max_rows: int = 0) -> tuple[int, int, int, bytes]:
    """(largeur, lignes lues, canaux, octets) d'un PNG 8 bits non entrelacé."""
    chunks = list(png_chunks(data))
    width, height, depth, color, _, _, interlace = struct.unpack(">IIBBBBB", chunks[0][2][:13])
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color]
    if depth != 8 or interlace or not 0 < width * height <= MAX_PIXELS:
        raise ValueError("format d'image non géré")
    rows = min(height, max_rows or height)
    stride = width * channels
    raw = zlib.decompressobj().decompress(b"".join(c for k, _, c in chunks if k == b"IDAT"), rows * (stride + 1))
    rows = len(raw) // (stride + 1)
    out, before = bytearray(), bytearray(stride)
    for y in range(rows):
        mode = raw[y * (stride + 1)]
        line = bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        if mode == 2:
            line = bytearray((a + b) & 255 for a, b in zip(line, before))
        elif mode:
            for i in range(stride):
                left = line[i - channels] if i >= channels else 0
                if mode == 1:
                    guess = left
                elif mode == 3:
                    guess = (left + before[i]) >> 1
                else:
                    up, corner = before[i], before[i - channels] if i >= channels else 0
                    p = left + up - corner
                    pa, pb, pc = abs(p - left), abs(p - up), abs(p - corner)
                    guess = left if pa <= pb and pa <= pc else up if pb <= pc else corner
                line[i] = (line[i] + guess) & 255
        out += line
        before = line
    return width, rows, channels, bytes(out)


def bmp_pixels(data: bytes) -> tuple[int, int, int, bytes]:
    start, width, height, bits = *struct.unpack("<I", data[10:14]), *struct.unpack("<ii", data[18:26]), struct.unpack("<H", data[28:30])[0]
    if bits not in (24, 32) or not 0 < width * abs(height) <= MAX_PIXELS:
        raise ValueError("format d'image non géré")
    channels, stride = bits // 8, (width * bits // 8 + 3) & ~3
    order = range(abs(height)) if height < 0 else range(height - 1, -1, -1)
    out = bytearray()
    for y in order:
        line = bytearray(data[start + y * stride:start + y * stride + width * channels])
        line[0::channels], line[2::channels] = line[2::channels], line[0::channels]     # BVR -> RVB
        out += line
    return width, len(out) // max(width * channels, 1), channels, bytes(out)


def _pack(bits: bytes, low_first: bool) -> bytes:
    """Une suite de 0 et de 1 (un octet chacun) -> les octets qu'elle forme."""
    bits = bits[:len(bits) // 8 * 8]
    out = bytearray(len(bits) // 8)
    for i in range(8):
        shift = i if low_first else 7 - i
        for n, b in enumerate(bits[i::8]):
            if b:
                out[n] |= 1 << shift
    return bytes(out)


def _message(data: bytes) -> tuple[str, bytes] | None:
    """Ce que forment des bits extraits : un fichier connu, ou un texte (après 0 à 8 octets de longueur)."""
    kind = identify(data[:4096])
    if kind not in ("", "texte", "bmp"):
        return kind, data
    for skip in (0, 1, 2, 4, 8):
        m = re.match(rb"[\x20-\x7e\r\n\t]{8,}", data[skip:])
        if m and len(set(m[0])) >= 5 and (len(m[0]) >= 16 or FLAG.search(m[0]) or re.search(rb"[a-zA-Z]{4}", m[0])):
            return "texte", m[0]
    m = FLAG.search(data)
    return ("texte", m[0]) if m else None


def lsb(pixels: bytes, width: int, channels: int, by_column: bool = True, limit: int = 1 << 19) -> list[tuple[str, str, bytes]]:
    """(où, type, contenu) des messages rangés dans les bits faibles des couleurs."""
    names = {1: "g", 2: "ga", 3: "rvb", 4: "rvba"}[channels]
    color = channels - (channels in (2, 4))
    orders = [list(range(color))]
    if color == 3:
        orders += [[2, 1, 0], [0], [1], [2]]
    if channels != color:
        orders += [[channels - 1], list(range(channels))]
    height = len(pixels) // (width * channels)
    views = [("lignes", pixels)]
    if by_column and width * height <= MAX_LSB:                              # lecture par colonnes
        cols = bytearray(len(pixels))
        for c in range(channels):
            plane = pixels[c::channels]
            cols[c::channels] = b"".join(plane[x::width] for x in range(width))
        views.append(("colonnes", bytes(cols)))
    found = []
    for direction, px in views:
        px = px[:limit * 8 * channels]
        for bit in (0, 1):
            table = bytes((v >> bit) & 1 for v in range(256))
            planes = [px[c::channels].translate(table) for c in range(channels)]
            for order in orders:
                size = min(len(planes[c]) for c in order)
                bits = bytearray(size * len(order))
                for i, c in enumerate(order):
                    bits[i::len(order)] = planes[c][:size]
                for low_first in (False, True):
                    head = _pack(bytes(bits[:8 * 4096]), low_first)
                    if got := _message(head):
                        whole = _message(_pack(bytes(bits), low_first)) or got
                        where = f"bit {bit}, {''.join(names[c] for c in order)}, par {direction}" + (", bit faible d'abord" if low_first else "")
                        found.append((where, *whole))
    return found


def scan_pixels(rep: Report, kind: str, data: bytes) -> None:
    big = 0
    if kind == "png":
        width, height = struct.unpack(">II", data[16:24])
        big = max(1, MAX_LSB // max(width, 1)) if width * height > MAX_LSB else 0
        if big:
            rep.say(f"Grande image : bits faibles lus sur les {big} premières lignes.")
    width, _, channels, pixels = png_pixels(data, big) if kind == "png" else bmp_pixels(data)
    if kind == "png" and next(png_chunks(data))[2][9] == 3 and channels == 1:
        rep.say("Image à palette : les bits faibles lus sont ceux du numéro de couleur.")
    seen = set()
    for where, inside, content in lsb(pixels, width, channels, by_column=not big):
        if content[:40] in seen or len(seen) >= 5:
            continue
        seen.add(content[:40])
        if inside == "texte":
            rep.hint(f"Texte caché dans les bits faibles ({where})", content[:500].decode("latin-1").strip(), "high")
            rep.flags(content, "bits faibles de l'image")
        else:
            dest = rep.save(f"{Path(rep.name).stem}-bits.{EXT.get(inside, inside)}", content)
            rep.hint(f"Fichier caché dans les bits faibles ({where})", LABELS[inside] + (f" : {dest.name}" if dest else ""), "high")


def scan_png(rep: Report, data: bytes) -> None:
    chunks = list(png_chunks(data))
    if not chunks or chunks[0][0] != b"IHDR":
        raise ValueError("PNG sans en-tête")
    head, at = chunks[0][2], chunks[0][1]
    crc = struct.unpack(">I", data[at + 21:at + 25])[0]
    width, height = struct.unpack(">II", head[:8])
    rep.say(f"Taille : {width} x {height}")
    if zlib.crc32(b"IHDR" + head) != crc:
        for name, offset, value in [("hauteur", 4, height), ("largeur", 0, width)]:
            good = next((n for n in range(1, MAX_HEIGHT)
                         if zlib.crc32(b"IHDR" + head[:offset] + struct.pack(">I", n) + head[offset + 4:]) == crc), 0)
            if good:
                fixed = data[:at + 8 + offset] + struct.pack(">I", good) + data[at + 12 + offset:]
                dest = rep.save(f"{Path(rep.name).stem}-reparee.png", fixed)
                rep.hint(f"La {name} de l'image a été truquée", f"{value} au lieu de {good}" + (f", image réparée : {dest.name}" if dest else ""), "high")
                break
        else:
            rep.hint("L'en-tête de l'image a été modifié", "Sa somme de contrôle est fausse : pngcheck -v donne le détail")
    for kind, _, body in chunks:
        text = b""
        if kind == b"tEXt":
            text = body.replace(b"\0", b" : ", 1)
        elif kind == b"zTXt":
            name, _, packed = body.partition(b"\0")
            text = name + b" : " + zlib.decompressobj().decompress(packed[1:], 1 << 20)
        elif kind == b"iTXt":
            name, _, rest = body.partition(b"\0")
            value = rest[2:].split(b"\0", 2)[-1]
            text = name + b" : " + (zlib.decompressobj().decompress(value, 1 << 20) if rest[:1] == b"\1" else value)
        if text and not text.startswith((b"XML:com.adobe", b"date:", b"Software")):
            rep.hint("Texte dans les métadonnées", text.decode("utf-8", "replace"), "medium")
            rep.flags(text, "métadonnées de l'image")


_EXIF_BORING = re.compile(r"(?i)^(?:ExifTool|File|Directory|MIME|Image(?: Width| Height| Size)|JFIF|Bits|Color|Encoding|Y Cb|X Res|Y Res|Resolution|"
                          r"Megapixels|Compression|Filter|Interlace|Bit Depth|Warning|Profile|Exif Byte|Pixels Per|Planes|BMP Version|GIF Version|Has Color|Background|Num |Sample Rate|Avg Bytes|Duration|Linearized|PDF Version|Pixel Units|Gamma|SRGB|White|Red|Green|Blue)")


def scan_exif(rep: Report) -> None:
    exe = shutil.which("exiftool")
    if not exe:
        rep.say("exiftool absent : métadonnées non lues (sudo apt install libimage-exiftool-perl).")
        return
    out = subprocess.run([exe, "-charset", "utf8", str(rep.path)], capture_output=True, timeout=60, stdin=subprocess.DEVNULL).stdout
    lines = [re.sub(r"\s*:\s", " : ", line.strip(), count=1) for line in out.decode("utf-8", "replace").splitlines()]
    kept = [line for line in lines if " : " in line and not _EXIF_BORING.match(line)]
    if kept:
        rep.say("Métadonnées :")
        for line in kept[:40]:
            rep.say("   " + line)
    talk = [line for line in kept if re.match(r"(?i)(?:user )?comment|artist|author|copyright|image description|title|subject|gps position|xp", line)]
    if talk:
        rep.hint("Métadonnées à lire", " ; ".join(talk), "medium")
    rep.flags("\n".join(lines).encode(), "métadonnées")


def scan_steghide(rep: Report) -> None:
    exe = shutil.which("steghide")
    where = rep.path
    if not exe:
        rep.hint("steghide n'est pas installé", "Il cache un fichier dans une image ou un son : sudo apt install steghide, puis relance", "info")
        return
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "cache"
        done = subprocess.run([exe, "extract", "-sf", str(where), "-p", "", "-xf", str(dest), "-f"], capture_output=True, timeout=120,
                              stdin=subprocess.DEVNULL)
        if done.returncode == 0 and dest.is_file():
            data = dest.read_bytes()
            kind = identify(data)
            kept = rep.save(f"{Path(rep.name).stem}-steghide.{EXT.get(kind, kind)}", data)
            text = f" : {data[:300].decode('latin-1').strip()}" if kind == "texte" else ""
            rep.hint("Fichier caché avec steghide, sans mot de passe", LABELS[kind] + (f", {kept.name}" if kept else "") + text, "high")
            rep.flags(data, "fichier caché par steghide")
            return
    rep.hint("steghide : rien sans mot de passe", f"Pour en essayer une liste : stegseek {rep.arg} /usr/share/wordlists/rockyou.txt", "info")


def scan_image(rep: Report, kind: str, data: bytes) -> None:
    steps = {"png": [scan_png]}.get(kind, [])
    for step in steps:
        attempt(rep, step, rep, data)
    attempt(rep, scan_exif, rep)
    attempt(rep, scan_appended, rep, kind, data)
    if kind in ("png", "bmp"):
        attempt(rep, scan_pixels, rep, kind, data)
    if kind in ("jpeg", "bmp", "wav"):
        attempt(rep, scan_steghide, rep)
    if kind in ("wav", "mp3", "flac", "ogg"):
        rep.hint("Regarde le spectrogramme", "Audacity, menu de la piste, Spectrogramme : un texte y est parfois dessiné", "info")


# ── Programmes ────────────────────────────────────────────────────────────────

def _elf(data: bytes) -> dict:
    wide, end = data[4] == 2, "<" if data[5] == 1 else ">"
    kind, machine = struct.unpack(end + "HH", data[16:20])
    if wide:
        phoff, shoff = struct.unpack(end + "QQ", data[32:48])
        phsize, phnum, shsize, shnum, shstr = struct.unpack(end + "HHHHH", data[54:64])
    else:
        phoff, shoff = struct.unpack(end + "II", data[28:36])
        phsize, phnum, shsize, shnum, shstr = struct.unpack(end + "HHHHH", data[42:52])
    segments, sections = [], []
    for i in range(phnum):
        p = data[phoff + i * phsize:phoff + (i + 1) * phsize]
        if wide:
            ptype, flags, offset, _, _, filesz = struct.unpack(end + "IIQQQQ", p[:40])
        else:
            ptype, offset, _, _, filesz, _, flags = struct.unpack(end + "IIIIIII", p[:28])
        segments.append({"type": ptype, "flags": flags, "offset": offset, "filesz": filesz})
    for i in range(shnum):
        s = data[shoff + i * shsize:shoff + (i + 1) * shsize]
        name, stype = struct.unpack(end + "II", s[:8])
        offset, size, link = struct.unpack(end + "QQI", s[24:44]) if wide else struct.unpack(end + "III", s[16:28])
        sections.append({"name": name, "type": stype, "offset": offset, "size": size, "link": link})
    if shstr < len(sections):
        table = data[sections[shstr]["offset"]:sections[shstr]["offset"] + sections[shstr]["size"]]
        for s in sections:
            s["name"] = table[s["name"]:].split(b"\0", 1)[0].decode("latin-1")
    return {"wide": wide, "end": end, "type": kind, "machine": machine, "shoff": shoff, "shentsize": shsize, "shnum": shnum,
            "segments": segments, "sections": sections}


def elf_info(data: bytes) -> dict:
    e = _elf(data)
    end, wide = e["end"], e["wide"]
    names: dict[int, list[str]] = {2: [], 11: []}                # table des symboles complète, et dynamique
    for s in e["sections"]:
        if s["type"] in names and s["link"] < len(e["sections"]):
            t = e["sections"][s["link"]]
            table, step = data[t["offset"]:t["offset"] + t["size"]], 24 if wide else 16
            for at in range(s["offset"], min(s["offset"] + s["size"], s["offset"] + step * 200_000), step):
                index = struct.unpack(end + "I", data[at:at + 4])[0]
                stop = table.find(b"\0", index)
                if index and stop > index:
                    names[s["type"]].append(table[index:stop].decode("latin-1").split("@")[0])
    dyn = next((p for p in e["segments"] if p["type"] == 2), None)
    tags = {}
    if dyn:
        step, fmt = (16, "QQ") if wide else (8, "II")
        for at in range(dyn["offset"], dyn["offset"] + dyn["filesz"], step):
            tag, value = struct.unpack(end + fmt, data[at:at + step])
            tags[tag] = value
            if not tag:
                break
    known = set(names[2]) | set(names[11])
    stack = next((p for p in e["segments"] if p["type"] == 0x6474E551), None)
    now = 24 in tags or tags.get(30, 0) & 8 or tags.get(0x6FFFFFFB, 0) & 1
    relro = any(p["type"] == 0x6474E552 for p in e["segments"])
    return {
        "arch": {3: "x86", 62: "x86-64", 40: "ARM", 183: "ARM64", 8: "MIPS", 243: "RISC-V", 20: "PowerPC"}.get(e["machine"], f"machine {e['machine']}"),
        "bits": 64 if wide else 32, "static": dyn is None, "stripped": not names[2],
        "nx": stack is not None and not stack["flags"] & 1,
        "pie": e["type"] == 3 and (bool(tags.get(0x6FFFFFFB, 0) & 0x08000000) or any(p["type"] == 3 for p in e["segments"])),
        "library": e["type"] == 3 and not any(p["type"] == 3 for p in e["segments"]) and not tags.get(0x6FFFFFFB, 0) & 0x08000000,
        "canary": any(n.startswith("__stack_chk_fail") for n in known),
        "relro": "complet" if relro and now else "partiel" if relro else "absent",
        "imports": set(names[11]), "functions": sorted(set(names[2]) - set(names[11])),
    }


OVERFLOW = {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "__isoc99_scanf", "__isoc23_scanf"}
RUN = {"system", "popen", "execve", "execl", "execlp", "execvp", "execv"}
_WIN_NAME = re.compile(r"(?i)win|flag|shell|secret|backdoor|admin|priv|hidden|pass|key|check|auth|debug")


def scan_elf(rep: Report, data: bytes) -> None:
    i = elf_info(data)
    rep.say(f"{i['arch']}, {i['bits']} bits, " + ("lié en statique" if i["static"] else "bibliothèque" if i["library"] else "lié en dynamique")
            + (", symboles retirés" if i["stripped"] else ", symboles présents"))
    marks = [("NX (pile non exécutable)", i["nx"]), ("Canari de pile", i["canary"]), ("RELRO", i["relro"] == "complet")]
    if not i["library"]:
        marks.insert(1, ("PIE (adresses aléatoires)", i["pie"]))
    for name, on in marks:
        rep.say(f"   {'✓' if on else '✗'} {name}" + (f" : {i['relro']}" if name == "RELRO" else ""))
    rep.hint("Protections du programme", ", ".join(f"{n.split(' (')[0]} {'oui' if on else 'non'}" for n, on in marks), "info")
    risky, run = sorted(OVERFLOW & i["imports"]), sorted(RUN & i["imports"])
    if risky:
        weak = not i["canary"]
        rep.hint("Fonctions qui débordent facilement", ", ".join(risky) + (" et pas de canari : un débordement de pile est probable" if weak else ""),
                 "high" if weak and "gets" in risky else "medium")
    if run:
        rep.hint("Le programme lance des commandes", ", ".join(run) + " : regarde si tu contrôles ce qui lui est donné (injection, PATH)", "medium")
    named = [n for n in i["functions"] if _WIN_NAME.search(n) and not n.startswith(("_", "."))]
    if named and not i["static"]:
        rep.hint("Fonctions au nom intéressant", ", ".join(named[:30]), "medium")


def pe_info(data: bytes) -> dict:
    pe = struct.unpack("<I", data[60:64])[0]
    machine, count = struct.unpack("<HH", data[pe + 4:pe + 8])
    opt_size, flags = struct.unpack("<HH", data[pe + 20:pe + 24])
    opt = pe + 24
    wide = data[opt:opt + 2] == b"\x0b\x02"
    dll = struct.unpack("<H", data[opt + 70:opt + 72])[0]
    dirs = opt + (112 if wide else 96)
    entry = lambda n: struct.unpack("<II", data[dirs + 8 * n:dirs + 8 * n + 8])
    sections = []
    for at in range(opt + opt_size, opt + opt_size + 40 * count, 40):
        vsize, va, size, offset = struct.unpack("<IIII", data[at + 8:at + 24])
        sections.append((data[at:at + 8].rstrip(b"\0").decode("latin-1"), va, max(vsize, size), offset))

    def place(rva: int) -> int:
        return next((offset + rva - va for _, va, size, offset in sections if va <= rva < va + size), -1)

    dlls, at = [], place(entry(1)[0]) if entry(1)[0] else -1
    while at >= 0 and len(dlls) < 200 and (name := struct.unpack("<I", data[at + 12:at + 16])[0]):
        start = place(name)
        if start < 0:
            break
        dlls.append(data[start:start + 80].split(b"\0", 1)[0].decode("latin-1"))
        at += 20
    return {"arch": {0x14C: "x86", 0x8664: "x86-64", 0xAA64: "ARM64"}.get(machine, hex(machine)), "dll": bool(flags & 0x2000),
            "aslr": bool(dll & 0x40), "dep": bool(dll & 0x100), "cfg": bool(dll & 0x4000), "dotnet": bool(entry(14)[0]),
            "signed": bool(entry(4)[0]), "sections": [s[0] for s in sections], "imports": dlls}


def scan_pe(rep: Report, data: bytes) -> None:
    i = pe_info(data)
    rep.say(f"{i['arch']}, {'DLL' if i['dll'] else 'exécutable'}" + (", .NET" if i["dotnet"] else "") + (", signé" if i["signed"] else ""))
    marks = [("ASLR", i["aslr"]), ("DEP", i["dep"]), ("CFG", i["cfg"])]
    for name, on in marks:
        rep.say(f"   {'✓' if on else '✗'} {name}")
    rep.hint("Protections du programme", ", ".join(f"{n} {'oui' if on else 'non'}" for n, on in marks), "info")
    if i["imports"]:
        rep.say("Bibliothèques : " + ", ".join(i["imports"][:20]))
    if i["dotnet"]:
        rep.hint("Programme .NET : son code source se relit", f"ilspycmd {rep.arg}, ou dnSpy sous Windows", "high")


def scan_program(rep: Report, kind: str, data: bytes) -> None:
    attempt(rep, scan_elf if kind == "elf" else scan_pe, rep, data)
    if b"UPX!" in data:
        rep.hint("Programme compressé avec UPX", f"upx -d {rep.arg} le remet en clair, puis relance l'analyse", "high")
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in data:
        rep.hint("Programme Python emballé (PyInstaller)", "pyinstxtractor en sort les .pyc, puis pycdc ou decompyle3", "high")
    elif b"Go build ID:" in data or b"\xff Go buildinf:" in data:
        rep.say("Écrit en Go : GoReSym retrouve les noms de fonctions.")
    attempt(rep, scan_appended, rep, kind, data)
    for label, found in interesting_strings(data).items():
        rep.say(f"Chaînes ({label}) :")
        for s in found:
            rep.say("   " + s)
        if label == "mot de passe":
            rep.hint("Chaînes qui parlent de mot de passe", " | ".join(found[:8]), "medium")


# ── Archives et documents ─────────────────────────────────────────────────────

def zip_kind(data: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = set(z.namelist())
    if "AndroidManifest.xml" in names:
        return "apk"
    if "META-INF/MANIFEST.MF" in names:
        return "jar"
    return "office" if "[Content_Types].xml" in names or "mimetype" in names else "zip"


def scan_zip(rep: Report, data: bytes) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos = z.infolist()
        locked = [i for i in infos if i.flag_bits & 1]
        rep.say(f"{len(infos)} fichier(s) dans l'archive : " + ", ".join(i.filename for i in infos[:30]))
        if z.comment:
            rep.hint("Commentaire de l'archive", z.comment.decode("utf-8", "replace"))
        if locked:
            rep.hint("Archive protégée par mot de passe", "Bouton « Casser » de ce fichier", "medium")
        total = 0
        for i in infos[:2000]:
            total += i.file_size
            if i.flag_bits & 1 or i.is_dir() or i.file_size > 20 * 1024 * 1024 or total > MAX_READ:
                continue
            try:
                with z.open(i) as f:
                    body = f.read(20 * 1024 * 1024)
            except ERRORS as e:                                  # compression inconnue, fichier abîmé : les autres se lisent
                rep.say(f"{i.filename} : illisible ({e})")
                continue
            rep.flags(body, f"dans {i.filename}")
            if identify(body) == "texte":
                text_secrets(rep, body.decode("utf-8", "replace"))


def scan_packed(rep: Report, kind: str, data: bytes) -> None:
    import bz2
    import lzma
    opener = {"gzip": lambda: zlib.decompressobj(31), "bzip2": bz2.BZ2Decompressor, "xz": lzma.LZMADecompressor}[kind]()
    try:
        body = opener.decompress(data, MAX_READ)
    except lzma.LZMAError as e:
        raise ValueError(str(e))
    inside = identify(body)
    name = Path(rep.name).stem or "contenu"
    dest = rep.save(name if "." in name else f"{name}.{EXT.get(inside, inside)}", body)
    rep.hint("Contenu décompressé", LABELS[inside] + (f" : {dest.name}, à analyser à son tour" if dest else ""), "medium")
    rep.flags(body, "contenu décompressé")


def scan_tar(rep: Report, data: bytes) -> None:
    import tarfile
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            members = [m for _, m in zip(range(2000), t)]
            rep.say(f"{len(members)} fichier(s) dans l'archive : " + ", ".join(m.name for m in members[:30]))
            for m in members:
                if m.isfile() and m.size <= 20 * 1024 * 1024 and (f := t.extractfile(m)):
                    try:
                        body = f.read()
                    except (tarfile.TarError, *ERRORS) as e:     # archive coupée
                        rep.say(f"{m.name} : illisible ({e})")
                        continue
                    rep.flags(body, f"dans {m.name}")
                    if identify(body) == "texte":
                        text_secrets(rep, body.decode("utf-8", "replace"))
    except tarfile.TarError as e:
        raise ValueError(str(e))


def scan_sqlite(rep: Report) -> None:
    db = sqlite3.connect(f"{rep.path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    try:
        db.text_factory = lambda b: b.decode("utf-8", "replace")
        quote = lambda n: '"' + n.replace('"', '""') + '"'
        for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchmany(100):
            rows = db.execute(f"SELECT * FROM {quote(table)} LIMIT 500")
            columns = [c[0] for c in rows.description]
            secret = [n for n, c in enumerate(columns) if re.search(r"(?i)pass|pwd|hash|secret|token", c)]
            who = next((n for n, c in enumerate(columns) if re.search(r"(?i)^(?:user_?name|login|user|email|name)$", c)), None)
            data = rows.fetchall()
            rep.say(f"Table {table} ({', '.join(columns[:12])}) : {len(data)}{'+' if len(data) == 500 else ''} ligne(s)")
            for row in data if secret else []:
                for n in secret:
                    value = row[n]
                    if isinstance(value, str) and 3 < len(value) <= 300:
                        from chocoscan.hashes import detect
                        is_hash = detect(value)[1] != "type inconnu"
                        rep.secret(str(row[who] or "") if who is not None else "", value, "hash" if is_hash else "mot de passe")
            if secret and data:
                rep.hint(f"Table {table} : des mots de passe ou des hashes", f"colonne(s) {', '.join(columns[n] for n in secret)}", "high")
    finally:
        db.close()


def scan_pdf(rep: Report, data: bytes) -> None:
    if b"/Encrypt" in data:
        rep.hint("PDF protégé par mot de passe", "Bouton « Casser » de ce fichier", "medium")
    for word, title in [(b"/JavaScript", "Le PDF contient du JavaScript"), (b"/EmbeddedFile", "Le PDF contient un fichier joint")]:
        if word in data:
            rep.hint(title, f"pdf-parser.py ou pdfdetach -saveall {rep.arg}" if b"File" in word else f"pdf-parser.py -s javascript {rep.arg}")
    if data.count(b"%%EOF") > 1:
        rep.hint("Le PDF a été modifié après coup", "Ses anciennes versions sont encore dedans : pdfresurrect -w", "info")


# ── Ensemble ──────────────────────────────────────────────────────────────────

def attempt(rep: Report, step, *args) -> None:
    """Une étape qui bute sur un fichier abîmé n'arrête pas les autres."""
    try:
        step(*args)
    except subprocess.TimeoutExpired:
        rep.say("Une étape a été arrêtée : trop longue.")
    except ERRORS as e:
        rep.say(f"Lecture incomplète ({step.__name__.removeprefix('scan_')}) : {e or type(e).__name__}")


def analyse(path: Path, name: str, out_dir: Path | None = None) -> Report:
    rep = Report(path, name, out_dir)
    size = path.stat().st_size
    with open(path, "rb") as f:
        data = f.read(MAX_READ)
    kind = identify(data)
    if kind == "zip":
        try:
            kind = zip_kind(data)
        except ERRORS:
            pass
    rep.say(f"{name} : {LABELS[kind]}, {size} octets")
    if size > MAX_READ:
        rep.say(f"Très gros fichier : seuls les {MAX_READ // 1024 ** 2} premiers Mo sont lus.")
    claimed = Path(name).suffix.lower().lstrip(".")
    pictures = {"png": "png", "jpg": "jpeg", "jpeg": "jpeg", "gif": "gif", "bmp": "bmp", "pdf": "pdf", "wav": "wav", "zip": "zip", "exe": "pe"}
    if claimed in pictures and kind not in (pictures[claimed], "office", "apk", "jar"):
        rep.hint(f"L'extension .{claimed} ne correspond pas au contenu", f"C'est : {LABELS[kind]}"
                 + ("" if kind else f". Il commence par {data[:8].hex(' ')} : signature abîmée ou fichier chiffré ?"), "medium")
    if kind != "capture":
        rep.flags(data, "dans le fichier")
    if kind == "capture":
        attempt(rep, scan_capture, rep, data)
    elif kind in ("png", "jpeg", "gif", "bmp", "wav", "mp3", "flac", "ogg"):
        scan_image(rep, kind, data)
    elif kind in ("elf", "pe"):
        scan_program(rep, kind, data)
    elif kind in ("zip", "office", "apk", "jar"):
        attempt(rep, scan_zip, rep, data)
        attempt(rep, scan_appended, rep, "zip", data)
    elif kind in ("gzip", "bzip2", "xz"):
        attempt(rep, scan_packed, rep, kind, data)
    elif kind == "tar":
        attempt(rep, scan_tar, rep, data)
    elif kind == "sqlite":
        attempt(rep, scan_sqlite, rep)
    elif kind == "pdf":
        attempt(rep, scan_exif, rep)
        attempt(rep, scan_pdf, rep, data)
        attempt(rep, scan_appended, rep, kind, data)
    elif not kind:
        rep.say(f"Début : {data[:16].hex(' ')}")
        for label, found in interesting_strings(data).items():
            rep.say(f"Chaînes ({label}) : " + " | ".join(found))
    if kind in ("texte", "office", "pdf", "ole", "pem", ""):
        hosts: set[str] = set()
        for hit in docsecrets.scan_path(path, hosts=hosts):
            rep.secret(hit["user"], hit["secret"], hit["kind"])
        rep.hosts |= hosts
    if kind == "pem" and b"PRIVATE KEY" in data[:80]:
        rep.hint("Clé privée", "Enregistre-la dans Identifiants. Si elle demande une phrase : bouton « Casser »", "high")
    if kind in NEXT:
        title, advice = NEXT[kind]
        rep.hint(title, advice.format(file=rep.arg), "info")
    return rep


def cmd_file_scan(args) -> None:
    from chocoscan.webtools import load_workspace

    ws, _ = load_workspace(args.ws_dir)
    root = loot.loot_dir(ws).resolve()
    path = Path(args.file).expanduser()
    if not args.file.strip() or not path.is_file():
        sys.exit("Indique un fichier : le plus simple est le bouton « Analyser » de « Rapatrier un fichier ».")
    real = path.resolve()
    name = real.relative_to(root).as_posix() if real.is_relative_to(root) else path.name
    rep = analyse(path, name, root / "extraits" / loot.safe_name(path.name))
    print()
    rep.end()
    found = sum(h["severity"] in ("high", "medium") for h in rep.hints)
    print(f"\nTerminé : {found} piste(s), {len(rep.secrets)} identifiant(s), {len(rep.saved)} fichier(s) extrait(s).", flush=True)


def add_parsers(sub) -> None:
    p = sub.add_parser("file-scan", help="Analyse un fichier sans l'exécuter : capture réseau, image, programme, archive, document")
    p.add_argument("--file", required=True, help="fichier à analyser")
    p.add_argument("--dir", required=True, dest="ws_dir", help="dossier du workspace")
    p.set_defaults(func=cmd_file_scan)
