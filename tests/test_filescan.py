"""« Analyser un fichier » : captures, images, programmes et archives fabriqués ici, octet par octet."""
import base64
import gzip
import io
import json
import random
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import time
import zipfile
import zlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from chocoscan import filescan, hashes, pcap
from chocoscan.parsers import get_parser
from chocoscan.registry import build_argv, load_registry
from chocoscan.server import create_app
from chocoscan.workspace import State, Workspace

H = {"X-Token": "t"}
CLIENT, SERVER = "10.10.14.5", "10.10.11.9"


# ── Fabrique ──────────────────────────────────────────────────────────────────

def ether_ip(proto: int, src: str, dst: str, body: bytes) -> bytes:
    addr = lambda ip: bytes(map(int, ip.split(".")))
    return b"\0" * 12 + b"\x08\0" + struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0, 64, proto, 0) + addr(src) + addr(dst) + body


def talk(port: int, turns: list[tuple[bool, bytes]], sport: int = 40000) -> list[bytes]:
    """Une conversation TCP complète : (vient du client ?, données)."""
    seq = {True: 1000, False: 0xFFFFFFF0}                        # le serveur repasse par zéro
    out = []

    def packet(mine: bool, flags: int, data: bytes = b"") -> None:
        ends = (sport, port) if mine else (port, sport)
        tcp = struct.pack(">HHIIBBHHH", *ends, seq[mine], 0, 0x50, flags, 1024, 0, 0) + data
        out.append(ether_ip(6, *((CLIENT, SERVER) if mine else (SERVER, CLIENT)), tcp))
        seq[mine] = (seq[mine] + len(data) + (flags & 2 and 1)) & 0xFFFFFFFF

    packet(True, 2)
    packet(False, 0x12)
    for mine, data in turns:
        for i in range(0, len(data), 400):
            packet(mine, 0x18, data[i:i + 400])
    return out


def udp(port: int, data: bytes) -> bytes:
    return ether_ip(17, CLIENT, SERVER, struct.pack(">HHHH", 5000, port, 8 + len(data), 0) + data)


def capture(path: Path, packets: list[bytes], end: str = "<") -> Path:
    path.write_bytes(struct.pack(end + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
                     + b"".join(struct.pack(end + "IIII", 0, 0, len(p), len(p)) + p for p in packets))
    return path


def capture_ng(path: Path, packets: list[bytes]) -> Path:
    def block(kind: int, body: bytes) -> bytes:
        body += b"\0" * (-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    path.write_bytes(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 0))
                     + b"".join(block(6, struct.pack("<IIIII", 0, 0, 0, len(p), len(p)) + p) for p in packets))
    return path


def png(pixels: bytes, width: int, channels: int = 3, extra: bytes = b"", filters: bool = False) -> bytes:
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    stride = width * channels
    rows, before = [], bytes(stride)
    for y in range(len(pixels) // stride):
        line = pixels[y * stride:(y + 1) * stride]
        if filters and y % 2:                                    # filtre « Up »
            rows.append(b"\2" + bytes((a - b) & 255 for a, b in zip(line, before)))
        elif filters:                                            # filtre « Sub »
            rows.append(b"\1" + bytes((line[i] - (line[i - channels] if i >= channels else 0)) & 255 for i in range(stride)))
        else:
            rows.append(b"\0" + line)
        before = line
    head = struct.pack(">IIBBBBB", width, len(rows), 8, {1: 0, 3: 2, 4: 6}[channels], 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", head) + extra + chunk(b"IDAT", zlib.compress(b"".join(rows))) + chunk(b"IEND", b"")


def hide(message: bytes, order, width: int = 60, height: int = 40, by_column: bool = False, low_first: bool = False) -> bytes:
    px = bytearray(bytes(range(0, 240, 2)) * 60)                 # 60 x 40 x 3, bits faibles à zéro
    where = [(x, y) for x in range(width) for y in range(height)] if by_column else [(x, y) for y in range(height) for x in range(width)]
    slots = [(y * width + x) * 3 + c for x, y in where for c in order]
    bits = [(b >> (i if low_first else 7 - i)) & 1 for b in message for i in range(8)]
    for slot, bit in zip(slots, bits):
        px[slot] |= bit
    return bytes(px)


def zipped(name: str, text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, text)
    return buf.getvalue()


def scan(tmp_path: Path, name: str, data: bytes):
    path = tmp_path / name
    path.write_bytes(data)
    return filescan.analyse(path, name, tmp_path / "extraits" / name)


def titles(rep) -> str:
    return "\n".join(f"{h['title']} : {h['detail']}" for h in rep.hints)


# ── Captures ──────────────────────────────────────────────────────────────────

FTP = talk(21, [(False, b"220 (vsFTPd 3.0.3)\r\n"), (True, b"USER nathan\r\n"), (False, b"331 ok\r\n"), (True, b"PASS Buck3t!\r\n"),
                (False, b"230 ok\r\n"), (True, b"PASV\r\n"), (False, b"227 Entering Passive Mode (10,10,11,9,195,80)\r\n"),
                (True, b"RETR notes.txt\r\n")], 40001) + talk(50000, [(False, b"HTB{par_ftp}\n")], 40002)


@pytest.mark.parametrize("write", [capture, capture_ng, lambda p, pk: capture(p, pk, ">")])
def test_ftp_en_clair_et_fichier_transfere(tmp_path, write):
    path = write(tmp_path / "0.pcap", FTP)
    rep = filescan.analyse(path, "0.pcap", tmp_path / "extraits")
    assert [(s["user"], s["secret"], s["service"], s["host"]) for s in rep.secrets] == [("nathan", "Buck3t!", "ftp", SERVER)]
    assert (tmp_path / "extraits" / "notes.txt").read_text() == "HTB{par_ftp}\n"
    assert "Flag : HTB{par_ftp}" in titles(rep)


def creds(tmp_path, packets):
    return [(c["service"], c["user"], c["secret"]) for c in pcap.credentials(pcap.read(capture(tmp_path / "c.pcap", packets)))]


def test_telnet_lettre_par_lettre(tmp_path):
    turns = [(False, b"\xff\xfd\x18box login: ")]
    for c in b"adn\x7fmin":
        turns += [(True, bytes([c])), (False, bytes([c]))]       # l'écho du serveur ne doit pas compter double
    turns += [(True, b"\r\0"), (False, b"\r\nPassword: ")] + [(True, bytes([c])) for c in b"un mot"] + [(True, b"\r\n")]
    assert creds(tmp_path, talk(23, turns)) == [("telnet", "admin", "un mot")]


def test_http_formulaire_basic_et_desordre(tmp_path):
    body = b"username=alice&password=W1nter%21"
    page = gzip.compress(b"<p>bonjour</p>" * 200)
    packets = talk(80, [
        (True, b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(body) + body),
        (False, b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n"),
        (True, b"GET /p/page.html HTTP/1.1\r\nAuthorization: Basic " + base64.b64encode(b"bob:pa:ss") + b"\r\n\r\n"),
        (False, b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n" % len(page) + page + b"\r\n0\r\n\r\n")])
    mixed = packets[:3] + packets[3:][::-1] + packets[3:5]       # arrivés à l'envers, puis répétés
    assert creds(tmp_path, mixed) == [("web", "alice", "W1nter!"), ("web", "bob", "pa:ss")]
    assert pcap.files(pcap.read(tmp_path / "c.pcap")) == [("page.html", b"<p>bonjour</p>" * 200)]


def test_mail_et_snmp(tmp_path):
    b64 = base64.b64encode
    packets = talk(25, [(False, b"220 smtp\r\n"), (True, b"EHLO x\r\nAUTH LOGIN\r\n"), (True, b64(b"mailer") + b"\r\n"), (True, b64(b"M4il!") + b"\r\n")], 1025)
    packets += talk(587, [(False, b"220 smtp\r\n"), (True, b"AUTH PLAIN " + b64(b"\0plain\0Pl4in") + b"\r\n")], 1026)
    packets += talk(143, [(False, b"* OK\r\n"), (True, b'a1 LOGIN "eve" "qu\\"ote"\r\n')], 1027)
    packets += talk(110, [(False, b"+OK\r\n"), (True, b"USER pop\r\n"), (True, b"PASS p0p\r\n")], 1028)
    packets.append(udp(161, b"\x30\x1d\x02\x01\x01\x04\x07interne" + b"\xa0\x0f" + b"\0" * 15))
    assert creds(tmp_path, packets) == [("smtp", "mailer", "M4il!"), ("smtp", "plain", "Pl4in"), ("imap", "eve", 'qu"ote'),
                                        ("pop3", "pop", "p0p"), ("snmp", "", "interne")]


@pytest.mark.parametrize("size, mode", [(44, 5600), (24, 5500)])
def test_hash_ntlm_au_format_de_hashcat(tmp_path, size, mode):
    user, domain, nt, at = "bob".encode("utf-16-le"), "CORP".encode("utf-16-le"), bytes(range(size)), 72
    place = lambda n, o: struct.pack("<HHI", n, n, o)
    names = at + len(domain) + len(user)
    answer = (b"NTLMSSP\0\3\0\0\0" + place(24, names) + place(size, names + 24) + place(len(domain), at) + place(len(user), at + len(domain))
              + place(0, 0) * 2 + struct.pack("<I", 1) + b"\0" * 8 + domain + user + b"\x11" * 24 + nt)
    challenge = b"NTLMSSP\0\2\0\0\0" + place(0, 56) + struct.pack("<I", 1) + bytes.fromhex("1122334455667788") + b"\0" * 24
    [(service, who, secret)] = creds(tmp_path, talk(445, [(True, b"\xfeSMB"), (False, b"\xfeSMB" + challenge), (True, b"\xfeSMB" + answer)]))
    assert (service, who) == ("smb", "bob") and secret.startswith("bob::CORP:") and "1122334455667788" in secret
    assert hashes.detect(secret, "hash")[0] == mode


def client_packet(seq: int, data: bytes = b"", flags: int = 0x18) -> bytes:
    return ether_ip(6, CLIENT, SERVER, struct.pack(">HHIIBBHHH", 40000, 80, seq & 0xFFFFFFFF, 0, 0x50, flags, 1024, 0, 0) + data)


def rebuilt(tmp_path, segments, first: int = 1000) -> bytes:
    """Ce que pcap.py relit de ces segments (position, contenu), dans l'ordre d'arrivée."""
    packets = [client_packet(first - 1, flags=2)] + [client_packet(first + at, data) for at, data in segments]
    [conv] = pcap.read(capture(tmp_path / "s.pcap", packets)).conversations
    assert b"".join(data for _, data in conv.turns) == conv.sent
    return conv.sent


WHOLE = bytes(range(33, 126)) + b"fin"                           # 96 octets


@pytest.mark.parametrize("cuts", [
    [(0, 30), (60, 80), (30, 70), (80, 96)],                     # trou, puis une répétition qui déborde sur la suite
    [(0, 30), (60, 80), (30, 90), (90, 96)],                     # … ou qui la couvre en entier
    [(0, 30), (60, 80), (60, 70), (30, 60), (80, 96)],           # deux tailles pour le même début
    [(0, 30), (60, 70), (60, 80), (30, 60), (80, 96)],
    [(30, 60), (0, 30), (0, 30), (20, 96)],
])
def test_segments_repetes_ou_en_desordre(tmp_path, cuts):
    for first in (1000, 0xFFFFFFD0):                             # le compteur TCP repasse par zéro
        assert rebuilt(tmp_path, [(a, WHOLE[a:b]) for a, b in cuts], first) == WHOLE


def test_n_importe_quel_ordre_d_arrivee(tmp_path):
    rnd = random.Random(7)
    for _ in range(150):
        data = rnd.randbytes(rnd.randint(20, 300))
        cuts = sorted({0, len(data), *(rnd.randrange(len(data)) for _ in range(8))})
        parts = list(zip(cuts, cuts[1:])) + [(a, a + rnd.randint(1, 80)) for a in (rnd.randrange(len(data)) for _ in range(4))]
        rnd.shuffle(parts)
        assert rebuilt(tmp_path, [(a, data[a:b]) for a, b in parts], rnd.randrange(1 << 32)) == data


def test_un_paquet_jamais_capture_ne_perd_que_lui(tmp_path):
    data = random.Random(8).randbytes(30_000)
    parts = [(at, data[at:at + 10]) for at in range(0, len(data), 10)]
    del parts[5]
    assert rebuilt(tmp_path, parts) == data[:50] + data[60:]


def test_syn_repete_apres_coup(tmp_path):
    packets = [client_packet(999, flags=2), client_packet(1000, b"abc"), client_packet(999, flags=2), client_packet(1003, b"def")]
    assert [c.sent for c in pcap.read(capture(tmp_path / "s.pcap", packets)).conversations] == [b"abcdef"]
    again = packets + [client_packet(70_000, flags=2), client_packet(70_001, b"autre")]              # le port a resservi
    assert [c.sent for c in pcap.read(capture(tmp_path / "s.pcap", again)).conversations] == [b"abcdef", b"autre"]


@pytest.mark.parametrize("port, sport, told", [
    (4444, 40000, True), (2323, 40000, True), (1433, 40000, True), (2525, 40000, True), (11000, 40000, True), (14300, 40000, True),
    (4444, 25112, True), (23, 40000, False), (110, 40000, False),
])
def test_session_en_clair_selon_le_port(tmp_path, port, sport, told):
    """Seuls FTP, Telnet, SMTP, POP3 et IMAP sont déjà lus par leur protocole, sur leur port exact."""
    rep = scan(tmp_path, "s.pcap", capture(tmp_path / "c.pcap", talk(port, [
        (True, b"id\n"), (False, b"uid=0(root) gid=0(root) groups=0(root)\nDB_PASSWORD=Sup3rS3cret!\n")], sport)).read_bytes())
    assert ("Session de commandes en clair" in titles(rep)) is told
    assert ("Sup3rS3cret!" in [s["secret"] for s in rep.secrets]) is told


def test_beaucoup_de_requetes_sans_fin_d_en_tetes(tmp_path):
    asked = lambda sent: [(path, headers) for path, headers, _ in pcap.requests(pcap.Conversation((CLIENT, 1), (SERVER, 80), sent))]
    assert asked(b"GET /a HTTP/1.1\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\nGET /c HTTP/1.1\r\n\r\n") == [
        ("/a", {}), ("/b", {"host": "x"}), ("/c", {})]
    start = time.perf_counter()
    assert len(asked(b"GET /a HTTP/1.1\r\n" * 60_000)) == 60_000
    assert time.perf_counter() - start < 5


def test_capture_coupee_ou_absurde(tmp_path):
    whole = capture(tmp_path / "w.pcap", FTP).read_bytes()
    for size in range(0, len(whole), 37):
        scan(tmp_path, "coupee.pcap", whole[:size])
    twisted = bytearray(whole)
    for i in range(24, len(twisted), 11):
        twisted[i] ^= 0x55
    scan(tmp_path, "tordue.pcap", bytes(twisted))


# ── Images ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("filters", [False, True])
def test_texte_dans_les_bits_faibles(tmp_path, filters):
    for order, options in [([0, 1, 2], {}), ([2, 1, 0], {"low_first": True}), ([1], {"by_column": True})]:
        rep = scan(tmp_path, "i.png", png(hide(b"HTB{bits_faibles}\0", order, **options), 60, filters=filters))
        assert "Flag : HTB{bits_faibles}" in titles(rep), (order, options)


def test_image_ordinaire_sans_fausse_piste(tmp_path):
    noise = b"".join(zlib.crc32(struct.pack("<I", i)).to_bytes(4, "little") for i in range(1800))
    rep = scan(tmp_path, "i.png", png(noise, 60))
    assert not [h for h in rep.hints if h["severity"] in ("medium", "high")] and not rep.saved and not rep.secrets


def test_un_fichier_illisible_n_arrete_pas_la_lecture_de_l_archive(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in (("a.txt", "rien"), ("b.txt", "HTB{dans_le_zip}"), ("c.txt", "password: Praline9!")):
            z.writestr(name, text)
    data = bytearray(buf.getvalue())
    for sig, at in ((b"PK\x03\x04", 8), (b"PK\x01\x02", 10)):            # compression inconnue pour a.txt
        data[data.index(sig) + at] = 98
    rep = scan(tmp_path, "abimee.zip", bytes(data))
    assert "HTB{dans_le_zip}" in titles(rep) and [s["secret"] for s in rep.secrets] == ["Praline9!"]

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, text in (("a.txt", b"HTB{dans_le_tar}"), ("b.txt", b"x" * 5000)):
            info = tarfile.TarInfo(name)
            info.size = len(text)
            t.addfile(info, io.BytesIO(text))
    rep = scan(tmp_path, "coupee.tar", buf.getvalue()[:3000])
    assert "HTB{dans_le_tar}" in titles(rep)


def test_les_commandes_proposees_supportent_un_espace_dans_le_nom(tmp_path):
    rep = scan(tmp_path, "mon archive.7z", b"7z\xbc\xaf\x27\x1c" + b"\0" * 64)
    assert f"7z l '{tmp_path / 'mon archive.7z'}' ;" in titles(rep)


def test_archive_collee_apres_l_image(tmp_path):
    rep = scan(tmp_path, "i.png", png(hide(b"", [0]), 60) + zipped("note.txt", "password: Zebra!2024\n"))
    assert "Données ajoutées après la fin du fichier" in titles(rep)
    assert [s["secret"] for s in rep.secrets] == ["Zebra!2024"]
    assert zipfile.is_zipfile(rep.saved[0]) and rep.saved[0].name == "i-suite.zip"


def test_hauteur_truquee_et_commentaire(tmp_path):
    body = b"Comment\0" + base64.b64encode(b"FLAG{dans_le_commentaire}")
    comment = struct.pack(">I", len(body)) + b"tEXt" + body + struct.pack(">I", zlib.crc32(b"tEXt" + body))
    good = png(hide(b"", [0]), 60, extra=comment)
    rep = scan(tmp_path, "i.png", good[:20] + struct.pack(">I", 7) + good[24:])
    assert "La hauteur de l'image a été truquée : 7 au lieu de 40" in titles(rep) and "FLAG{dans_le_commentaire}" in titles(rep)
    assert rep.saved[0].read_bytes() == good


@pytest.mark.skipif(not shutil.which("steghide"), reason="steghide absent")
def test_vrai_steghide(tmp_path):
    (tmp_path / "s.txt").write_text("HTB{steghide}\n")
    sound = b"\x55\xaa" * 20000
    (tmp_path / "a.wav").write_bytes(b"RIFF" + struct.pack("<I", 36 + len(sound)) + b"WAVEfmt " + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 16000, 2, 16)
                                     + b"data" + struct.pack("<I", len(sound)) + sound)
    subprocess.run(["steghide", "embed", "-cf", "a.wav", "-ef", "s.txt", "-p", "", "-f"], cwd=tmp_path, check=True, capture_output=True)
    assert "Flag : HTB{steghide}" in titles(filescan.analyse(tmp_path / "a.wav", "a.wav", tmp_path / "x"))


# ── Programmes, archives, reste ───────────────────────────────────────────────

@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("gcc"), reason="gcc absent")
def test_vrai_programme_compile(tmp_path):
    (tmp_path / "v.c").write_text('#include <stdio.h>\nchar *gets(char *);\nvoid win(void) { puts("ok"); }\n'
                                  'int main(void) { char b[32]; puts("Password: S3cr3tPass"); gets(b); return 0; }\n')
    build = lambda out, *opts: subprocess.run(["gcc", "-w", *opts, "v.c", "-o", out], cwd=tmp_path, check=True, capture_output=True)
    build("faible", "-fno-stack-protector", "-no-pie", "-z", "execstack")
    build("solide", "-fstack-protector-all", "-fpie", "-pie", "-Wl,-z,relro,-z,now")
    weak, strong = (filescan.elf_info((tmp_path / n).read_bytes()) for n in ("faible", "solide"))
    assert (weak["nx"], weak["pie"], weak["canary"]) == (False, False, False)
    assert (strong["nx"], strong["pie"], strong["canary"], strong["relro"]) == (True, True, True, "complet")
    out = titles(filescan.analyse(tmp_path / "faible", "faible"))
    assert "gets et pas de canari" in out and "win" in out and "S3cr3tPass" in out and "ajoutées" not in out


def test_programme_du_systeme_ou_abime(tmp_path):
    data = Path(sys.executable).read_bytes()[:3_000_000]
    for cut in (30, 64, 200, 5000):
        scan(tmp_path, "p", data[:cut])


def test_base_sqlite(tmp_path):
    with sqlite3.connect(tmp_path / "u.db") as db:
        db.execute("create table users(id, username, password)")
        db.execute("insert into users values (1, 'bob', '5f4dcc3b5aa765d61d8327deb882cf99')")
    db.close()
    rep = filescan.analyse(tmp_path / "u.db", "u.db")
    assert [(s["user"], s["kind"]) for s in rep.secrets] == [("bob", "hash")]


def test_flags_encodes_et_faux_flags():
    flag = b"HTB{un_vrai_flag}"
    for hidden in (flag, base64.b64encode(flag), base64.b64encode(base64.b64encode(flag)), flag.hex().encode(), flag[::-1],
                   b"UGO{ha_ienv_synt}", flag.decode().encode("utf-16-le")):
        assert filescan.find_flags(b"debut " + hidden + b" fin") == [flag.decode()], hidden
    assert filescan.find_flags(rb"\rm{texte droit} .form{color: red} storm{abc}") == []


def test_flag_au_nom_d_un_labo():
    flag = b"DANTE{ch0c0_un!}"
    for hidden in (flag, base64.b64encode(flag), flag.hex().encode(), flag.decode().encode("utf-16-le")):
        assert filescan.find_flags(b"debut " + hidden + b" fin") == [flag.decode()], hidden
    assert filescan.find_flags(rb"\LARGE{Titre_1} $ENV{HOME_1x} ENV{ID_1}==\"x\" LI{color:red_1} GUID{abcdef}") == []


def test_mauvaise_extension_et_sequence_de_terminal(tmp_path, capsys):
    rep = scan(tmp_path, "photo.jpg", gzip.compress(b"\x1b]0;piege\x07 password=Abcdef12\n"))
    assert "L'extension .jpg ne correspond pas" in titles(rep)
    rep.end()
    assert "\x1b" not in capsys.readouterr().out


# ── Branchement ───────────────────────────────────────────────────────────────

def test_lignes_relues_par_chocoscan():
    lines = "\n".join(["$ chocoscan file-scan", filescan.HINT_TAG + json.dumps({"title": "Flag : x", "severity": "high", "target": "a.png"}),
                       filescan.HINT_TAG + "[1]", filescan.HINT_TAG + "{cassé", filescan.HINT_TAG + json.dumps({"title": 3}),
                       '[SECRET] {"file":"0.pcap","user":"nathan","secret":"x","kind":"mot de passe","service":"ftp","host":"10.10.11.9"}',
                       "[HOTE] dev.box.htb"])
    res = get_parser("pistes")(None, lines, State(name="b", target="10.10.11.9"))
    assert [(f.source, f.title, f.severity) for f in res.findings] == [("fichier", "a.png : Flag : x", "high")]
    assert [(c.user, c.service, c.source) for c in res.creds] == [("nathan", "ftp", "fichier analysé (0.pcap, vers 10.10.11.9)")]
    assert [h.name for h in res.hostnames] == ["dev.box.htb"]


def test_deposer_puis_analyser(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    path = capture(tmp_path / "x", FTP)
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": SERVER})
        url = "/api/workspaces/box/loot/upload"
        assert c.post(url, params={"filename": "a"}, content=b"x").status_code in (401, 403)
        assert c.post(url, headers=H, params={"filename": "a"}, content=b"").status_code == 400
        first = c.post(url, headers=H, params={"filename": "../../0.pcap"}, content=path.read_bytes()).json()
        assert first["name"] == "0.pcap" and Path(first["path"]).parent == Workspace("box").dir / "loot"
        assert c.post(url, headers=H, params={"filename": "0.pcap"}, content=b"autre").json()["name"] == "0-2.pcap"
        monkeypatch.setattr("chocoscan.loot.MAX_UPLOAD", 10)
        assert c.post(url, headers=H, params={"filename": "gros"}, content=b"x" * 11).status_code == 413
        assert "gros" not in [f["name"] for f in c.get("/api/workspaces/box/loot", headers=H).json()["files"]]
        argv = build_argv(load_registry().get("file-scan"), {"loot_file": first["path"], "ws_dir": str(Workspace("box").dir), "out": "/x"})
    done = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8")
    assert done.returncode == 0, done.stderr
    res = get_parser("pistes")(None, done.stdout, Workspace("box").load())
    assert [(c.user, c.secret, c.service) for c in res.creds] == [("nathan", "Buck3t!", "ftp")]
    assert (Workspace("box").dir / "loot" / "extraits" / "0.pcap" / "notes.txt").is_file()
