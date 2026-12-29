"""
Lecture d'une capture réseau (.pcap, .pcapng) sans Wireshark : conversations TCP remises dans l'ordre,
identifiants qui passent en clair (FTP, Telnet, HTTP, POP3, IMAP, SMTP, SNMP), hashes NetNTLM et fichiers
transférés (HTTP, FTP). Utilisé par « chocoscan file-scan ».
"""

from __future__ import annotations

import base64
import binascii
import heapq
import json
import re
import struct
import zlib
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
WIFI_LINKS = {105, 119, 127, 163}
MAX_PACKETS = 2_000_000
MAX_STREAM = 32 * 1024 * 1024               # par sens d'une conversation
MAX_TOTAL = 400 * 1024 * 1024
MAX_WAITING = 2000                          # segments en avance : au-delà, celui qui manque n'a pas été capturé
MAX_FILES = 200

_USER_FIELD = re.compile(r"(?i)^(?:.*[\[_.\-])?(?:user(?:_?name)?|login|log|email|e-?mail|uname|account|identifiant|usr)\]?$")
_PASS_FIELD = re.compile(r"(?i)(?:pass(?:word|wd)?|pwd|mot_?de_?passe|mdp)\]?$")
_HTTP_REQ = re.compile(rb"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|PROPFIND) (\S{1,8000}) HTTP/1\.[01]\r\n")
_IMAP_LOGIN = re.compile(rb'(?im)^\S+ LOGIN (?:"((?:[^"\\]|\\.)*)"|(\S+)) (?:"((?:[^"\\]|\\.)*)"|(\S+))\r?$')
_LOGIN_PROMPT = re.compile(rb"(?i)(?:login|username|user name|utilisateur) ?: ?$")
_PASS_PROMPT = re.compile(rb"(?i)(?:password|passwd|mot de passe)(?: for [^:]{1,40})? ?: ?$")


@dataclass
class Conversation:
    """Une conversation TCP : le client est celui qui l'a ouverte."""
    client: tuple[str, int]
    server: tuple[str, int]
    sent: bytes = b""                                            # client -> serveur
    received: bytes = b""                                        # serveur -> client
    turns: list[tuple[bool, bytes]] = field(default_factory=list)    # (vient du client ?, données), dans l'ordre


@dataclass
class Capture:
    packets: int = 0
    wifi: bool = False
    truncated: bool = False
    protocols: Counter = field(default_factory=Counter)
    talkers: Counter = field(default_factory=Counter)
    conversations: list[Conversation] = field(default_factory=list)
    datagrams: list[tuple[str, int, str, int, bytes]] = field(default_factory=list)


def is_capture(head: bytes) -> bool:
    return head[:4] in PCAP_MAGIC or (head[:4] == PCAPNG_MAGIC and head[8:12] in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"))


def frames(path: Path) -> Iterator[tuple[int, bytes]]:
    """(type de lien, trame) pour chaque paquet. Une capture coupée s'arrête au dernier paquet entier."""
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic in PCAP_MAGIC:
            end = PCAP_MAGIC[magic]
            head = f.read(20)
            if len(head) < 20:
                return
            link = struct.unpack(end + "I", head[16:20])[0] & 0xFFFF
            while len(rec := f.read(16)) == 16:
                size = struct.unpack(end + "I", rec[8:12])[0]
                if size > 1 << 24 or len(data := f.read(size)) < size:
                    return
                yield link, data
            return
        f.seek(0)
        end, links = "<", []
        while len(rec := f.read(8)) == 8:
            if rec[:4] == PCAPNG_MAGIC:                          # nouvelle section : l'ordre des octets peut changer
                order = f.read(4)
                end, links = (">" if order == b"\x1a\x2b\x3c\x4d" else "<"), []
                size = struct.unpack(end + "I", rec[4:])[0]
                if size < 16 or size > 1 << 26:
                    return
                f.seek(size - 12, 1)
                continue
            kind, size = struct.unpack(end + "II", rec)
            if size < 12 or size > 1 << 26 or len(body := f.read(size - 8)) < size - 8:
                return
            if kind == 1:
                links.append(struct.unpack(end + "H", body[:2])[0])
            elif kind == 6 and len(body) >= 24:
                iface, _, _, cap = struct.unpack(end + "IIII", body[:16])
                if iface < len(links):
                    yield links[iface], body[20:20 + cap]
            elif kind == 3 and links:
                yield links[0], body[4:-4]


def _ip_payload(link: int, data: bytes) -> bytes | None:
    if link == 1:
        offset, proto = 14, data[12:14]
        while proto in (b"\x81\x00", b"\x88\xa8"):               # VLAN
            proto, offset = data[offset + 2:offset + 4], offset + 4
        return data[offset:] if proto in (b"\x08\x00", b"\x86\xdd") else None
    if link == 113:
        return data[16:]
    if link == 276:
        return data[20:]
    if link in (0, 108):
        return data[4:]
    if link in (12, 14, 101, 228, 229):
        return data
    return None


def _segment(ip: bytes) -> tuple[int, str, str, bytes] | None:
    """(protocole, source, destination, contenu) d'un paquet IPv4 ou IPv6 non fragmenté."""
    if len(ip) >= 20 and ip[0] >> 4 == 4:
        size, total = (ip[0] & 15) * 4, struct.unpack(">H", ip[2:4])[0]
        if struct.unpack(">H", ip[6:8])[0] & 0x3FFF:
            return None
        body = ip[size:total] if total >= size else ip[size:]    # total nul : carte réseau qui segmente elle-même
        return ip[9], ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20])), body
    if len(ip) >= 40 and ip[0] >> 4 == 6:
        import ipaddress
        proto, body = ip[6], ip[40:]
        while proto in (0, 43, 60) and len(body) >= 8:           # en-têtes d'extension
            proto, body = body[0], body[(body[1] + 1) * 8:]
        return proto, str(ipaddress.ip_address(ip[8:24])), str(ipaddress.ip_address(ip[24:40])), body
    return None


class _Side:
    """Un sens d'une conversation : remet les segments dans l'ordre, sans les répétitions."""

    def __init__(self):
        self.first: int | None = None                            # numéro TCP du premier octet
        self.at = 0                                              # nombre d'octets déjà remis dans l'ordre (ou perdus)
        self.data = bytearray()
        self.waiting: list[tuple[int, bytes]] = []               # tas (position, contenu) : arrivés avant la suite

    def _ahead(self, seq: int) -> int:
        """Écart entre ce numéro et l'octet attendu. Le compteur TCP repasse par zéro au bout de 4 Go."""
        return ((seq - self.first - self.at + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)

    def opened(self, seq: int) -> bool:
        """Vrai si ce SYN est celui de cette conversation, envoyé une deuxième fois."""
        return self.first is not None and -self.at <= self._ahead(seq + 1) <= 0

    def add(self, seq: int, data: bytes, syn: bool) -> bytes:
        if syn:
            if not self.opened(seq):
                self.first = seq + 1 - self.at
            return b""
        if not data or len(self.data) >= MAX_STREAM:
            return b""
        if self.first is None:
            self.first = seq
        ahead = self._ahead(seq)
        if ahead + len(data) <= 0:                               # déjà vu en entier
            return b""
        heapq.heappush(self.waiting, (self.at + ahead, data))
        if ahead <= 0:
            return self._take(0)
        return self._take(1) if len(self.waiting) >= MAX_WAITING else b""       # paquet jamais capturé : on continue sans lui

    def _take(self, holes: int) -> bytes:
        """Ce qui se suit à partir de l'octet attendu, en sautant au plus `holes` trous."""
        new = bytearray()
        while self.waiting:
            start, data = self.waiting[0]
            if start > self.at:
                if not holes:
                    break
                holes, self.at = holes - 1, start
            heapq.heappop(self.waiting)
            fresh = data[self.at - start:]
            new += fresh
            self.at += len(fresh)
        self.data += new
        return bytes(new)

    def flush(self) -> bytes:
        """À la fin : ce qui attendait un paquet perdu."""
        return self._take(len(self.waiting))


def read(path: Path) -> Capture:
    cap, flows, order, total = Capture(), {}, [], 0
    for link, frame in frames(path):
        cap.packets += 1
        if cap.packets > MAX_PACKETS or total > MAX_TOTAL:
            cap.truncated = True
            break
        if link in WIFI_LINKS:
            cap.wifi = True
            continue
        ip = _ip_payload(link, frame)
        seg = _segment(ip) if ip else None
        if not seg:
            continue
        proto, src, dst, body = seg
        cap.talkers[src] += 1
        if proto == 17 and len(body) >= 8:
            sport, dport, size = struct.unpack(">HHH", body[:6])
            cap.protocols[f"UDP {min(sport, dport)}"] += 1
            if len(cap.datagrams) < 200_000 and {sport, dport} & {53, 69, 161, 162}:
                cap.datagrams.append((src, sport, dst, dport, body[8:max(size, 8)]))
        elif proto == 6 and len(body) >= 20:
            sport, dport, seq = struct.unpack(">HHI", body[:8])
            flags, data = body[13], body[(body[12] >> 4) * 4:]
            here, there = (src, sport), (dst, dport)
            key = (here, there) if here < there else (there, here)
            flow = flows.get(key)
            if flow is None or (flags & 0x12 == 0x02 and flow[1].turns and not flow[0][here].opened(seq)):   # le port a resservi
                client = here if flags & 0x12 == 0x02 or (flags & 0x12 != 0x12 and sport > dport) else there
                flow = flows[key] = ({here: _Side(), there: _Side()},
                                     Conversation(client, there if client == here else here))
                order.append(flow)
            total += len(data)
            new = flow[0][here].add(seq, data, bool(flags & 2))
            if new:
                flow[1].turns.append((here == flow[1].client, new))
    for sides, conv in order:
        for who, side in sides.items():
            if new := side.flush():
                conv.turns.append((who == conv.client, new))
        conv.sent, conv.received = bytes(sides[conv.client].data), bytes(sides[conv.server].data)
        if conv.turns:
            cap.conversations.append(conv)
            cap.protocols[f"TCP {conv.server[1]}"] += 1
    return cap


# ── Identifiants en clair ─────────────────────────────────────────────────────

def _text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _b64(data: bytes | str) -> bytes:
    raw = data.encode() if isinstance(data, str) else data
    try:
        return base64.b64decode(raw.strip() + b"=" * (-len(raw.strip()) % 4), validate=True)
    except (binascii.Error, ValueError):
        return b""


def _hit(service: str, conv: Conversation, user: str, secret: str, kind: str = "mot de passe") -> dict:
    return {"user": user, "secret": secret, "kind": kind, "service": service, "host": conv.server[0], "port": conv.server[1]}


def _user_pass(conv: Conversation) -> Iterator[dict]:
    """FTP et POP3 : USER x puis PASS y."""
    if not re.search(rb"(?im)^PASS ", conv.sent) or not conv.received.startswith((b"220", b"+OK", b"2", b"3")):
        return
    service, user = "pop3" if conv.received.startswith(b"+OK") else "ftp", ""
    for line in conv.sent.splitlines():
        word, _, value = line.partition(b" ")
        if word.upper() == b"USER":
            user = _text(value.strip())
        elif word.upper() == b"PASS" and value and user.lower() not in ("anonymous", "ftp"):
            yield _hit(service, conv, user, _text(value))


def _telnet(conv: Conversation) -> Iterator[dict]:
    if conv.server[1] != 23 and not conv.received.startswith(b"\xff"):
        return
    screen, typed, state, user = b"", bytearray(), "", ""
    for from_client, raw in conv.turns:
        data = re.sub(rb"\xff(?:\xfa.*?\xff\xf0|[\xfb-\xfe].|[^\xff])", b"", raw, flags=re.S)
        if not from_client:
            screen = (screen + data)[-300:]
            if _PASS_PROMPT.search(screen):
                state, typed = "password", bytearray()
            elif _LOGIN_PROMPT.search(screen):
                state, typed = "login", bytearray()
            continue
        if not state:
            continue
        for ch in data:
            if ch in (8, 127):
                del typed[-1:]
            elif ch in (10, 13):
                if state == "login" and typed:
                    user, state = _text(bytes(typed)), ""
                elif state == "password" and typed:
                    yield _hit("telnet", conv, user, _text(bytes(typed)))
                    state = ""
                typed, screen = bytearray(), b""
                break
            elif ch >= 32:
                typed.append(ch)


def _mail_auth(conv: Conversation) -> Iterator[dict]:
    """IMAP LOGIN, et AUTH PLAIN / LOGIN de SMTP, POP3 et IMAP."""
    if conv.received.startswith(b"* OK"):
        for m in _IMAP_LOGIN.finditer(conv.sent):
            user, secret = (re.sub(rb"\\(.)", rb"\1", m[a]) if m[a] is not None else m[b] for a, b in ((1, 2), (3, 4)))
            yield _hit("imap", conv, _text(user), _text(secret))
    service = {b"+": "pop3", b"*": "imap"}.get(conv.received[:1], "smtp")
    lines = conv.sent.splitlines()
    for i, line in enumerate(lines):
        m = re.match(rb"(?i)(?:\S+ )?AUTH(?:ENTICATE)? (PLAIN|LOGIN)(?: (\S+))?$", line.strip())
        if not m:
            continue
        values = ([m[2]] if m[2] else []) + lines[i + 1:i + 3]
        if m[1].upper() == b"PLAIN" and values:
            parts = _b64(values[0]).split(b"\0")
            if len(parts) == 3 and parts[2]:
                yield _hit(service, conv, _text(parts[1] or parts[0]), _text(parts[2]))
        elif m[1].upper() == b"LOGIN" and len(values) >= 2:
            user, secret = _b64(values[0]), _b64(values[1])
            if user and secret:
                yield _hit(service, conv, _text(user), _text(secret))


def _split_http(data: bytes, start: int, stop: int | None = None) -> tuple[dict[str, str], int]:
    """En-têtes à partir de `start` (après la première ligne) et début du corps."""
    end = data.find(b"\r\n\r\n", start - 2, stop)
    if end < 0:
        return {}, len(data)
    headers = {}
    for line in _text(data[start:end]).split("\r\n"):
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return headers, end + 4


def _form_login(pairs: list[tuple[str, str]]) -> tuple[str, str] | None:
    secret = next((v for k, v in pairs if v and _PASS_FIELD.search(k)), "")
    user = next((v for k, v in pairs if v and _USER_FIELD.match(k)), "")
    return (user, secret) if secret else None


def requests(conv: Conversation) -> Iterator[tuple[str, dict[str, str], bytes]]:
    """(chemin, en-têtes, corps) de chaque requête HTTP."""
    found = list(_HTTP_REQ.finditer(conv.sent))
    for m, following in zip(found, [*(n.start() for n in found[1:]), len(conv.sent)]):
        headers, body = _split_http(conv.sent, m.end(), following)
        size = int(headers["content-length"]) if re.fullmatch(r"\d{1,9}", headers.get("content-length", "")) else 0
        yield _text(m[1]), headers, conv.sent[body:body + size]


def _http(conv: Conversation) -> Iterator[dict]:
    for path, headers, body in requests(conv):
        scheme, _, value = headers.get("authorization", "").partition(" ")
        if scheme.lower() == "basic":
            user, sep, secret = _text(_b64(value)).partition(":")
            if sep and secret:
                yield _hit("web", conv, user, secret)
        pairs = parse_qsl(urlsplit(path).query)
        kind = headers.get("content-type", "").lower()
        if "json" in kind:
            try:
                obj = json.loads(body)
            except (ValueError, RecursionError):
                obj = None
            if isinstance(obj, dict):
                pairs += [(str(k), v) for k, v in obj.items() if isinstance(v, str)]
        elif "multipart" in kind:
            pairs += [(_text(n), _text(v)) for n, v in
                      re.findall(rb'name="([^"\r\n]{1,80})"\r\n\r\n([^\r\n]{1,200})\r\n', body)]
        elif body[:1] not in (b"{", b"<"):
            pairs += parse_qsl(_text(body[:20000]))
        if found := _form_login(pairs):
            yield _hit("web", conv, *found)


def _ntlm_field(msg: bytes, at: int) -> bytes:
    size, _, offset = struct.unpack("<HHI", msg[at:at + 8])
    return msg[offset:offset + size]


def _ntlm(conv: Conversation) -> Iterator[dict]:
    """NetNTLMv1 / v2 : défi du serveur et réponse du client (SMB, HTTP, LDAP…)."""
    challenge = b""
    for from_client, data in conv.turns:
        blobs = [data[m.start():] for m in re.finditer(rb"NTLMSSP\0", data)]
        blobs += [_b64(m[1]) for m in re.finditer(rb"(?i)(?:NTLM|Negotiate) (TlRMTVNTUA[A-Za-z0-9+/=]+)", data)]
        for msg in blobs:
            kind = msg[8:12]
            if kind == b"\x02\0\0\0" and not from_client:
                challenge = msg[24:32]
            elif kind == b"\x03\0\0\0" and from_client and len(challenge) == 8 and len(msg) >= 64:
                flags = struct.unpack("<I", msg[60:64])[0]
                code = "utf-16-le" if flags & 1 else "latin-1"
                domain, user = (_ntlm_field(msg, at).decode(code, "replace") for at in (28, 36))
                lm, nt = _ntlm_field(msg, 12), _ntlm_field(msg, 20)
                if not user or len(nt) < 24:
                    continue
                secret = (f"{user}::{domain}:{challenge.hex()}:{nt[:16].hex()}:{nt[16:].hex()}" if len(nt) > 24 else
                          f"{user}::{domain}:{lm.hex()}:{nt.hex()}:{challenge.hex()}")
                yield _hit("smb" if conv.server[1] in (139, 445) else "", conv, user, secret, "hash")


def _snmp(cap: Capture) -> Iterator[dict]:
    for src, sport, dst, dport, data in cap.datagrams:
        if 161 not in (sport, dport) and dport != 162:
            continue
        m = re.match(rb"\x30(?:[\x00-\x7f]|\x81.|\x82..)\x02\x01[\x00\x01]\x04([\x01-\x7f])", data, re.S)
        if m:
            name = _text(data[m.end():m.end() + m[1][0]])
            host = src if sport == 161 else dst
            if name.isprintable() and name != "public":
                yield {"user": "", "secret": name, "kind": "mot de passe", "service": "snmp", "host": host, "port": 161}


def credentials(cap: Capture) -> list[dict]:
    out, seen = [], set()
    for hits in [*(reader(conv) for conv in cap.conversations
                   for reader in (_user_pass, _telnet, _mail_auth, _http, _ntlm)), _snmp(cap)]:
        try:
            for hit in hits:
                key = (hit["service"], hit["user"].lower(), hit["secret"] if hit["kind"] != "hash" else "", hit["host"])
                if key not in seen:
                    seen.add(key)
                    out.append(hit)
        except (struct.error, IndexError, ValueError):           # message coupé ou volontairement faux
            continue
    return out


# ── Noms et fichiers ──────────────────────────────────────────────────────────

def dns_names(cap: Capture) -> list[str]:
    names: Counter = Counter()
    for _, sport, _, dport, data in cap.datagrams:
        if 53 not in (sport, dport) or len(data) < 17:
            continue
        labels, at = [], 12
        while at < len(data) and 0 < data[at] < 64:
            labels.append(_text(data[at + 1:at + 1 + data[at]]))
            at += data[at] + 1
        name = ".".join(labels).lower()
        if labels and name.isprintable() and not name.endswith((".arpa", ".local")):
            names[name] += 1
    return [n for n, _ in names.most_common()]


def _dechunk(data: bytes) -> bytes:
    out, at = bytearray(), 0
    while (end := data.find(b"\r\n", at, at + 100)) >= 0:
        size_text = data[at:end].split(b";")[0].strip()
        if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", size_text) or not (size := int(size_text, 16)):
            break
        out += data[end + 2:end + 2 + size]
        at = end + 4 + size
    return bytes(out)


def _http_files(conv: Conversation) -> Iterator[tuple[str, bytes]]:
    paths = [p for p, _, _ in requests(conv)]
    at, index = 0, 0
    while (m := re.compile(rb"HTTP/1\.[01] (\d{3})[^\r\n]*\r\n").search(conv.received, at)):
        headers, body = _split_http(conv.received, m.end())
        if m[1][:1] == b"1":                                     # 100 Continue : la vraie réponse suit
            at = body
            continue
        size = headers.get("content-length", "")
        if "chunked" in headers.get("transfer-encoding", "").lower():
            stop = conv.received.find(b"\r\n0\r\n", body - 2)
            stop = len(conv.received) if stop < 0 else stop + 5
            data = _dechunk(conv.received[body:stop])
        elif m[1] in (b"204", b"304"):
            stop, data = body, b""
        else:
            stop = body + int(size) if re.fullmatch(r"\d{1,9}", size) else len(conv.received)
            data = conv.received[body:stop]
        if headers.get("content-encoding", "").lower() == "gzip":
            try:
                data = zlib.decompressobj(31).decompress(data, MAX_STREAM)
            except zlib.error:
                pass
        name = unquote(urlsplit(paths[index]).path.rsplit("/", 1)[-1]) if index < len(paths) else ""
        index, at = index + 1, max(stop, m.end())
        if data and m[1] in (b"200", b"206"):
            yield name or "index.html", data


def files(cap: Capture) -> list[tuple[str, bytes]]:
    """Fichiers transférés en HTTP et en FTP : (nom, contenu)."""
    out: list[tuple[str, bytes]] = []
    ports: dict[int, str] = {}
    for conv in cap.conversations:
        if not re.search(rb"(?im)^(?:RETR|STOR) ", conv.sent):
            continue
        port = 0
        for from_client, data in conv.turns:
            for line in data.splitlines():
                if from_client and (m := re.match(rb"(?i)PORT (?:\d+,){4}(\d+),(\d+)", line)):
                    port = int(m[1]) * 256 + int(m[2])
                elif not from_client and (m := re.search(rb"^227 .*?\((?:\d+,){4}(\d+),(\d+)\)", line)):
                    port = int(m[1]) * 256 + int(m[2])
                elif from_client and (m := re.match(rb"(?i)EPRT \|\d\|[^|]+\|(\d{1,5})\|", line)):
                    port = int(m[1])
                elif not from_client and (m := re.search(rb"^229 .*?\(\|\|\|(\d{1,5})\|\)", line)):
                    port = int(m[1])
                elif from_client and port and (m := re.match(rb"(?i)(?:RETR|STOR) (.+)", line)):
                    ports[port], port = _text(m[1].strip()).replace("\\", "/").rsplit("/", 1)[-1], 0
    for conv in cap.conversations:
        name = ports.get(conv.server[1]) or ports.get(conv.client[1])
        if name:
            out.append((name, conv.received or conv.sent))
        elif conv.received.startswith(b"HTTP/1."):
            out += _http_files(conv)
        if len(out) >= MAX_FILES:
            break
    return out[:MAX_FILES]


def plain_texts(cap: Capture) -> Iterator[tuple[str, str]]:
    """Conversations lisibles d'un protocole inconnu (nc, reverse shell…) : (nom, texte)."""
    for conv in cap.conversations:
        data = b"".join(d for _, d in conv.turns)[:2_000_000]
        if not data or conv.received.startswith(b"HTTP/1.") or _HTTP_REQ.match(conv.sent):
            continue
        sample = data[:4000]
        if sum(c in (9, 10, 13) or 32 <= c < 127 for c in sample) >= 0.9 * len(sample):
            yield f"{conv.client[0]}:{conv.client[1]} -> {conv.server[0]}:{conv.server[1]}", _text(data)
