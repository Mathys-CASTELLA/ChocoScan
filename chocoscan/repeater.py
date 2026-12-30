"""
Repeater HTTP : envoyer une requête à la main, lire la réponse, ajuster et renvoyer.

Comme les autres outils, il ne parle qu'au scope du workspace : l'URL (et l'en-tête Host
s'il est changé) doivent être dans le scope et hors des exclusions, sinon la requête est
refusée avant de partir. Les redirections ne sont suivies que sur demande, et jamais
hors scope. L'en-tête imposé par le programme (bug bounty) est ajouté à chaque envoi.

L'historique est rangé dans le workspace (repeater.json et repeater/) : chaque envoi y garde la requête
exacte et un extrait de la réponse, pour la rejouer ou la modifier plus tard.
"""

from __future__ import annotations

import base64
import http.client
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
import uuid
import zlib
from urllib.parse import unquote, urlsplit

from chocoscan import filecache
from chocoscan.webtools import USER_AGENT, opener, socks_socket
from chocoscan.workspace import check_scope, host_in_scope, validate_header

METHOD_RE = re.compile(r"^[A-Z][A-Z0-9_-]{0,19}$")
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$")
MAX_HEADERS = 100
MAX_REQ_BODY = 1024 * 1024            # corps envoyé
MAX_RESP_BODY = 2 * 1024 * 1024       # corps reçu (lu au plus)
KEEP_BODY = 256 * 1024                # gardé dans l'historique
MAX_HISTORY = 200
# Gérés par ChocoScan : recalculés à chaque envoi (le corps change quand on l'édite)
DROPPED = {"content-length", "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "te"}
# http.sys (IIS) refuse un segment d'URL dont la forme DÉCODÉE dépasse ~260 caractères
# (« Invalid URL », 400). On prévient avant d'envoyer plutôt que de laisser un échec opaque.
HTTP_SYS_SEGMENT_LIMIT = 260


def parse_headers(text: str) -> list[tuple[str, str]]:
    """« Nom: valeur » par ligne. Refuse les retours à la ligne cachés et les noms invalides."""
    out: list[tuple[str, str]] = []
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        name, sep, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if not sep or not HEADER_NAME_RE.match(name):
            raise ValueError(f"En-tête invalide : {line[:80]!r} (attendu « Nom: valeur »)")
        if any(c in value for c in "\r\n\x00"):
            raise ValueError(f"Caractère interdit dans l'en-tête {name}")
        if len(value) > 8192:
            raise ValueError(f"En-tête {name} trop long")
        out.append((name, value))
    if len(out) > MAX_HEADERS:
        raise ValueError(f"Trop d'en-têtes (max {MAX_HEADERS})")
    return out


FIELD_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$")


def parse_fields(text: str) -> list[tuple[str, str]]:
    """« nom=valeur » par ligne : les champs texte d'un multipart/form-data (à côté du fichier)."""
    out: list[tuple[str, str]] = []
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        name, sep, value = line.partition("=")
        name = name.strip()
        if not sep or not FIELD_NAME_RE.match(name):
            raise ValueError(f"Champ invalide : {line[:80]!r} (attendu « nom=valeur »)")
        out.append((name, value))
    return out


def basic_auth_header(user: str, password: str) -> tuple[str, str]:
    """(nom, valeur) de l'en-tête Authorization: Basic, prêt à ajouter aux en-têtes."""
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return "Authorization", f"Basic {token}"


def build_multipart(fields: list[tuple[str, str]], file_field: str, filename: str,
                     content: bytes, content_type: str) -> tuple[bytes, str]:
    """Corps multipart/form-data : les champs texte puis un fichier (octets bruts, sans
    réencodage). Renvoie (corps, en-tête Content-Type avec sa frontière)."""
    boundary = "ChocoScanBoundary" + uuid.uuid4().hex
    parts = []
    for name, value in fields:
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    if file_field:
        if not FIELD_NAME_RE.match(file_field):
            raise ValueError(f"Nom de champ fichier invalide : {file_field[:80]!r}")
        fname = (filename or "file").replace('"', "'").replace("\r", "").replace("\n", "")[:255]
        ctype = (content_type or "application/octet-stream").replace("\r", "").replace("\n", "")[:120]
        head = (f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field}"; '
                f'filename="{fname}"\r\nContent-Type: {ctype}\r\n\r\n').encode()
        parts.append(head + content + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def parse_raw(raw: str, scheme: str = "") -> dict:
    """Requête HTTP brute (« Copy request » de Burp, onglet Réseau du navigateur) vers ses champs."""
    raw = (raw or "").replace("\r\n", "\n").lstrip("\n")
    head, _sep, body = raw.partition("\n\n")
    lines = head.split("\n")
    m = re.match(r"^([A-Za-z]+)\s+(\S+)(?:\s+HTTP/[\d.]+)?\s*$", lines[0] if lines else "")
    if not m:
        raise ValueError("Première ligne attendue : « GET /chemin HTTP/1.1 »")
    method, target = m.group(1).upper(), m.group(2)
    headers = parse_headers("\n".join(lines[1:]))
    if target.startswith(("http://", "https://")):
        url = target
    else:
        host = next((v for k, v in headers if k.lower() == "host"), "")
        if not host:
            raise ValueError("En-tête Host absent : impossible de savoir à qui envoyer la requête")
        if not target.startswith("/"):
            raise ValueError("Chemin invalide sur la première ligne")
        if scheme not in ("http", "https"):
            scheme = "https" if host.endswith(":443") else "http"
        url = f"{scheme}://{host}{target}"
    # Host identique à l'URL : inutile de le garder (il est déduit de l'URL)
    netloc = urlsplit(url).netloc.lower()
    headers = [(k, v) for k, v in headers
               if k.lower() not in DROPPED and not (k.lower() == "host" and v.lower() == netloc)]
    return {"method": method, "url": url, "headers": "\n".join(f"{k}: {v}" for k, v in headers), "body": body}


def _validate_host_header(value: str, scope: list[str], exclude: list[str]) -> str:
    """Valide strictement l'en-tête Host (sans userinfo `@`, chemin `/` ou port invalide) et vérifie le scope."""
    v = (value or "").strip()
    if not v or any(c in v for c in "@/?# \t\r\n"):
        raise PermissionError(f"En-tête Host invalide ou hors scope : {value}")
    try:
        p = urlsplit("//" + v)
        host = p.hostname or ""
        if p.username is not None or p.password is not None or p.path or p.query or p.fragment:
            raise PermissionError(f"En-tête Host invalide : {value}")
        if p.port is not None and p.port == 0:
            raise PermissionError(f"Port invalide dans l'en-tête Host : {value}")
    except ValueError:
        raise PermissionError(f"En-tête Host invalide : {value}") from None
    if not host or not host_in_scope(host, scope, exclude):
        raise PermissionError(f"En-tête Host hors scope ou exclu : {value}")
    return host


def validate(state, method: str, url: str, headers_text: str, body: str) -> tuple[str, list[tuple[str, str]]]:
    """Contrôles avant envoi. ValueError = requête mal formée ; PermissionError = hors scope."""
    method = (method or "GET").strip().upper()
    if not METHOD_RE.match(method):
        raise ValueError("Méthode invalide (ex : GET, POST, PUT, PATCH, DELETE, OPTIONS)")
    url = (url or "").strip()
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("URL attendue : http(s)://hôte/chemin")
    try:
        if p.port is not None and p.port == 0:
            raise ValueError("Port invalide dans l'URL (1 à 65535)")
    except ValueError:
        raise ValueError("Port invalide dans l'URL (1 à 65535)") from None
    if any(c in url for c in " \r\n\x00"):
        raise ValueError("Espace ou retour à la ligne dans l'URL : encode-les (%20)")
    if len((body or "").encode()) > MAX_REQ_BODY:
        raise ValueError("Corps trop gros (1 Mo max)")
    headers = parse_headers(headers_text)
    try:
        check_scope({"url": url}, state.scope, state.exclude)
    except ValueError as e:
        raise PermissionError(str(e))
    for k, v in headers:       # vhost : le Host envoyé doit lui aussi être dans le scope
        if k.lower() == "host":
            _validate_host_header(v, state.scope, state.exclude)
    return method, headers


def _bounded_decompress(raw: bytes, wbits: int) -> bytes:
    d = zlib.decompressobj(wbits)
    out = d.decompress(raw, MAX_RESP_BODY + 1)
    if len(out) <= MAX_RESP_BODY:
        out += d.flush(MAX_RESP_BODY + 1 - len(out))
    return out[:MAX_RESP_BODY]


def decode_body(raw: bytes, encoding: str) -> tuple[bytes, str]:
    """Décompresse gzip / deflate de manière bornée en mémoire ; renvoie (corps, note éventuelle)."""
    enc = (encoding or "").lower().strip()
    try:
        if enc in ("gzip", "x-gzip"):
            return _bounded_decompress(raw, 16 + zlib.MAX_WBITS), ""
        if enc == "deflate":
            try:
                return _bounded_decompress(raw, zlib.MAX_WBITS), ""
            except zlib.error:
                return _bounded_decompress(raw, -zlib.MAX_WBITS), ""
    except (OSError, EOFError, zlib.error):
        return raw, f"corps {enc} illisible (tronqué ?), montré tel quel"
    if enc and enc != "identity":
        return raw, f"encodage {enc} non décodé"
    return raw, ""


def body_view(raw: bytes) -> dict:
    """Texte si c'en est, sinon base64 (image, binaire)."""
    if b"\x00" in raw[:4096]:
        return {"body": base64.b64encode(raw).decode(), "binary": True}
    return {"body": raw.decode("utf-8", "replace"), "binary": False}


def send(state, method: str, url: str, headers_text: str = "", body: str = "",
         follow: bool = False, insecure: bool = True, timeout: float = 20,
         socks: dict | None = None, file_field: str = "", file_name: str = "",
         file_b64: str = "", file_content_type: str = "",
         basic_auth_user: str = "", basic_auth_password: str = "") -> dict:
    """Envoie la requête et renvoie l'entrée d'historique (requête + réponse), sans lever sur une erreur réseau.

    `socks` : `{host, port}` d'un tunnel de pivot. La requête sort alors par le tunnel,
    ce qui permet de viser une application interne (172.17.0.1, 10.0.0.x…) que ta machine
    ne joint pas directement.

    `file_b64` : octets bruts d'un fichier (base64), envoyé comme un multipart/form-data
    sous `file_field` (défaut « file ») avec `file_name`/`file_content_type` ; `body` devient
    alors les autres champs du formulaire (« nom=valeur » par ligne). `basic_auth_user` ajoute
    l'en-tête Authorization: Basic (si aucune n'est déjà posée à la main dans `headers_text`).
    """
    method, headers = validate(state, method, url, headers_text, body)
    if basic_auth_user and not any(k.lower() == "authorization" for k, _ in headers):
        headers = headers + [basic_auth_header(basic_auth_user, basic_auth_password)]
    if file_b64:
        try:
            content = base64.b64decode(file_b64, validate=True)
        except ValueError:
            raise ValueError("Fichier : base64 invalide")
        data, ctype = build_multipart(parse_fields(body), file_field or "file", file_name, content, file_content_type)
        if len(data) > MAX_REQ_BODY:
            raise ValueError("Corps trop gros (1 Mo max)")
        headers = [(k, v) for k, v in headers if k.lower() != "content-type"] + [("Content-Type", ctype)]
    else:
        data = body.encode() if body else None
    names = {k.lower() for k, _ in headers}
    send_headers = [(k, v) for k, v in headers if k.lower() not in DROPPED]
    if "accept-encoding" in names:       # brotli / zstd illisibles sans dépendance : on ne les propose pas
        send_headers = [(k, ", ".join(x for x in (s.strip() for s in v.split(",")) if x and x.split(";")[0] in ("gzip", "deflate", "identity")) or "identity")
                        if k.lower() == "accept-encoding" else (k, v) for k, v in send_headers]
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in send_headers:
        req.add_header(k.capitalize() if k.lower() == "host" else k, v)
    if data and "content-type" not in names:
        req.add_header("Content-Type", "application/json" if body.lstrip()[:1] in "{[" else "application/x-www-form-urlencoded")
    op = opener(state.header or "", insecure=insecure, state=state, socks=socks)
    if not follow:                       # comme Burp : la 3xx est montrée telle quelle
        for h in op.handlers:
            if isinstance(h, urllib.request.HTTPRedirectHandler):
                h.redirect_request = lambda *a, **k: None
    resp: dict = {"status": 0, "reason": "", "headers": [], "body": "", "binary": False,
                  "size": 0, "truncated": False, "note": "", "error": "", "final_url": url}
    t0 = time.monotonic()
    raw = b""
    try:
        try:
            r = op.open(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            r = e
        try:
            raw = r.read(MAX_RESP_BODY + 1) if getattr(r, "fp", None) is not None else b""
        finally:
            r.close()
        resp["status"] = getattr(r, "status", None) or r.code
        resp["reason"] = str(getattr(r, "reason", "") or "")
        resp["headers"] = [[k, v] for k, v in (r.headers.items() if r.headers else [])]
        resp["final_url"] = r.geturl() or url
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as e:
        err = str(getattr(e, "reason", e)) or type(e).__name__
        hint = " (certificat invalide ? coche « Ignorer le certificat »)" if re.search(r"(?i)certificate|ssl|tls", err) else ""
        resp["error"] = err + hint
    resp["elapsed_ms"] = round((time.monotonic() - t0) * 1000)
    if len(raw) > MAX_RESP_BODY:
        raw, resp["truncated"] = raw[:MAX_RESP_BODY], True
    enc = next((v for k, v in resp["headers"] if k.lower() == "content-encoding"), "")
    raw, resp["note"] = decode_body(raw, enc)
    sent = [k.lower() for k, _ in send_headers]
    if twice := sorted({k for k, _ in send_headers if sent.count(k.lower()) > 1}):
        resp["note"] = " ; ".join(filter(None, [resp["note"], f"{', '.join(twice)} en double : seul le dernier est "
                                                "parti, coche le mode brut pour les envoyer tous"]))
    resp["size"] = len(raw)
    resp.update(body_view(raw))
    if socks:
        resp["via"] = f"tunnel SOCKS {socks.get('host', '127.0.0.1')}:{socks.get('port')}"
    req_body = body_view(data) if file_b64 else {"body": body or "", "binary": False}
    return {"id": uuid.uuid4().hex[:10], "ts": time.time(),
            "request": {"method": method, "url": url, "headers": "\n".join(f"{k}: {v}" for k, v in headers),
                        **req_body, "follow": bool(follow), "insecure": bool(insecure),
                        "via_tunnel": bool(socks), "raw": False},
            "response": resp}


# ── Envoi RAW : octets exacts du chemin, sans réencodage urllib ───────────────
# Certains exploits (RCE path-based IIS/ASP.NET type NemesIIS) ont besoin d'octets
# bruts dans le request-target : backslashes, « ? » multiples, segments « ... »,
# U+2028… urllib réencode tout ça. En mode RAW on parle la socket nous-mêmes (à la
# Burp) : la ligne de requête part telle quelle. Le scope reste appliqué comme ailleurs.

def split_target(url: str) -> tuple[str, int, str, str, str]:
    """De l'URL -> (hôte, port, schéma, request-target BRUT, authority), sans toucher au chemin.

    Le request-target est extrait à la main de la chaîne (et non via urlsplit, qui
    normaliserait), pour que les octets voulus par l'exploit partent intacts.
    """
    m = re.match(r"^(https?)://([^/?#]+)(.*)$", (url or "").strip(), re.I)
    if not m:
        raise ValueError("URL attendue : http(s)://hôte/chemin")
    scheme, authority, target = m.group(1).lower(), m.group(2), m.group(3)
    if any(c in target for c in "\r\n\x00"):
        raise ValueError("Retour à la ligne ou octet nul dans le chemin")
    if not target.startswith("/"):       # http://hôte, http://hôte?x -> request-target commence par /
        target = "/" + target
    p = urlsplit(f"//{authority}")
    host = p.hostname or ""
    if not host:
        raise ValueError("Hôte absent dans l'URL")
    try:
        raw_port = p.port
    except ValueError:
        raise ValueError("Port invalide dans l'URL")
    if raw_port is not None:
        if raw_port == 0:
            raise ValueError("Port invalide dans l'URL")
        port = raw_port
    else:
        port = 443 if scheme == "https" else 80
    host_fmt = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    clean_authority = host_fmt if port == default_port else f"{host_fmt}:{port}"
    return host, port, scheme, target, clean_authority


def segment_warnings(target: str) -> list[str]:
    """Avertit sur chaque segment du chemin dont la forme DÉCODÉE dépasse la limite http.sys."""
    path = target.split("?", 1)[0].split("#", 1)[0]
    out = []
    for seg in path.split("/"):
        if not seg:
            continue
        dec = len(unquote(seg))
        if dec > HTTP_SYS_SEGMENT_LIMIT:
            short = seg if len(seg) <= 40 else seg[:40] + "…"
            out.append(f"segment « {short} » : {dec} caractères décodés (> {HTTP_SYS_SEGMENT_LIMIT}) "
                       f"— http.sys (IIS) répond « 400 Invalid URL ». Raccourcis le chemin "
                       f"(mets la charge utile longue dans un en-tête).")
    return out


def _dechunk(body: bytes) -> bytes:
    """Décode un corps « Transfer-Encoding: chunked » (au mieux ; renvoie tel quel si cassé)."""
    out, i, n = bytearray(), 0, len(body)
    while i < n:
        j = body.find(b"\r\n", i)
        if j < 0:
            break
        try:
            size = int(body[i:j].split(b";", 1)[0].strip(), 16)
        except ValueError:
            return bytes(body)
        if size < 0:
            return bytes(body)
        if size == 0:
            return bytes(out)
        start = j + 2
        out += body[start:start + size]
        i = start + size + 2
    return bytes(out)


def parse_response_bytes(raw: bytes) -> tuple[int, str, list[list[str]], bytes]:
    """Réponse HTTP brute -> (statut, raison, en-têtes, corps)."""
    rest = raw
    status, reason, headers, body = 0, "", [], b""
    while True:
        head, sep, body = rest.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        status, reason, headers = 0, "", []
        m = re.match(rb"HTTP/[\d.]+\s+(\d{3})\s*(.*)$", lines[0] if lines else b"")
        if m:
            status, reason = int(m.group(1)), m.group(2).decode("latin-1", "replace").strip()
        for line in lines[1:]:
            k, csep, v = line.partition(b":")
            if csep:
                headers.append([k.decode("latin-1", "replace").strip(), v.decode("latin-1", "replace").strip()])
        # Réponse intermédiaire 100 Continue (fréquente sur IIS/ASP.NET en POST) : passer à la réponse finale
        if sep and 100 <= status < 200 and status != 101 and body.startswith(b"HTTP/"):
            rest = body
            continue
        break
    if any(k.lower() == "transfer-encoding" and "chunked" in v.lower() for k, v in headers):
        body = _dechunk(body)
    return status, reason, headers, body


def _sni_hostname(host: str, headers: list[tuple[str, str]]) -> str:
    """SNI TLS : si l'URL vise une IP mais qu'un en-tête Host porte un nom de domaine, on l'utilise."""
    import ipaddress
    for k, v in headers:
        if k.lower() == "host":
            vhost = urlsplit("//" + v).hostname or ""
            if vhost:
                try:
                    ipaddress.ip_address(vhost)
                except ValueError:
                    return vhost
    return host


def send_raw(state, method: str, url: str, headers_text: str = "", body: str = "",
             insecure: bool = True, timeout: float = 20, socks: dict | None = None,
             file_field: str = "", file_name: str = "", file_b64: str = "",
             file_content_type: str = "", basic_auth_user: str = "", basic_auth_password: str = "") -> dict:
    """Comme `send`, mais parle la socket directement : le chemin part octet pour octet.

    Les redirections ne sont jamais suivies (on montre la réponse brute). Le scope est
    appliqué comme ailleurs (URL + en-tête Host). `socks` fait sortir par un tunnel de pivot.
    `file_b64`/`basic_auth_user` : voir `send()`.
    """
    method = (method or "GET").strip().upper()
    if not METHOD_RE.match(method):
        raise ValueError("Méthode invalide (ex : GET, POST, PUT, PATCH, DELETE, OPTIONS)")
    host, port, scheme, target, authority = split_target(url)
    headers = parse_headers(headers_text)
    try:
        check_scope({"url": f"{scheme}://{authority}/"}, state.scope, state.exclude)
    except ValueError as e:
        raise PermissionError(str(e))
    for k, v in headers:                 # vhost : le Host envoyé doit aussi être dans le scope
        if k.lower() == "host":
            _validate_host_header(v, state.scope, state.exclude)
    if basic_auth_user and not any(k.lower() == "authorization" for k, _ in headers):
        headers = headers + [basic_auth_header(basic_auth_user, basic_auth_password)]
    if file_b64:
        try:
            content = base64.b64decode(file_b64, validate=True)
        except ValueError:
            raise ValueError("Fichier : base64 invalide")
        data, ctype = build_multipart(parse_fields(body), file_field or "file", file_name, content, file_content_type)
        headers = [(k, v) for k, v in headers if k.lower() != "content-type"] + [("Content-Type", ctype)]
    else:
        data = body.encode("utf-8", "surrogatepass") if body else b""
    if len(data) > MAX_REQ_BODY:
        raise ValueError("Corps trop gros (1 Mo max)")

    names = {k.lower() for k, _ in headers}
    out_headers = [(k, v) for k, v in headers if k.lower() not in DROPPED]
    if "host" not in names:
        out_headers.insert(0, ("Host", authority))
    if "user-agent" not in names:
        out_headers.append(("User-Agent", USER_AGENT))
    if state.header:                     # en-tête imposé par le programme (bug bounty)
        try:
            nm, _, val = validate_header(state.header).partition(":")
            if nm.strip().lower() not in names:
                out_headers.append((nm.strip(), val.strip()))
        except ValueError:
            pass
    if data:
        out_headers.append(("Content-Length", str(len(data))))
    out_headers.append(("Connection", "close"))
    req_line = f"{method} {target} HTTP/1.1"
    head = req_line + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in out_headers) + "\r\n"
    raw_req = head.encode("utf-8", "surrogatepass") + data

    resp: dict = {"status": 0, "reason": "", "headers": [], "body": "", "binary": False,
                  "size": 0, "truncated": False, "note": "", "error": "", "final_url": url,
                  "raw": True, "request_line": req_line, "warnings": segment_warnings(target)}
    t0 = time.monotonic()
    raw = b""
    hit_limit = False
    sock = None
    try:
        if socks:
            sock = socks_socket(socks.get("host", "127.0.0.1"), int(socks.get("port") or 1080), host, port, timeout)
        else:
            sock = socket.create_connection((host, port), timeout=timeout)
        if scheme == "https":
            ctx = ssl.create_default_context()
            if insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=_sni_hostname(host, headers))
        sock.settimeout(timeout)
        sock.sendall(raw_req)
        chunks, total = [], 0
        while total <= MAX_RESP_BODY:
            try:
                b = sock.recv(65536)
            except socket.timeout:
                if not chunks:
                    raise
                break
            if not b:
                break
            chunks.append(b)
            total += len(b)
        hit_limit = total > MAX_RESP_BODY
        raw = b"".join(chunks)
    except (OSError, ConnectionError, ssl.SSLError, ValueError) as e:
        err = str(getattr(e, "reason", e)) or type(e).__name__
        hint = " (certificat invalide ? coche « Ignorer le certificat »)" if re.search(r"(?i)certificate|ssl|tls", err) else ""
        resp["error"] = err + hint
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    resp["elapsed_ms"] = round((time.monotonic() - t0) * 1000)
    if not resp["error"]:
        status, reason, rheaders, rbody = parse_response_bytes(raw)
        if hit_limit or len(rbody) > MAX_RESP_BODY:
            rbody, resp["truncated"] = rbody[:MAX_RESP_BODY], True
        enc = next((v for k, v in rheaders if k.lower() == "content-encoding"), "")
        rbody, resp["note"] = decode_body(rbody, enc)
        resp["status"], resp["reason"], resp["headers"] = status, reason, rheaders
        resp["size"] = len(rbody)
        resp.update(body_view(rbody))
        if not status:
            resp["error"] = "réponse HTTP illisible (pas de ligne de statut)"
    if socks:
        resp["via"] = f"tunnel SOCKS {socks.get('host', '127.0.0.1')}:{socks.get('port')}"
    req_body = body_view(data) if file_b64 else {"body": body or "", "binary": False}
    return {"id": uuid.uuid4().hex[:10], "ts": time.time(),
            "request": {"method": method, "url": url,
                        "headers": "\n".join(f"{k}: {v}" for k, v in headers),
                        **req_body, "follow": False, "insecure": bool(insecure),
                        "via_tunnel": bool(socks), "raw": True},
            "response": resp}


def exec_via_header(url: str, header_name: str, payload: str,
                    method: str = "GET", path: str | None = None) -> dict:
    """Prépare une requête RAW « exec via header » : déclencheur court dans le chemin,
    charge utile longue dans un en-tête HTTP.

    Motif réutilisable pour les RCE path-based IIS/ASP.NET : quand « / », « [ », « ] », « + »
    (même encodés) cassent l'injection dans le chemin, on met l'argument complet dans un
    en-tête lu côté cible (ex. `Request.Headers("X-C")`). Renvoie un préremplissage pour le
    Repeater (mode RAW coché) ; n'envoie rien.
    """
    method = (method or "GET").strip().upper() or "GET"
    if not METHOD_RE.match(method):
        raise ValueError("Méthode invalide (ex : GET, POST, PUT, PATCH, DELETE, OPTIONS)")
    name = (header_name or "").strip()
    if not HEADER_NAME_RE.match(name):
        raise ValueError("Nom d'en-tête invalide (ex : X-C)")
    if any(c in (payload or "") for c in "\r\n\x00"):
        raise ValueError("La charge utile doit tenir sur une seule ligne (pas de retour à la ligne)")
    if len(payload or "") > 8192:
        raise ValueError("Charge utile trop longue pour un en-tête (8192 max)")
    host, port, scheme, target, authority = split_target(url)
    if path:
        if any(c in path for c in "\r\n\x00 "):
            raise ValueError("Chemin invalide (espaces ou retours à la ligne)")
        target = path if path.startswith("/") else "/" + path
    return {"method": method,
            "url": f"{scheme}://{authority}{target}",
            "headers": f"{name}: {payload}", "body": "", "raw": True, "insecure": True}


# ── Historique ────────────────────────────────────────────────────────────────
# repeater.json : une ligne par requête, sans les corps. repeater/<id>.json : la requête et sa réponse entières.
# Un envoi n'écrit donc que la sienne, au lieu de relire et réécrire toutes les réponses gardées.

def history_file(ws):
    return ws.dir / "repeater.json"


def _entry_file(ws, entry_id: str):
    """Fichier d'une requête. Un identifiant vient aussi d'une cible importée : jamais pris pour un chemin."""
    if not re.fullmatch(r"[0-9A-Za-z]{1,32}", str(entry_id or "")):
        return None
    return ws.dir / "repeater" / f"{entry_id}.json"


def _write(path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    filecache.swap(tmp, path)


def _lines(ws) -> list[dict]:
    """Lignes de l'historique (à appeler avec ws._lock). Avant, repeater.json contenait tout : il est alors découpé."""
    try:
        items = json.loads(filecache.read_text(history_file(ws)))
    except (OSError, ValueError):
        return []
    items = [e for e in items if isinstance(e, dict)] if isinstance(items, list) else []
    old = [e for e in items if "request" in e]
    if old:
        for e in old:
            if f := _entry_file(ws, e.get("id")):
                _write(f, e)
        items = [summary(e) if "request" in e else e for e in items]
        _write(history_file(ws), items)
    return items


def list_history(ws) -> list[dict]:
    """Lignes de la liste (sans les corps), les plus récentes d'abord."""
    with ws._lock:
        return _lines(ws)


def load_history(ws) -> list[dict]:
    """Toutes les requêtes gardées, avec leur réponse."""
    return [e for x in list_history(ws) if (e := get_entry(ws, x.get("id")))]


def _forget(ws, gone: list[dict]) -> None:
    for e in gone:
        if f := _entry_file(ws, e.get("id")):
            f.unlink(missing_ok=True)


def add_history(ws, entry: dict) -> None:
    """Garde l'entrée (corps raccourcis) ; les plus récentes d'abord, 200 au plus."""
    stored = {**entry, "request": dict(entry["request"]), "response": dict(entry["response"])}
    q, r = stored["request"], stored["response"]
    if len(r["body"]) > KEEP_BODY:
        r["body"], r["truncated"] = r["body"][:KEEP_BODY], True
    if len(q["body"]) > KEEP_BODY:                   # fichier envoyé (base64) : même limite que la réponse
        q["body"], q["truncated"] = q["body"][:KEEP_BODY], True
    with ws._lock:
        items = [summary(stored)] + _lines(ws)
        _write(_entry_file(ws, stored["id"]), stored)
        _write(history_file(ws), items[:MAX_HISTORY])
        _forget(ws, items[MAX_HISTORY:])


def summary(entry: dict) -> dict:
    """Ligne de la liste d'historique (sans les corps)."""
    q, r = entry["request"], entry["response"]
    return {"id": entry["id"], "ts": entry["ts"], "method": q["method"], "url": q["url"],
            "status": r["status"], "size": r["size"], "elapsed_ms": r.get("elapsed_ms", 0), "error": r.get("error", ""),
            "note": entry.get("note", "")}


def get_entry(ws, entry_id: str) -> dict | None:
    line = next((x for x in list_history(ws) if x.get("id") == entry_id), None)
    path = _entry_file(ws, entry_id) if line else None
    try:
        return {**json.loads(filecache.read_text(path)), "note": line.get("note", "")} if path else None
    except (OSError, ValueError, TypeError):
        return None


def delete_entry(ws, entry_id: str | None = None) -> int:
    """Retire une entrée (ou tout l'historique si entry_id est None) ; renvoie combien ont été retirées."""
    with ws._lock:
        items = _lines(ws)
        gone = [e for e in items if entry_id is None or e.get("id") == entry_id]
        _write(history_file(ws), [e for e in items if e not in gone])
        _forget(ws, gone)
    return len(gone)


def set_note(ws, entry_id: str, note: str) -> bool:
    with ws._lock:
        items = _lines(ws)
        for e in items:
            if e.get("id") == entry_id:
                e["note"] = note.strip()[:200]
                _write(history_file(ws), items)
                return True
    return False


def as_parts(entry: dict, limit: int = 4000) -> tuple[str, str]:
    """(requête, début de réponse) en texte brut, pour le journal de bord et les preuves."""
    q, r = entry["request"], entry["response"]
    hdr_lines = [x for x in q["headers"].splitlines() if x.strip()]
    has_host = any(x.partition(":")[0].strip().lower() == "host" for x in hdr_lines)
    if q.get("raw"):                     # mode brut : on garde le request-target octet pour octet
        try:
            _h, _p, _s, target, authority = split_target(q["url"])
        except ValueError:
            target, authority = q["url"], ""
        lines = [f"{q['method']} {target} HTTP/1.1"] + ([] if has_host or not authority else [f"Host: {authority}"]) + hdr_lines
    else:
        p = urlsplit(q["url"])
        path = (p.path or "/") + (f"?{p.query}" if p.query else "")
        lines = [f"{q['method']} {path} HTTP/1.1"] + ([] if has_host or not p.netloc else [f"Host: {p.netloc}"]) + hdr_lines
    if q.get("binary"):
        try:
            req_body = f"(binaire, {len(base64.b64decode(q['body']))} octets)"
        except ValueError:                           # tronqué dans l'historique : plus un base64 valide
            req_body = "(binaire, tronqué)"
    else:
        req_body = q["body"]
    req = "\n".join(lines) + ("\n\n" + req_body if q["body"] else "")
    if r.get("error"):
        resp = f"(pas de réponse : {r['error']})"
    else:
        body = "(binaire)" if r.get("binary") else r["body"][:limit]
        resp = "\n".join([f"HTTP/1.1 {r['status']} {r.get('reason', '')}".rstrip()]
                         + [f"{k}: {v}" for k, v in r["headers"]]) + "\n\n" + body
    return req, resp


def as_text(entry: dict, limit: int = 4000) -> str:
    """Requête et début de réponse dans un seul texte (journal de bord et writeup)."""
    req, resp = as_parts(entry, limit)
    r = entry["response"]
    return f"{req}\n\n──────── réponse ({r.get('elapsed_ms', 0)} ms, {r['size']} octets) ────────\n{resp}"


# ── Mini-Intruder (§FUZZ§) : série bornée de variations dans le scope ─────────

FUZZ_MARKER = "§FUZZ§"
MAX_FUZZ = 200


def parse_fuzz_values(raw: str, limit: int = MAX_FUZZ) -> list[str]:
    """Développe une liste de valeurs (une par ligne) ou une plage numérique « 1..50 » / « 01..20 »."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("Indique des valeurs à tester (une par ligne, ou une plage ex : 1..50)")
    m = re.fullmatch(r"(\d+)\.\.(\d+)", text)
    if m:
        lo, hi = int(m.group(1)), int(m.group(2))
        if hi < lo:
            lo, hi = hi, lo
        if hi - lo + 1 > limit:
            raise ValueError(f"Plage trop grande ({limit} requêtes maximum)")
        width = len(m.group(1)) if m.group(1).startswith("0") and len(m.group(1)) > 1 else 0
        return [str(i).zfill(width) if width else str(i) for i in range(lo, hi + 1)]
    vals = [line.strip() for line in text.splitlines() if line.strip()]
    if not vals:
        raise ValueError("Aucune valeur à tester")
    if len(vals) > limit:
        raise ValueError(f"Trop de valeurs ({limit} maximum par série)")
    return vals


def fuzz(state, method: str, url: str, headers_text: str = "", body: str = "",
         values_text: str = "", *, follow: bool = False, insecure: bool = True,
         raw: bool = False, timeout: float = 10, socks: dict | None = None, rate: float = 0) -> dict:
    """Remplace §FUZZ§ dans l'URL, les en-têtes ou le corps par chaque valeur (dans le scope).
    `rate` : débit max du programme (requêtes/s), 0 = sans pause."""
    if FUZZ_MARKER not in (url or "") and FUZZ_MARKER not in (headers_text or "") and FUZZ_MARKER not in (body or ""):
        raise ValueError(f"Place le marqueur {FUZZ_MARKER} dans l'URL, un en-tête ou le corps")
    values = parse_fuzz_values(values_text)
    expanded: list[tuple[str, str, str, str]] = []
    for val in values:
        u = (url or "").replace(FUZZ_MARKER, val)
        hdrs = (headers_text or "").replace(FUZZ_MARKER, val)
        b = (body or "").replace(FUZZ_MARKER, val)
        if raw:
            _h, _p, sc, _t, auth = split_target(u)
            parsed_hdrs = parse_headers(hdrs)
            try:
                check_scope({"url": f"{sc}://{auth}/"}, state.scope, state.exclude)
            except ValueError as e:
                raise PermissionError(str(e))
            for k, v in parsed_hdrs:
                if k.lower() == "host":
                    _validate_host_header(v, state.scope, state.exclude)
        else:
            validate(state, method, u, hdrs, b)
        expanded.append((val, u, hdrs, b))
    rows: list[dict] = []
    for i, (val, u, hdrs, b) in enumerate(expanded):
        if rate and i:
            time.sleep(1 / rate)
        if raw:
            entry = send_raw(state, method, u, hdrs, b, insecure=insecure, timeout=timeout, socks=socks)
        else:
            entry = send(state, method, u, hdrs, b, follow=follow, insecure=insecure, timeout=timeout, socks=socks)
        r = entry["response"]
        loc = next((v for k, v in r.get("headers", []) if k.lower() == "location"), "")
        rows.append({
            "value": val,
            "url": u,
            "headers": hdrs,
            "body": b,
            "status": r.get("status", 0),
            "size": r.get("size", 0),
            "elapsed_ms": r.get("elapsed_ms", 0),
            "location": loc,
            "error": r.get("error", ""),
        })
    return {"count": len(rows), "items": rows}

