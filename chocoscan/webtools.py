"""
Petits outils web de ChocoScan, lancés comme des jobs (`chocoscan js`, `chocoscan burp`) :

- js   : télécharge les fichiers JavaScript collectés (gau, katana) et en extrait les
         routes d'API, les URLs, les secrets probables et les source maps exposées ;
- burp : rejoue des URLs du workspace à travers le proxy Burp pour remplir son site map.

Les deux relisent le workspace (state.json) : seules les URLs dans le scope et hors des
exclusions sont demandées, avec l'en-tête du programme et un délai entre les requêtes.
"""

from __future__ import annotations

import ipaddress
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from chocoscan.workspace import Workspace, host_in_scope, validate_header

MAX_BODY = 5 * 1024 * 1024
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) ChocoScan"

SECRETS = [
    ("Clé d'accès AWS", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Clé d'API Google", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Jeton GitHub", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Jeton Slack", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Clé Stripe secrète", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b")),
    ("Clé privée", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("Secret dans une variable", re.compile(
        r"""(?i)["']?(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd)["']?\s*[:=]\s*["']([^"'\s]{12,120})["']""")),
]
# Chaînes entre guillemets qui ressemblent à un chemin ou une URL
ROUTE_RE = re.compile(r"""["'`]((?:https?://[^\s"'`<>\\]{4,300})|(?:/[A-Za-z0-9_\-.~/{}:%]{2,200}(?:\?[^\s"'`<>\\]{0,200})?))["'`]""")
STATIC = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|otf|css|mp4|mp3|webm)(\?|$)", re.I)
API_HINT = re.compile(r"/(api|v\d+|graphql|admin|internal|private|debug|rest|rpc|auth|oauth|users?|account)(/|$|\?)", re.I)
SOURCEMAP = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")


def load_workspace(ws_dir: str):
    d = Path(ws_dir)
    ws = Workspace(d.name, root=d.parent)
    if not ws.exists():
        raise SystemExit(f"Workspace introuvable : {ws_dir}")
    return ws, ws.load()


def in_scope(url: str, state) -> bool:
    host = urlsplit(url).hostname or ""
    return bool(host) and host_in_scope(host, state.scope, state.exclude)


class ScopedRedirects(urllib.request.HTTPRedirectHandler):
    """Ne suit une redirection que si elle reste dans le scope (sinon : la réponse 3xx est gardée)."""

    def __init__(self, state):
        self.state = state

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        scheme = urlsplit(newurl).scheme.lower()
        if scheme not in ("http", "https"):
            return None
        if self.state is not None and not in_scope(newurl, self.state):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class ForcedProxy(urllib.request.ProxyHandler):
    """Proxy toujours utilisé, même pour les hôtes de no_proxy (Burp doit tout voir)."""

    def proxy_open(self, req, proxy, type):
        orig_type = req.type
        proxy_type, _user, _password, hostport = urllib.request._parse_proxy(proxy)
        req.set_proxy(hostport, proxy_type or orig_type)
        if orig_type == (proxy_type or orig_type) or orig_type == "https":
            return None
        return self.parent.open(req, timeout=req.timeout)


# ── Sortir par un tunnel SOCKS5 (pivot) ───────────────────────────────────────
# urllib ne sait pas parler SOCKS et PySocks n'est pas une dépendance de ChocoScan :
# on ouvre donc nous-mêmes la connexion au proxy et on y fait la poignée de main
# SOCKS5 (RFC 1928, « connexion à un nom d'hôte »), puis http.client parle dedans
# comme sur une socket normale. Le Repeater peut ainsi viser une IP interne.
def socks_socket(socks_host: str, socks_port: int, host: str, port: int, timeout=None):
    """Socket TCP vers host:port **à travers** le SOCKS5, ou ConnectionError expliquée."""
    import socket as _socket
    target = host.encode("idna") if isinstance(host, str) else bytes(host)
    if len(target) > 255:
        raise ConnectionError("Nom d'hôte trop long pour SOCKS5")
    try:
        sock = _socket.create_connection((socks_host, int(socks_port)), timeout=timeout)
    except OSError as e:
        raise ConnectionError(f"tunnel SOCKS injoignable sur {socks_host}:{socks_port} ({e})")
    try:
        sock.sendall(b"\x05\x01\x00")                       # SOCKS5, « pas d'authentification »
        hello = sock.recv(2)
        if len(hello) != 2 or hello[0] != 0x05 or hello[1] == 0xFF:
            raise ConnectionError("le proxy n'a pas répondu en SOCKS5 (mauvais port ?)")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(target)]) + target
                     + int(port).to_bytes(2, "big"))         # CONNECT, adresse = nom d'hôte
        reply = sock.recv(4)
        if len(reply) < 2 or reply[0] != 0x05:
            raise ConnectionError("réponse SOCKS5 illisible")
        if reply[1] != 0x00:
            raise ConnectionError(SOCKS_ERRORS.get(reply[1], f"refus du proxy (code {reply[1]})")
                                  + f" pour {host}:{port}")
        kind = reply[3] if len(reply) > 3 else 0x01
        rest = {0x01: 4, 0x04: 16}.get(kind)
        if rest is None:                                      # adresse renvoyée sous forme de nom
            rest = sock.recv(1)[0] if kind == 0x03 else 0
        for _ in range(rest + 2):                             # adresse liée + port : on les lit et on jette
            if not sock.recv(1):
                break
        return sock
    except OSError as e:
        sock.close()
        raise ConnectionError(f"tunnel SOCKS : {e}")
    except ConnectionError:
        sock.close()
        raise


SOCKS_ERRORS = {
    0x01: "erreur générale du proxy", 0x02: "connexion interdite par le proxy",
    0x03: "réseau injoignable depuis le pivot", 0x04: "hôte injoignable depuis le pivot",
    0x05: "connexion refusée par la cible", 0x06: "TTL expiré",
    0x07: "commande non gérée par le proxy", 0x08: "type d'adresse non géré",
}


def socks_handlers(socks: dict, ctx):
    """Handlers urllib (HTTP et HTTPS) dont les connexions passent par le SOCKS5."""
    import http.client
    host, port = socks.get("host", "127.0.0.1"), int(socks.get("port") or 1080)

    class SocksHTTP(http.client.HTTPConnection):
        def connect(self):
            self.sock = socks_socket(host, port, self.host, self.port, self.timeout)

    class SocksHTTPS(http.client.HTTPSConnection):
        def connect(self):
            raw = socks_socket(host, port, self.host, self.port, self.timeout)
            try:
                self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
            except Exception:
                raw.close()
                raise

    class SocksHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(SocksHTTP, req)

    class SocksHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(SocksHTTPS, req, context=ctx)

    return [SocksHTTPHandler(), SocksHTTPSHandler(context=ctx)]


class Spacing(urllib.request.BaseHandler):
    """Au moins `delay` secondes entre deux requêtes, redirections comprises (débit max du programme)."""

    def __init__(self, delay: float):
        self.delay, self.last = delay, None

    def http_request(self, req):
        if self.last is not None:
            time.sleep(max(0.0, self.last + self.delay - time.monotonic()))
        self.last = time.monotonic()
        return req

    https_request = http_request


def opener(header: str = "", proxy: str = "", insecure: bool = False, state=None, socks: dict | None = None,
           delay: float = 0):
    spacing = [Spacing(delay)] if delay > 0 else []
    ctx = ssl.create_default_context()
    if insecure or proxy:              # derrière Burp, le certificat est celui de Burp
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if socks:                          # pivot : tout sort par le tunnel, Burp n'a pas lieu d'être
        handlers = [*socks_handlers(socks, ctx), ScopedRedirects(state), urllib.request.ProxyHandler({}), *spacing]
        op = urllib.request.build_opener(*handlers)
        op.addheaders = [("User-Agent", USER_AGENT)]
        if header:
            name, _, value = validate_header(header).partition(":")
            op.addheaders.append((name.strip(), value.strip()))
        return op
    handlers = [urllib.request.HTTPSHandler(context=ctx), ScopedRedirects(state), *spacing]
    handlers.append(ForcedProxy({"http": proxy, "https": proxy}) if proxy else urllib.request.ProxyHandler({}))
    op = urllib.request.build_opener(*handlers)
    op.addheaders = [("User-Agent", USER_AGENT)]
    if header:
        name, _, value = validate_header(header).partition(":")
        op.addheaders.append((name.strip(), value.strip()))
    return op


def fetch(op, url: str, timeout: float = 15) -> tuple[int, bytes]:
    try:
        with op.open(url, timeout=timeout) as r:
            return r.status, r.read(MAX_BODY)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise ConnectionError(str(getattr(e, "reason", e)))


def say(*parts) -> None:
    print(*parts, flush=True)


# ── Analyse des fichiers JavaScript ───────────────────────────────────────────

def js_targets(ws, state, limit: int) -> list[str]:
    seen, out = set(), []
    for u in ws.endpoints():
        if "js" not in u.lower():                      # des dizaines de milliers d'URLs : on écarte sans découper
            continue
        p = urlsplit(u)
        if not p.path.lower().endswith((".js", ".mjs")) or not in_scope(u, state):
            continue
        key = (p.netloc, p.path)                       # app.js?v=1 et app.js?v=2 : un seul
        if key not in seen:
            seen.add(key)
            out.append(u)
    return out[:limit]


def analyse_js(url: str, text: str) -> list[dict]:
    """Ce qu'on trouve dans un fichier JavaScript (sans requête réseau)."""
    found: list[dict] = []
    for kind, pat in SECRETS:
        for m in pat.finditer(text):
            value = m.group(1) if pat.groups else m.group(0)
            if kind == "Secret dans une variable" and re.fullmatch(r"[a-z_.$\[\]]+|\$\{.*\}|<.*>|x+|\*+", value, re.I):
                continue                                    # nom de variable ou valeur d'exemple
            found.append({"type": "secret", "kind": kind, "value": value[:200], "js": url})
    routes = set()
    for m in ROUTE_RE.finditer(text):
        raw = m.group(1)
        if raw.startswith("//") or STATIC.search(raw) or len(raw) < 3:
            continue
        routes.add(urljoin(url, raw))
    for r in sorted(routes):
        found.append({"type": "route", "value": r, "api": bool(API_HINT.search(urlsplit(r).path)), "js": url})
    m = SOURCEMAP.search(text[-2000:]) or SOURCEMAP.search(text)
    if m and not m.group(1).startswith("data:"):
        found.append({"type": "sourcemap", "value": urljoin(url, m.group(1)), "js": url})
    return found


def cmd_js(args) -> None:
    ws, state = load_workspace(args.dir)
    op = opener(args.header or "", insecure=args.insecure, state=state, delay=args.delay)
    targets = js_targets(ws, state, args.max)
    if not targets:
        raise SystemExit("Aucun fichier .js dans les URLs collectées : lance d'abord gau ou katana.")
    say(f"{len(targets)} fichier(s) JavaScript à analyser (délai {args.delay}s)")
    totals = {"secret": 0, "route": 0, "sourcemap": 0}
    with open(args.out, "w", encoding="utf-8") as out:
        for i, url in enumerate(targets, 1):
            if i > 1 and args.delay:
                time.sleep(args.delay)
            try:
                status, body = fetch(op, url)
            except ConnectionError as e:
                say(f"[{i}/{len(targets)}] ✗ {url} : {e}")
                continue
            if status != 200 or not body:
                say(f"[{i}/{len(targets)}] {status} {url}")
                continue
            items = analyse_js(url, body.decode("utf-8", errors="replace"))
            for it in items:
                if it["type"] == "sourcemap":
                    if not in_scope(it["value"], state):
                        continue
                    time.sleep(args.delay)
                    try:
                        it["status"] = fetch(op, it["value"])[0]
                    except ConnectionError:
                        it["status"] = 0
                    if it["status"] != 200:
                        continue
                totals[it["type"]] += 1
                out.write(json.dumps(it, ensure_ascii=False) + "\n")
            n_sec = sum(1 for it in items if it["type"] == "secret")
            say(f"[{i}/{len(targets)}] 200 {url} : {sum(1 for it in items if it['type'] == 'route')} route(s)"
                + (f", {n_sec} SECRET(S) POSSIBLE(S)" if n_sec else ""))
    say(f"Terminé : {totals['route']} route(s), {totals['secret']} secret(s) possible(s), "
        f"{totals['sourcemap']} source map(s) exposée(s)")


# ── Envoi vers Burp ───────────────────────────────────────────────────────────

def burp_urls(ws, state, source: str) -> list[str]:
    if source == "sites":
        urls = list(state.urls)
    elif source == "leads":
        urls = [f.url for f in state.findings if f.source in ("urls", "arjun", "js", "nuclei") and f.url]
    elif source == "js":
        urls = [u for u in ws.endpoints() if urlsplit(u).path.lower().endswith(".js")]
    else:
        urls = ws.endpoints()
    return [u for u in dict.fromkeys(urls) if u.startswith(("http://", "https://")) and in_scope(u, state)]


def check_proxy(proxy: str) -> str:
    p = urlsplit(proxy)
    if p.scheme not in ("http", "https") or not p.hostname or not p.port:
        raise SystemExit(f"Proxy invalide : {proxy!r} (attendu : http://127.0.0.1:8080)")
    return proxy


def cmd_burp(args) -> None:
    ws, state = load_workspace(args.dir)
    proxy = check_proxy(args.proxy)
    urls = burp_urls(ws, state, args.source)[: args.max]
    say(f"{len(urls)} URL(s) envoyée(s) dans Burp via {proxy} (délai {args.delay}s)")
    op = opener(args.header or "", proxy=proxy, state=state, delay=args.delay)
    ok = 0
    for i, url in enumerate(urls, 1):
        if i > 1 and args.delay:
            time.sleep(args.delay)
        try:
            status, _ = fetch(op, url)
            ok += 1
            say(f"[{i}/{len(urls)}] {status} {url}")
        except ConnectionError as e:
            say(f"[{i}/{len(urls)}] ✗ {url} : {e}")
            if i == 1 and ("refused" in str(e).lower() or "refusée" in str(e).lower()):
                say("Burp ne répond pas : vérifie qu'il tourne et que son proxy écoute sur " + proxy)
                sys.exit(1)
    say(f"Terminé : {ok}/{len(urls)} URL(s) visibles dans Burp (Target > Site map)")



# ── Scope Burp (Target > Scope > Load / Project options) ─────────────────────

def _burp_host_rules(entry: str) -> list[str]:
    """Regex d'hôte Burp pour une entrée de scope : domaine (+ sous-domaines), IP ou CIDR exact."""
    try:
        net = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return [r"^(.*\.)?" + re.escape(entry.lower()) + "$"]
    if net.version == 6:
        return [r"^\[?" + re.escape(str(net.network_address)) + r"\]?$"] if net.num_addresses == 1 else []
    # Découpe en blocs alignés sur un octet (/8, /16, /24, /32) : jamais plus large que le scope
    step = -(-net.prefixlen // 8) * 8
    rules = []
    for sub in (net.subnets(new_prefix=step) if step != net.prefixlen else [net]):
        octets = str(sub.network_address).split(".")[: step // 8]
        rules.append("^" + r"\.".join(octets) + r"\.\d{1,3}" * (4 - step // 8) + "$")
        if len(rules) >= 256:
            break
    return rules


def burp_scope(state) -> dict:
    """Fichier de scope à charger dans Burp (mode avancé, regex d'hôtes)."""
    def rules(entries):
        return [{"enabled": True, "host": h, "protocol": "any"}
                for e in entries for h in _burp_host_rules(e)]
    return {"target": {"scope": {"advanced_mode": True,
                                 "include": rules(state.scope),
                                 "exclude": rules(state.exclude)}}}

def add_parsers(sub) -> None:
    js = sub.add_parser("js", help="Analyse les fichiers JavaScript d'un workspace (bug bounty)")
    js.add_argument("--dir", required=True, help="dossier du workspace")
    js.add_argument("-o", "--out", required=True)
    js.add_argument("-H", "--header", default="")
    js.add_argument("--delay", type=float, default=0.5)
    js.add_argument("--max", type=int, default=200)
    js.add_argument("-k", "--insecure", action="store_true")
    js.set_defaults(func=cmd_js)

    burp = sub.add_parser("burp", help="Rejoue des URLs du workspace à travers le proxy Burp")
    burp.add_argument("--dir", required=True)
    burp.add_argument("--proxy", default="http://127.0.0.1:8080")
    burp.add_argument("--source", choices=("leads", "sites", "endpoints", "js"), default="leads")
    burp.add_argument("-H", "--header", default="")
    burp.add_argument("--delay", type=float, default=0.5)
    burp.add_argument("--max", type=int, default=500)
    burp.set_defaults(func=cmd_burp)
