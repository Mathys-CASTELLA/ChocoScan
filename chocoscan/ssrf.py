"""
Écoute SSRF / injections aveugles : un petit serveur HTTP qui note chaque requête reçue.

En CTF ou en labo, nul besoin d'un service OOB externe (Burp Collaborator, interactsh) : l'IP du
VPN (tun0) suffit comme callback. Lancé comme un job (chocoscan ssrf-listen), il tourne tant que le
job n'est pas arrêté ; chaque requête devient une ligne « HIT {…} » dans la console, lue en direct
par le parseur « ssrf » pour apparaître sans attendre l'arrêt du job.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 8 * 1024     # une preuve suffit ; pas la peine de tout garder si la cible boucle
MAX_DRAIN = 4 * 1024 * 1024   # au-delà, la connexion est fermée au lieu de lire la fin du corps
MAX_HEADER_VALUE = 400


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "nginx"   # discret dans un scan de ports côté cible ; pas "ChocoScan/..."
    sys_version = ""           # ni « Python/3.x », ajouté d'office après server_version
    timeout = 15               # un corps annoncé mais jamais envoyé ne bloque pas la requête reçue

    def _read(self, size: int, keep: bytearray) -> bool:
        """Lit `size` octets du corps (les premiers vont dans `keep`). Faux s'il s'arrête avant."""
        while size > 0:
            data = self.rfile.read1(min(size, 65536))
            if not data:
                return False
            keep += data[:MAX_BODY - len(keep)]
            size -= len(data)
        return True

    def _body(self) -> bytes:
        """Début du corps, même mal annoncé ou coupé. Un reste non lu passerait pour la requête suivante :
        la connexion est alors fermée."""
        keep, clean = bytearray(), False
        try:
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                total = 0
                while total <= MAX_DRAIN:
                    size = int(self.rfile.readline(1024).split(b";")[0], 16)
                    if size <= 0:
                        while self.rfile.readline(65537).strip():     # en-têtes de fin
                            pass
                        clean = size == 0
                        break
                    total += size
                    if total > MAX_DRAIN or not self._read(size, keep):
                        break
                    self.rfile.readline(3)
            else:
                size = int(self.headers.get("Content-Length") or 0)
                clean = size >= 0 and self._read(min(size, MAX_DRAIN), keep) and size <= MAX_DRAIN
        except (ValueError, OSError):
            pass
        self.close_connection = self.close_connection or not clean
        return bytes(keep)

    def _hit(self, method: str) -> None:
        body = self._body()
        hit = {
            "ts": time.time(),
            "src": self.client_address[0],
            "method": method,
            "path": self.path[:2000],
            "headers": {k: v[:MAX_HEADER_VALUE] for k, v in self.headers.items()},
            "body": body.decode("utf-8", "replace"),
        }
        print("HIT " + json.dumps(hit, ensure_ascii=False), flush=True)
        payload = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(payload)

    def do_GET(self):      self._hit("GET")       # noqa: E301,E704
    def do_POST(self):     self._hit("POST")      # noqa: E301,E704
    def do_PUT(self):      self._hit("PUT")       # noqa: E301,E704
    def do_DELETE(self):   self._hit("DELETE")    # noqa: E301,E704
    def do_HEAD(self):     self._hit("HEAD")      # noqa: E301,E704
    def do_OPTIONS(self):  self._hit("OPTIONS")   # noqa: E301,E704
    def do_PATCH(self):    self._hit("PATCH")     # noqa: E301,E704

    def log_message(self, fmt, *args) -> None:    # la ligne « HIT » suffit, pas le journal par défaut
        pass


def cmd_listen(args: argparse.Namespace) -> None:
    if not (1 <= args.port <= 65535):
        sys.exit("Port invalide")
    try:
        srv = ThreadingHTTPServer(("0.0.0.0", args.port), _Handler)
    except OSError as e:
        sys.exit(f"Port {args.port} indisponible : {e}")
    print(f"En écoute sur le port {args.port} (toute requête HTTP est notée)", flush=True)
    try:
        srv.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def add_parsers(sub) -> None:
    listen = sub.add_parser("ssrf-listen", help="Écoute HTTP : note chaque requête reçue (SSRF, injections aveugles)")
    listen.add_argument("--port", type=int, required=True)
    listen.add_argument("--dir", default="")      # non utilisé : seulement pour la cohérence des commandes
    listen.set_defaults(func=cmd_listen)
