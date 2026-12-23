"""
Identifiants par défaut, essayés selon le service détecté — pas une attaque par force
brute : juste une petite liste de classiques documentés (admin:admin, root:toor,
tomcat:s3cret…), pour ne pas risquer de verrouiller un compte pour rien.

  chocoscan default-creds-http --dir WS --url URL [--app tomcat] -o OUT
      Identifiants HTTP (Basic Auth) par défaut sur une appli connue (Tomcat Manager…) :
      requêtes directes, aucune dépendance externe. Ferme le même trou que les outils
      hydra ci-dessous, mais pour une appli web protégée par Basic Auth (cas Jerry).

Pour les services réseau (SSH, FTP, MySQL, PostgreSQL, MSSQL, VNC, Redis) : des outils
tools.yaml dédiés (defaultcreds-*) passent par hydra -C (ou -P pour VNC et Redis, qui n'ont
pas d'utilisateur : hydra y refuse -C) avec un petit fichier d'identifiants généré une fois par workspace (voir ensure_combo_file) — hydra est déjà une dépendance du
projet (hydra-ssh), pas la peine de réimplémenter chaque protocole en Python.
"""

from __future__ import annotations

import base64
import sys
import urllib.error
import urllib.request
from pathlib import Path

from chocoscan.webtools import in_scope, load_workspace, opener, say

# Identifiants HTTP (Basic Auth) : app -> [(user, password), ...]
HTTP_CREDS: dict[str, list[tuple[str, str]]] = {
    "tomcat": [
        ("tomcat", "s3cret"), ("tomcat", "s3cr3t"), ("tomcat", "tomcat"),
        ("admin", "admin"), ("admin", ""), ("admin", "tomcat"), ("admin", "s3cret"),
        ("both", "tomcat"), ("role1", "role1"),
    ],
}

# Identifiants réseau : service hydra -> [(user, password), ...].
# "" côté utilisateur = authentification par mot de passe seul (VNC, Redis).
HYDRA_CREDS: dict[str, list[tuple[str, str]]] = {
    "ssh": [("root", "root"), ("root", "toor"), ("admin", "admin"), ("pi", "raspberry"),
            ("ubuntu", "ubuntu"), ("user", "user")],
    "ftp": [("anonymous", "anonymous"), ("ftp", "ftp"), ("admin", "admin"), ("root", "root")],
    "mysql": [("root", ""), ("root", "root"), ("root", "toor"), ("admin", "admin")],
    "postgres": [("postgres", "postgres"), ("postgres", ""), ("admin", "admin")],
    "mssql": [("sa", "sa"), ("sa", ""), ("sa", "Password1"), ("sa", "sa123456")],
    "vnc": [("", "password"), ("", "vnc"), ("", "admin"), ("", "123456")],
    "redis": [("", "foobared"), ("", "redis"), ("", "admin")],
}

# nom de service nmap -> clé HYDRA_CREDS (tolérant aux variantes vues en pratique)
_NMAP_TO_KIND = {
    "ssh": "ssh", "ftp": "ftp", "ftp-data": "ftp",
    "mysql": "mysql", "postgresql": "postgres", "ms-sql-s": "mssql", "ms-sql2000": "mssql",
    "vnc": "vnc", "redis": "redis",
}


def guess_kind(svc) -> str | None:
    """Clé HYDRA_CREDS pour ce service nmap, ou None si aucun identifiant par défaut connu."""
    return _NMAP_TO_KIND.get((svc.name or "").lower())


def combo_text(kind: str) -> str:
    """« login:mot de passe » par ligne (hydra -C), ou les mots de passe seuls (hydra -P) sans utilisateur."""
    return "".join((f"{u}:{p}" if u else p) + "\n" for u, p in HYDRA_CREDS[kind])


def ensure_combo_file(ws_dir, kind: str) -> Path:
    """Liste pour hydra (-C ou -P, voir combo_text), écrite une fois par workspace et réutilisé ensuite."""
    path = Path(ws_dir) / f"_defaultcreds_{kind}.txt"
    text = combo_text(kind)
    if not path.exists() or path.read_text(encoding="utf-8", errors="replace") != text:
        path.write_text(text, encoding="utf-8")
    return path


# ── HTTP Basic Auth (Tomcat Manager…) ─────────────────────────────────────────

MARK = "CHOCOSCAN_DEFAULTCREDS:"


def _status(op, url: str, headers: dict | None = None, timeout: float = 10) -> int:
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with op.open(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise ConnectionError(str(getattr(e, "reason", e)))


def _try_basic_auth(op, url: str, user: str, password: str, timeout: float = 10) -> int:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return _status(op, url, {"Authorization": f"Basic {token}"}, timeout)


def add_parsers(sub) -> None:
    p = sub.add_parser("default-creds-http",
                        help="Identifiants HTTP par défaut (Basic Auth) sur une appli connue (Tomcat Manager…)")
    p.add_argument("--dir", required=True)
    p.add_argument("--url", required=True)
    p.add_argument("--app", default="tomcat", choices=sorted(HTTP_CREDS))
    p.add_argument("-o", "--out", required=True)
    p.add_argument("--delay", type=float, default=0.0, help="secondes entre deux essais")
    p.add_argument("-k", "--insecure", action="store_true")
    p.set_defaults(func=cmd_default_creds_http)


def cmd_default_creds_http(args) -> None:
    ws, state = load_workspace(args.dir)
    url = args.url.strip()
    if not in_scope(url, state):
        raise SystemExit(f"Hors scope : {url}")
    op = opener("", insecure=args.insecure, state=state, delay=args.delay)
    creds = HTTP_CREDS[args.app]
    say(f"$ default-creds-http {args.app} {url} ({len(creds)} identifiant(s))")
    # Une page qui répond déjà sans mot de passe accepterait n'importe lequel : rien à en conclure
    try:
        status = _status(op, url)
    except ConnectionError as e:
        sys.exit(f"Requête impossible : {e}")
    if status in (200, 302):
        say(f"Cette page répond sans mot de passe (HTTP {status}) : elle ne permet pas d'en tester. "
            "Donne l'URL protégée (ex. /manager/html).")
        return
    for user, password in creds:
        label = f"{user}:{password}" if password else f"{user}:(vide)"
        try:
            status = _try_basic_auth(op, url, user, password)
        except ConnectionError as e:
            sys.exit(f"Requête impossible : {e}")
        if status in (200, 302):
            say(f"[+] Identifiants valides : {label} (HTTP {status})")
            # user/password viennent de HTTP_CREDS (jamais de « : ») ; url est toujours en
            # dernier, car elle seule peut légitimement en contenir (schéma, port).
            print(f"{MARK}{args.app}:{user}:{password}:{url}", flush=True)
            return
        say(f"[-] {label} : HTTP {status}")
    say("Aucun identifiant par défaut ne fonctionne sur cette URL.")
