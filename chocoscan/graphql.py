"""
Sonde une API GraphQL (« chocoscan graphql-probe ») :

- introspection : le schéma complet (types, requêtes, mutations, arguments) révélé en une seule
  requête, quand le serveur ne l'a pas coupée. Souvent la vraie carte de l'API, avec des mutations
  qu'aucun crawler classique (ffuf, katana) ne trouve.
- batching      : plusieurs requêtes dans un seul POST acceptées en une fois, un moyen courant de
  contourner une limite de tentatives (brute force sur une mutation de connexion).

Détection seulement : rejouer une mutation trouvée reste manuel, dans le Repeater.
"""

from __future__ import annotations

import json
import time
from urllib.parse import urljoin

from chocoscan.manualtests import send
from chocoscan.webtools import in_scope, load_workspace, opener, say

GUESS_PATHS = ("graphql", "api/graphql", "v1/graphql", "v2/graphql", "api/v1/graphql", "graphiql", "query")
MAX_OPERATIONS = 40

INTROSPECTION_QUERY = (
    "query{__schema{queryType{name fields{name args{name}}}"
    "mutationType{name fields{name args{name}}}}}"
)


def _post_json(op, url: str, payload, timeout: float = 15) -> dict:
    body = json.dumps(payload)
    r = send(op, "POST", url, headers={"Content-Type": "application/json"}, body=body, timeout=timeout)
    try:
        return json.loads(r["body"].decode("utf-8", "replace"))
    except ValueError:
        return {}


def looks_like_graphql(reply: dict) -> bool:
    """Un vrai serveur GraphQL répond par un objet avec "data" et/ou "errors" (même pour une
    requête invalide), jamais une page HTML ou une erreur 404 brute."""
    return isinstance(reply, dict) and ("data" in reply or "errors" in reply)


def _operations(schema_type: dict | None, kind: str) -> list[str]:
    if not schema_type:
        return []
    out = []
    for f in schema_type.get("fields") or []:
        args = ", ".join(a["name"] for a in (f.get("args") or []))
        out.append(f"{kind}.{f['name']}({args})")
    return out


def introspect(op, url: str) -> list[str] | None:
    """None si l'introspection est coupée (ou l'endpoint ne répond pas), sinon la liste des
    opérations exposées (vide si le schéma n'a ni requête ni mutation, en pratique jamais)."""
    reply = _post_json(op, url, {"query": INTROSPECTION_QUERY})
    schema = (reply.get("data") or {}).get("__schema")
    if not schema:
        return None
    ops = _operations(schema.get("queryType"), "query") + _operations(schema.get("mutationType"), "mutation")
    return ops[:MAX_OPERATIONS]


def batches(op, url: str) -> bool:
    """Un tableau de deux requêtes triviales : si les deux reviennent, le lot est traité d'un coup."""
    reply = send(op, "POST", url, headers={"Content-Type": "application/json"},
                 body=json.dumps([{"query": "{__typename}"}, {"query": "{__typename}"}]))
    try:
        parsed = json.loads(reply["body"].decode("utf-8", "replace"))
    except ValueError:
        return False
    return isinstance(parsed, list) and len(parsed) == 2 and all(looks_like_graphql(p) for p in parsed)


def find_endpoint(op, url: str, guess: bool, delay: float) -> str | None:
    """L'URL donnée si elle répond déjà comme un GraphQL ; sinon, avec --guess, le premier chemin
    usuel qui marche à partir d'elle. None si rien ne répond comme un GraphQL."""
    if looks_like_graphql(_post_json(op, url, {"query": "{__typename}"})):
        return url
    if not guess:
        return None
    tried = False
    for path in GUESS_PATHS:
        if tried:
            time.sleep(delay)
        tried = True
        candidate = urljoin(url if url.endswith("/") else url + "/", path)
        if looks_like_graphql(_post_json(op, candidate, {"query": "{__typename}"})):
            return candidate
    return None


def cmd_graphql_probe(args) -> None:
    ws, state = load_workspace(args.dir)
    if not in_scope(args.url, state):
        raise SystemExit(f"Hors scope : {args.url}")
    op = opener(args.header or "", insecure=args.insecure, state=state, delay=args.delay)
    say(f"Recherche d'un endpoint GraphQL à partir de {args.url}" + (" (devine le chemin)" if args.guess else ""))
    endpoint = find_endpoint(op, args.url, args.guess, args.delay)
    if endpoint is None:
        say("Aucun endpoint GraphQL trouvé (ni à l'URL donnée, ni dans les chemins usuels)")
        open(args.out, "w").close()
        return
    say(f"Endpoint GraphQL : {endpoint}")
    ops = introspect(op, endpoint)
    time.sleep(args.delay)
    batching = batches(op, endpoint)
    with open(args.out, "w", encoding="utf-8") as out:
        out.write(json.dumps({"url": endpoint, "introspection": ops is not None,
                              "operations": ops or [], "batching": batching}, ensure_ascii=False) + "\n")
    if ops is not None:
        say(f"!! Introspection activée : {len(ops)} opération(s) exposée(s)")
    else:
        say("Introspection coupée (ou schéma vide)")
    if batching:
        say("!! Batching accepté : plusieurs requêtes passent dans un seul POST")


def add_parsers(sub) -> None:
    p = sub.add_parser("graphql-probe", help="Sonde une API GraphQL (introspection, batching)")
    p.add_argument("--dir", required=True)
    p.add_argument("-o", "--out", required=True)
    p.add_argument("-H", "--header", default="")
    p.add_argument("--url", required=True, help="endpoint GraphQL, ou URL de base avec --guess")
    p.add_argument("--guess", action="store_true", help="essaie les chemins usuels (/graphql, /api/graphql…)")
    p.add_argument("--delay", type=float, default=0.3)
    p.add_argument("-k", "--insecure", action="store_true")
    p.set_defaults(func=cmd_graphql_probe)
