"""
Aides au test manuel en bug bounty : là où les scanners et les bots trouvent mal.

- chocoscan ab    : comparateur deux comptes. Rejoue les requêtes du compte A avec la
                    session de B, puis sans session, et signale ce que B (ou personne)
                    ne devrait pas voir : IDOR, contrôle d'accès cassé.
- chocoscan leads : vérification ciblée des pistes des URLs. Une ou deux requêtes par
                    paramètre : redirection ouverte réelle ? valeur reflétée sans encodage ?

Tout reste dans le scope (redirections hors scope jamais suivies), avec l'en-tête du
programme et un délai entre les requêtes. Par défaut, seules les méthodes sans effet
(GET, HEAD) partent : POST, PUT, PATCH et DELETE demandent --unsafe.
"""

from __future__ import annotations

import difflib
import json
import re
import secrets
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from chocoscan.webtools import MAX_BODY, in_scope, load_workspace, opener, say
from chocoscan.workspace import parse_ab_request

SAFE_METHODS = ("GET", "HEAD")
SIMILAR = 0.9                   # au-dessus : « même réponse »
CLOSE = 0.6                     # entre les deux : « à comparer à la main »


def send(op, method: str, url: str, headers: dict | None = None, body: str = "",
         timeout: float = 15) -> dict:
    """Une requête, sans jamais lever : statut, en-têtes utiles et corps (tronqué)."""
    data = body.encode() if body else None
    req = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
    if data and "Content-Type" not in req.headers and "Content-type" not in req.headers:
        req.add_header("Content-Type", "application/json" if body.lstrip()[:1] in "{[" else
                       "application/x-www-form-urlencoded")
    try:
        with op.open(req, timeout=timeout) as r:
            return {"status": r.status, "location": r.headers.get("Location", ""), "body": r.read(MAX_BODY)}
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(MAX_BODY)
        except Exception:                       # noqa: BLE001
            raw = b""
        return {"status": e.code, "location": e.headers.get("Location", "") if e.headers else "", "body": raw}
    except (urllib.error.URLError, OSError, ValueError) as e:
        return {"status": 0, "location": "", "body": b"", "error": str(getattr(e, "reason", e))}


def session_headers(text: str) -> dict:
    out = {}
    for line in (text or "").splitlines():
        name, sep, value = line.partition(":")
        if sep and name.strip():
            out[name.strip()] = value.strip()
    return out


_TOKENS = re.compile(r"\w+|[^\w\s]")


def similarity(a: bytes, b: bytes) -> float:
    """Ressemblance de deux réponses (0 à 1), sur les mots et la ponctuation."""
    if a == b:
        return 1.0
    ta = _TOKENS.findall(a[:200_000].decode("utf-8", "replace"))[:20_000]
    tb = _TOKENS.findall(b[:200_000].decode("utf-8", "replace"))[:20_000]
    if not ta or not tb:
        return 0.0
    return round(difflib.SequenceMatcher(None, ta, tb, autojunk=False).ratio(), 3)


def ok(r: dict) -> bool:
    return 200 <= r["status"] < 300


def verdict(a: dict, b: dict, anon: dict, marker_a: str = "", marker_b: str = "") -> tuple[str, str]:
    """(niveau, explication) pour une requête rejouée avec A, B et sans session."""
    if not a["status"]:
        err = a.get("error", "erreur réseau")
        hint = " (certificat invalide ? coche -k)" if re.search(r"(?i)certificate|ssl|tls", err) else ""
        return "skip", f"Connexion impossible : {err}{hint}"
    if not ok(a):
        return "skip", f"A n'y a pas accès (statut {a['status'] or 'erreur'}) : session de A expirée ou requête à revoir"
    ma = marker_a.encode() if marker_a else b""
    if ma and ok(anon) and ma in anon["body"]:
        return "high", f"Les données de A ({marker_a}) sont visibles SANS session"
    if ma and ok(b) and ma in b["body"]:
        return "high", f"B voit les données de A ({marker_a}) : IDOR / contrôle d'accès cassé"
    sim_an = similarity(a["body"], anon["body"]) if ok(anon) else 0.0
    sim_ab = similarity(a["body"], b["body"]) if ok(b) else 0.0
    if sim_an >= SIMILAR:
        return "public", f"Même réponse sans session ({sim_an:.0%}) : page publique, ou accès sans authentification à vérifier"
    if sim_ab >= SIMILAR:
        if marker_b and marker_b.encode() in b["body"]:
            return "ok", "B voit ses propres données : comportement normal"
        return "medium", f"B obtient la même réponse que A ({sim_ab:.0%}) alors que sans session c'est refusé : IDOR possible, compare à la main"
    if ok(b) and sim_ab >= CLOSE:
        return "low", f"B obtient une réponse proche ({sim_ab:.0%}) : sans doute ses propres données, à vérifier"
    if ok(b):
        return "ok", "Protégé : B reçoit une autre réponse"
    return "ok", f"Protégé : B refusé (statut {b['status'] or 'erreur'})"


def cmd_ab(args) -> None:
    ws, state = load_workspace(args.dir)
    acc = state.accounts or {}
    ha, hb = session_headers(acc.get("a_headers", "")), session_headers(acc.get("b_headers", ""))
    if not ha or not hb:
        raise SystemExit("Renseigne d'abord les sessions des comptes A et B (Cookie, Authorization…)")
    op = opener(args.header or "", insecure=args.insecure, state=state, delay=args.delay)
    todo = []
    for line in state.ab_requests[: args.max]:
        try:
            method, url, body = parse_ab_request(line)
        except ValueError as e:
            say(f"✗ {e}")
            continue
        if not in_scope(url, state):
            say(f"✗ hors scope, ignorée : {url}")
            continue
        if method not in SAFE_METHODS and not args.unsafe:
            say(f"✗ {method} ignorée (modifie peut-être des données) : coche « Autoriser POST/PUT/DELETE » si c'est voulu")
            continue
        todo.append((method, url, body))
    say(f"{len(todo)} requête(s) rejouée(s) avec A, avec B, puis sans session (délai {args.delay}s)")
    counts: dict[str, int] = {}
    with open(args.out, "w", encoding="utf-8") as out:
        for i, (method, url, body) in enumerate(todo, 1):
            res = {}
            for who, hdrs in (("a", ha), ("b", hb), ("anon", {})):
                if i > 1 or who != "a":
                    time.sleep(args.delay)
                res[who] = send(op, method, url, hdrs, body)
            level, why = verdict(res["a"], res["b"], res["anon"], acc.get("a_marker", ""), acc.get("b_marker", ""))
            counts[level] = counts.get(level, 0) + 1
            row = {"method": method, "url": url, "level": level, "why": why,
                   **{f"{w}_status": r["status"] for w, r in res.items()},
                   **{f"{w}_len": len(r["body"]) for w, r in res.items()},
                   "sim_ab": similarity(res["a"]["body"], res["b"]["body"]) if ok(res["a"]) and ok(res["b"]) else 0}
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
            mark = {"high": "!!", "medium": "! ", "public": "~ ", "low": "? ", "ok": "✓ ", "skip": "– "}[level]
            say(f"[{i}/{len(todo)}] {mark} {method} {url}  A:{res['a']['status']} B:{res['b']['status']} "
                f"sans session:{res['anon']['status']}  {why}")
    say("Terminé : " + ", ".join(f"{n} {k}" for k, n in sorted(counts.items())) if counts else "Terminé : rien à rejouer")


# ── Vérification ciblée des pistes ────────────────────────────────────────────

REDIRECT_PARAMS = {"next", "url", "redirect", "redirect_uri", "redirect_url", "redir", "return", "returnto",
                   "return_to", "returnurl", "return_url", "goto", "dest", "destination", "continue", "target",
                   "r", "u", "to", "out", "view", "callback", "forward", "back", "rurl", "location", "link"}
REDIRECT_TARGET = "https://example.com/chocoscan-test"      # domaine réservé (RFC 2606) : jamais visité
SPECIALS = '"\'<>'


def with_param(url: str, name: str, value: str) -> str:
    p = urlsplit(url)
    q = [(k, value if k == name else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q), ""))


def lead_targets(state, limit: int) -> list[tuple[str, str]]:
    """(url, paramètre) à tester : les pistes des URLs et d'Arjun, dans le scope, une fois chacune."""
    seen, out = set(), []
    for f in state.findings:
        if f.source not in ("urls", "arjun") or not f.url or not in_scope(f.url, state):
            continue
        p = urlsplit(f.url)
        names = [k for k, _ in parse_qsl(p.query, keep_blank_values=True)]
        if f.source == "arjun":
            names += [x.strip() for x in f.title.split(":", 1)[-1].split(",") if x.strip()]
        for name in names:
            key = (p.netloc, p.path, name.lower())
            if key in seen or not re.fullmatch(r"[\w.\[\]-]{1,60}", name):
                continue
            seen.add(key)
            url = f.url if name in dict(parse_qsl(p.query)) else \
                urlunsplit((p.scheme, p.netloc, p.path, (p.query + "&" if p.query else "") + urlencode({name: "x"}), ""))
            out.append((url, name))
    return out[:limit]


last_error = [""]


def check_redirect(op, url: str, name: str) -> dict | None:
    r = send(op, "GET", with_param(url, name, REDIRECT_TARGET))
    last_error[0] = r.get("error", "")
    loc = r["location"]
    host = urlsplit(loc if "://" in loc else ("https:" + loc if loc.startswith("//") else "")).hostname or ""
    if 300 <= r["status"] < 400 and host == "example.com":
        return {"test": "redirect", "result": "confirmée", "status": r["status"], "location": loc[:200]}
    body = r["body"][:100_000].decode("utf-8", "replace")
    if ok(r) and re.search(r"(?i)(http-equiv=[\"']?refresh[^>]*|location(\.href)?\s*=\s*[\"'])https://example\.com/chocoscan-test", body):
        return {"test": "redirect", "result": "côté navigateur", "status": r["status"], "location": "meta refresh / JavaScript"}
    return None


def check_reflection(op, url: str, name: str) -> dict | None:
    canary = "chc" + secrets.token_hex(3)
    r = send(op, "GET", with_param(url, name, canary + SPECIALS))
    last_error[0] = last_error[0] or r.get("error", "")
    body = r["body"][:MAX_BODY].decode("utf-8", "replace")
    if canary not in body:
        return None
    raw = set()
    for m in re.finditer(re.escape(canary), body):
        tail = body[m.end(): m.end() + 8]
        raw |= {c for c in SPECIALS if c in tail}
    ctype = "html" if re.search(r"(?i)<html|<body|<div", body[:5000]) else "autre"
    return {"test": "reflet", "result": "sans encodage" if raw else "encodé", "raw": "".join(sorted(raw)),
            "status": r["status"], "type": ctype}


def cmd_leads(args) -> None:
    ws, state = load_workspace(args.dir)
    op = opener(args.header or "", insecure=args.insecure, state=state, delay=args.delay)
    targets = lead_targets(state, args.max)
    if not targets:
        raise SystemExit("Aucune piste avec paramètre : lance d'abord gau / katana (ou Arjun) en bug bounty.")
    say(f"{len(targets)} paramètre(s) à vérifier (délai {args.delay}s, GET seulement)")
    n_found = 0
    with open(args.out, "w", encoding="utf-8") as out:
        sent = 0

        def pause():
            nonlocal sent
            if sent:
                time.sleep(args.delay)
            sent += 1
        for i, (url, name) in enumerate(targets, 1):
            found, last_error[0] = [], ""
            if name.lower() in REDIRECT_PARAMS:
                pause()
                found.append(check_redirect(op, url, name))
            pause()
            found.append(check_reflection(op, url, name))
            found = [f for f in found if f]
            for f in found:
                out.write(json.dumps({"url": url, "param": name, **f}, ensure_ascii=False) + "\n")
            if not found and last_error[0]:
                say(f"[{i}/{len(targets)}] ✗ {name} sur {url} : {last_error[0]}")
                last_error[0] = ""
                continue
            hits = [f for f in found if f["result"] in ("confirmée", "côté navigateur", "sans encodage")]
            n_found += len(hits)
            text = " ; ".join(f"{f['test']} {f['result']}" + (f" ({f['raw']})" if f.get("raw") else "") for f in found)
            say(f"[{i}/{len(targets)}] {'!!' if hits else '  '} {name} sur {url} : {text or 'rien'}")
    say(f"Terminé : {n_found} piste(s) confirmée(s) à reprendre à la main")


def add_parsers(sub) -> None:
    ab = sub.add_parser("ab", help="Comparateur deux comptes A/B (IDOR, contrôle d'accès)")
    ab.add_argument("--dir", required=True)
    ab.add_argument("-o", "--out", required=True)
    ab.add_argument("-H", "--header", default="")
    ab.add_argument("--delay", type=float, default=0.5)
    ab.add_argument("--max", type=int, default=200)
    ab.add_argument("--unsafe", action="store_true", help="autoriser POST, PUT, PATCH et DELETE")
    ab.add_argument("-k", "--insecure", action="store_true")
    ab.set_defaults(func=cmd_ab)

    leads = sub.add_parser("leads", help="Vérifie les pistes : redirection ouverte, paramètre reflété")
    leads.add_argument("--dir", required=True)
    leads.add_argument("-o", "--out", required=True)
    leads.add_argument("-H", "--header", default="")
    leads.add_argument("--delay", type=float, default=0.5)
    leads.add_argument("--max", type=int, default=100)
    leads.add_argument("-k", "--insecure", action="store_true")
    leads.set_defaults(func=cmd_leads)
