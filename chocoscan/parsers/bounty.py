"""
Parseurs des outils de bug bounty :

- subdomains : subfinder (-o fichier.txt, un nom par ligne)
- httpx      : httpx -j (JSON Lines) -> URLs vivantes, titre, serveur, technos
- urls       : gau, katana (une URL par ligne) -> endpoints.txt + URLs intéressantes
- nuclei     : nuclei -j (JSON Lines) -> résultats avec leur sévérité
- arjun      : arjun -oJ (JSON) -> paramètres cachés
- takeover   : dnsx -cname -j -> CNAME vers un service abandonné (prise de contrôle)
- captures   : httpx -ss -j -> captures d'écran des sites vivants
- jsscan     : chocoscan js -> routes, secrets et source maps des fichiers JavaScript

Tout ce qui sort du scope (ou est exclu par le programme) est ignoré ici.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from chocoscan import proofs, webapps
from chocoscan.cloud import AWS_KEY_RE
from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult
from chocoscan.workspace import HOST_RE, Finding, host_in_scope

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
MAX_FINDINGS = 200

# Paramètres qui méritent un test, et ce qu'on y cherche
PARAM_HINTS = [
    (re.compile(r"^(url|uri|next|redirect|redirect_?ur[il]|return|return_?to|returnurl|dest|destination|continue|goto|target|r|u|callback|forward|out|view|image_?url)$", re.I),
     "redirection ouverte / SSRF ?"),
    (re.compile(r"^(file|filename|path|page|include|inc|doc|document|template|folder|dir|download|load|read|lang|locale)$", re.I),
     "LFI / path traversal ?"),
    (re.compile(r"^(cmd|exec|command|run|execute|ping|query_?cmd|shell)$", re.I), "injection de commande ?"),
    (re.compile(r"^(id|uid|user_?id|account|account_?id|order|order_?id|invoice|doc_?id|profile|customer|no|number)$", re.I),
     "IDOR : change l'identifiant"),
    (re.compile(r"^(q|s|search|query|keyword|term|name|message|comment|text|title|email)$", re.I),
     "XSS / injection ? (valeur réfléchie)"),
    (re.compile(r"^(token|key|api_?key|secret|password|pass|pwd|auth|session|jwt|code)$", re.I),
     "secret dans l'URL ?"),
]
SENSITIVE_EXT = re.compile(r"\.(bak|old|orig|backup|swp|sql|db|sqlite|zip|tar|gz|tgz|7z|rar|env|ini|conf|config|cfg|log|"
                           r"ya?ml|pem|key|p12|pfx|map|git|svn|DS_Store|xls|xlsx|csv)$", re.I)
SENSITIVE_PATH = re.compile(r"/(admin|administrator|api|graphql|graphiql|swagger|swagger-ui|openapi|api-docs|\.git|\.env|"
                            r"debug|actuator|phpinfo|server-status|wp-admin|wp-json|upload|uploads|internal|console|"
                            r"jenkins|kibana|grafana|metrics|health|backup|config|\.well-known)(/|$|\.)", re.I)


def _safe_urlsplit(url: str):
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _in_scope(url_or_host: str, state) -> bool:
    if state is None:
        return True
    p = _safe_urlsplit(url_or_host if "://" in url_or_host else f"//{url_or_host}")
    host = p.hostname if p is not None else None
    return bool(host) and host_in_scope(host, state.scope, getattr(state, "exclude", []))


def _lines(base: Path, suffix: str, console: str) -> list[str]:
    f = Path(f"{base}{suffix}")
    text = f.read_text(encoding="utf-8", errors="replace") if f.exists() else console
    return [line.strip() for line in text.splitlines() if line.strip()]


def _jsonl(base: Path, suffix: str) -> list[dict]:
    """Un objet JSON par ligne, ou un seul bloc : la liste de « nuclei -json-export », un objet mis en page."""
    f = Path(f"{base}{suffix}")
    if not f.exists():
        return []
    text = f.read_text(encoding="utf-8", errors="replace").strip()
    out = []
    for line in [] if text.startswith("[") else text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    if not out and text:
        try:
            data = json.loads(text)
        except ValueError:
            return []
        out = data if isinstance(data, list) else [data]
    return [r for r in out if isinstance(r, dict)]


# ── subfinder ─────────────────────────────────────────────────────────────────

def parse_subdomains(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    for line in _lines(base, ".txt", console):
        name = line.split(",")[0].strip().lower().rstrip(".")
        if HOST_RE.match(name) and "." in name and _in_scope(name, state):
            res.subdomains.append(name)
    res.subdomains = list(dict.fromkeys(res.subdomains))
    return res


# ── httpx ─────────────────────────────────────────────────────────────────────

def base_url(url: str) -> str:
    p = _safe_urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "", "", "")) if p is not None else url


def parse_httpx(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    for r in _jsonl(base, ".json"):
        url = str(r.get("url") or "")
        if not url.startswith(("http://", "https://")) or not _in_scope(url, state):
            continue
        status = r.get("status_code", r.get("status-code"))
        tech = r.get("tech") or r.get("technologies") or []
        bits = [str(r.get("title") or "").strip(), str(r.get("webserver") or "").strip(),
                ", ".join(map(str, tech))]
        if r.get("final_url") and r.get("final_url") != url:
            bits.append(f"→ {r['final_url']}")
        res.urls.append(base_url(url))
        res.webapps += webapps.from_httpx(url, tech, str(r.get("webserver") or ""))
        res.findings.append(Finding(source="httpx", title=f"{status} {url}", url=url,
                                    status=status if isinstance(status, int) else None,
                                    size=r.get("content_length", r.get("content-length")),
                                    detail=" · ".join(b for b in bits if b)))
    res.urls = list(dict.fromkeys(res.urls))
    return res


# ── gau / katana ──────────────────────────────────────────────────────────────

def interesting(url: str) -> list[tuple[str, str]]:
    """(titre, détail) de ce qui mérite un test dans une URL."""
    p = _safe_urlsplit(url)
    if p is None:
        return []
    out = []
    for name, value in parse_qsl(p.query, keep_blank_values=True):
        for pat, hint in PARAM_HINTS:
            if pat.match(name):
                out.append((f"Paramètre « {name} » : {hint}", f"{p.path or '/'} · {name}={value[:60]}"))
                break
    if SENSITIVE_EXT.search(p.path):
        out.append((f"Fichier sensible ? {p.path.rsplit('/', 1)[-1]}", p.path))
    m = SENSITIVE_PATH.search(p.path)
    if m:
        out.append((f"Chemin intéressant : /{m.group(1)}", p.path))
    return out


def parse_urls(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    seen = set()
    for line in _lines(base, ".txt", console):
        url = line.split()[0]
        if not url.startswith(("http://", "https://")) or not _in_scope(url, state):
            continue
        p = _safe_urlsplit(url)
        if p is None:
            continue
        res.endpoints.append(url)
        for title, detail in interesting(url):
            key = (p.hostname, title)              # une ligne par type et par hôte, pas 500 fois la même
            if key in seen or len(res.findings) >= MAX_FINDINGS:
                continue
            seen.add(key)
            res.findings.append(Finding(source="urls", title=title, url=url, detail=detail))
    res.endpoints = list(dict.fromkeys(res.endpoints))
    return res


# ── nuclei ────────────────────────────────────────────────────────────────────

def parse_nuclei(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    for r in _jsonl(base, ".json"):
        info = r.get("info") or {}
        url = str(r.get("matched-at") or r.get("url") or r.get("host") or "")
        if url and not _in_scope(url, state):
            continue
        sev = str(info.get("severity") or "unknown").lower()
        name = str(info.get("name") or r.get("template-id") or "?")
        if r.get("matcher-name"):
            name += f" ({r['matcher-name']})"
        raw_cves = (info.get("classification") or {}).get("cve-id") or []
        cves = [raw_cves] if isinstance(raw_cves, str) else list(raw_cves)
        extracted = r.get("extracted-results") or []
        bits = [f"template {r.get('template-id', '?')}", ", ".join(str(c).upper() for c in cves if c),
                ("extrait : " + ", ".join(map(str, extracted[:3]))) if extracted else "",
                str(info.get("description") or "").strip()[:200]]
        res.findings.append(Finding(source="nuclei", title=name, url=url,
                                    severity=sev if sev in SEVERITIES else "unknown",
                                    detail=" · ".join(b for b in bits if b),
                                    proofs=[] if sev in ("info", "unknown") else _nuclei_proof(r, url)))
        if len(res.findings) >= MAX_FINDINGS:
            break
    return res


def _nuclei_proof(r: dict, url: str) -> list[dict]:
    """La requête et la réponse que nuclei a gardées (absentes avec -omit-raw)."""
    request, response = str(r.get("request") or ""), str(r.get("response") or "")
    if not request:
        return []
    return [proofs.make("", f"nuclei : {r.get('template-id', '?')}", request=request, response=response, url=url)]


# ── arjun ─────────────────────────────────────────────────────────────────────

def parse_arjun(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    f = Path(f"{base}.json")
    if not f.exists() or f.stat().st_size == 0:
        return res
    try:
        data = json.loads(f.read_text(encoding="utf-8", errors="replace"))
    except ValueError:
        return res                         # arjun arrêté pendant l'écriture : JSON incomplet
    for url, r in (data.items() if isinstance(data, dict) else []):
        if not isinstance(r, dict):
            continue
        params = [str(p) for p in r.get("params") or []]
        if not params or not _in_scope(url, state):
            continue
        res.findings.append(Finding(source="arjun", title=f"Paramètres cachés : {', '.join(params[:12])}",
                                    url=url, detail=f"méthode {(r or {}).get('method', 'GET')} · {len(params)} paramètre(s)"))
    return res


# ── dnsx : prises de contrôle de sous-domaines ────────────────────────────────

# Services dont un CNAME orphelin se reprend souvent (d'après can-i-take-over-xyz).
# « edge » : seulement dans certains cas, à confirmer avec nuclei -tags takeover.
TAKEOVER_SERVICES = [
    ("s3.amazonaws.com", "AWS S3", ""), ("s3-website", "AWS S3 (site)", ""),
    ("elasticbeanstalk.com", "AWS Elastic Beanstalk", ""),
    ("github.io", "GitHub Pages", ""), ("bitbucket.io", "Bitbucket", ""),
    ("herokuapp.com", "Heroku", "edge"), ("herokudns.com", "Heroku", "edge"),
    ("azurewebsites.net", "Azure App Service", ""), ("cloudapp.net", "Azure", ""),
    ("cloudapp.azure.com", "Azure", ""), ("trafficmanager.net", "Azure Traffic Manager", ""),
    ("blob.core.windows.net", "Azure Blob", ""), ("azureedge.net", "Azure CDN", ""),
    ("azure-api.net", "Azure API", ""), ("azurefd.net", "Azure Front Door", "edge"),
    ("ghost.io", "Ghost", ""), ("surge.sh", "Surge", ""), ("pantheonsite.io", "Pantheon", ""),
    ("readme.io", "ReadMe", ""), ("helpscoutdocs.com", "Help Scout", ""), ("wordpress.com", "WordPress.com", ""),
    ("webflow.io", "Webflow", "edge"), ("unbouncepages.com", "Unbounce", ""), ("netlify.app", "Netlify", "edge"),
    ("netlify.com", "Netlify", "edge"), ("myshopify.com", "Shopify", "edge"), ("zendesk.com", "Zendesk", "edge"),
    ("fastly.net", "Fastly", "edge"), ("ngrok.io", "ngrok", ""), ("agilecrm.com", "Agile CRM", ""),
    ("tilda.ws", "Tilda", "edge"), ("smartjobboard.com", "SmartJobBoard", ""), ("cargocollective.com", "Cargo", ""),
]


def takeover_service(cname: str):
    c = cname.lower().rstrip(".")
    for suffix, name, edge in TAKEOVER_SERVICES:
        if c == suffix or c.endswith("." + suffix) or (suffix == "s3-website" and c.endswith(".amazonaws.com") and ".s3-website" in c):
            return name, edge
    return None


def parse_takeover(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    for r in _jsonl(base, ".json"):
        host = str(r.get("host") or "").lower().rstrip(".")
        cnames = [str(c).lower().rstrip(".") for c in (r.get("cname") or [])]
        if not host or not cnames or not _in_scope(host, state):
            continue
        status = str(r.get("status_code") or "").upper()
        dead = status in ("NXDOMAIN", "SERVFAIL") or not (r.get("a") or r.get("aaaa"))
        svc = next((s for s in map(takeover_service, cnames) if s), None)
        chain = " → ".join([host, *cnames])
        if svc and dead:
            title, sev = f"Prise de contrôle probable : {host} ({svc[0]})", "high"
        elif svc:
            title, sev = f"CNAME vers {svc[0]} : {host}", "medium" if not svc[1] else "low"
        elif dead:
            title, sev = f"CNAME orphelin : {host}", "medium"
        else:
            continue
        res.findings.append(Finding(source="takeover", title=title, url=f"http://{host}", host=host, severity=sev,
                                    detail=f"{chain} · DNS {status or '?'}"
                                    + (" · confirmer avec nuclei -tags takeover" if svc else "")))
    return res


# ── httpx -ss : captures d'écran ─────────────────────────────────────────────

def parse_captures(base: Path, console: str, state) -> ParseResult:
    res = parse_httpx(base, console, state)
    ws_dir = Path(base).resolve().parent.parent
    for r in _jsonl(base, ".json"):
        url, shot = str(r.get("url") or ""), str(r.get("screenshot_path") or "")
        if not url or not shot or not _in_scope(url, state):
            continue
        try:
            rel = Path(shot).resolve().relative_to(ws_dir)
        except ValueError:
            continue                                   # hors du workspace : ignoré
        if rel.suffix.lower() in (".png", ".jpg", ".jpeg"):
            res.captures.append({"url": url, "file": rel.as_posix(), "status": r.get("status_code"),
                                 "title": str(r.get("title") or "")[:120]})
    return res


# ── chocoscan js : analyse des fichiers JavaScript ───────────────────────────

def _mask(value: str) -> str:
    return value[:6] + "…" if len(value) > 10 else value[:2] + "…"


def parse_jsscan(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    api_seen = set()
    secrets: dict[str, tuple] = {}
    for r in _jsonl(base, ".json"):
        kind, value, js = r.get("type"), str(r.get("value") or ""), str(r.get("js") or "")
        name = js.rsplit("/", 1)[-1].split("?")[0] or js
        if kind == "secret":
            if value in secrets:                       # même clé dans plusieurs fichiers : une seule ligne
                secrets[value][1].add(js)
                continue
            f = Finding(source="js", title=f"{r.get('kind', 'Secret')} possible dans {name} ({_mask(value)})",
                        url=js, severity="high", detail=f"valeur : {value}")
            secrets[value] = (f, set())
            res.findings.append(f)
            if AWS_KEY_RE.fullmatch(value):          # clé AWS : aussi dans Identifiants, pour l'onglet Cloud
                res.creds.append(new_cred(user=value, secret="", kind="clé AWS", service="aws",
                                          source=f"JS : {name}", note="clé secrète à trouver (souvent à côté)"))
        elif kind == "sourcemap":
            res.findings.append(Finding(source="js", title=f"Source map exposée : {value.rsplit('/', 1)[-1]}",
                                        url=value, severity="low", detail=f"code source d'origine de {name}"))
        elif kind == "route" and value.startswith(("http://", "https://")) and _in_scope(value, state):
            p = _safe_urlsplit(value)
            if p is None:
                continue
            res.endpoints.append(value)
            path = p.path
            if r.get("api") and (p.hostname, path) not in api_seen and len(api_seen) < MAX_FINDINGS:
                api_seen.add((p.hostname, path))
                res.findings.append(Finding(source="js", title=f"Route d'API dans {name} : {path}", url=value,
                                            detail="trouvée dans le JavaScript, peut-être pas liée depuis le site"))
    for f, others in secrets.values():
        others.discard(f.url)
        if others:
            f.detail += f" · aussi dans {len(others)} autre(s) fichier(s) : " + ", ".join(sorted(others)[:3])
    res.endpoints = list(dict.fromkeys(res.endpoints))
    return res


# ── chocoscan ab / chocoscan leads : aides au test manuel ────────────────────

AB_SEVERITY = {"high": "high", "medium": "medium", "public": "low"}


def parse_abcompare(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    for r in _jsonl(base, ".json"):
        url, level = str(r.get("url") or ""), r.get("level")
        if level not in AB_SEVERITY or not _in_scope(url, state):
            continue
        p = _safe_urlsplit(url)
        if p is None:
            continue
        where = f"{r.get('method', 'GET')} {p.netloc}{p.path or '/'}" + (f"?{p.query}" if p.query else "")
        title = {"high": "IDOR / contrôle d'accès cassé", "medium": "IDOR possible (même réponse pour B)",
                 "public": "Accessible sans session"}[level] + f" : {where[:120]}"
        res.findings.append(Finding(
            source="ab", title=title, url=url, severity=AB_SEVERITY[level], status=r.get("a_status"),
            detail=f"{r.get('why', '')} · statuts A {r.get('a_status')} / B {r.get('b_status')} / "
                   f"sans session {r.get('anon_status')}"))
    return res


def parse_leadcheck(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    for r in _jsonl(base, ".json"):
        url, param, test, result = (str(r.get(k) or "") for k in ("url", "param", "test", "result"))
        if not _in_scope(url, state):
            continue
        p = _safe_urlsplit(url)
        if p is None:
            continue
        path = p.netloc + (p.path or "/")
        if test == "redirect":
            res.findings.append(Finding(
                source="verif", title=f"Redirection ouverte {result} : « {param} » sur {path}", url=url,
                severity="medium", status=r.get("status"),
                detail=f"{param}=https://example.com/… → {r.get('location', '')} · à enchaîner (OAuth, SSRF) pour l'impact"))
        elif test == "reflet" and result == "sans encodage":
            res.findings.append(Finding(
                source="verif", title=f"Paramètre « {param} » reflété sans encodage ({r.get('raw')}) sur {path}",
                url=url, severity="medium" if "<" in str(r.get("raw")) and r.get("type") == "html" else "low",
                status=r.get("status"),
                detail="XSS à creuser à la main : contexte du reflet, filtres, CSP" if r.get("type") == "html"
                else "réponse non HTML : XSS peu probable, injection à vérifier selon le contexte"))
    return res


_PROBE_TITLES = {"lfi": "Lecture de fichier (LFI) probable", "ssti": "Injection de template probable",
                 "cmd": "Injection de commandes probable",
                 "pyeval": "Injection de code Python (eval/exec) probable",
                 "xxe": "Injection d'entité externe XML (XXE) probable"}


def parse_webprobe(base: Path, console: str, state) -> ParseResult:
    """Réactions des tests web guidés : la requête qui a réagi est gardée pour le Repeater."""
    res = ParseResult()
    for r in _jsonl(base, ".json"):
        url, param, test = (str(r.get(k) or "") for k in ("url", "param", "test"))
        if test not in _PROBE_TITLES or not _in_scope(url, state):
            continue
        p = _safe_urlsplit(url)
        if p is None:
            continue
        method, data = str(r.get("method") or "GET"), str(r.get("data") or "")
        res.findings.append(Finding(
            source="verif", title=f"{_PROBE_TITLES[test]} : « {param} » sur {p.netloc}{p.path or '/'}",
            url=url, severity="high", status=r.get("status"),
            detail=f"{method} · {param}={r.get('payload', '')!s} → {r.get('evidence', '')}",
            request={"test": test, "method": method, "url": url, "body": data,
                     "headers": "Content-Type: application/x-www-form-urlencoded" if data else ""}))
    return res


def parse_upload(base: Path, console: str, state) -> ParseResult:
    """Variantes d'upload dont le script déposé s'est vraiment exécuté (jeton relu en GET)."""
    res = ParseResult()
    for r in _jsonl(base, ".json"):
        url, filename = str(r.get("url") or ""), str(r.get("filename") or "")
        if not url or not _in_scope(url, state):
            continue
        ct, magic = r.get("content_type") or "", r.get("magic")
        tricks = ", ".join(x for x in (
            "" if filename.lower().endswith((".php", ".pht")) else "extension",
            f"Content-Type {ct}" if ct and not ct.startswith("application/x-php") else "",
            "en-tête GIF89a" if magic else "") if x)
        res.findings.append(Finding(
            source="upload", severity="high", title=f"Upload exécuté : {filename}", url=url,
            detail=f"Filtre contourné : {tricks}" if tricks else "Aucun filtre apparent"))
    return res


def parse_graphql(base: Path, console: str, state) -> ParseResult:
    """Introspection et batching trouvés par `chocoscan graphql-probe`."""
    res = ParseResult()
    for r in _jsonl(base, ".json"):
        url = str(r.get("url") or "")
        if not url or not _in_scope(url, state):
            continue
        ops = r.get("operations") or []
        if r.get("introspection") and ops:
            shown = ", ".join(ops[:20]) + (", …" if len(ops) > 20 else "")
            res.findings.append(Finding(
                source="graphql", severity="medium", url=url,
                title=f"Introspection GraphQL activée : {len(ops)} opération(s)", detail=shown))
        if r.get("batching"):
            res.findings.append(Finding(
                source="graphql", severity="low", url=url, title="Batching GraphQL accepté",
                detail="Plusieurs requêtes passent dans un seul POST : utile pour contourner une "
                       "limite de tentatives (brute force sur une mutation de connexion)."))
    return res


PARSERS = {"webprobe": parse_webprobe, "upload": parse_upload, "graphql": parse_graphql,
           "subdomains": parse_subdomains, "httpx": parse_httpx, "urls": parse_urls,
           "nuclei": parse_nuclei, "arjun": parse_arjun, "takeover": parse_takeover,
           "captures": parse_captures, "jsscan": parse_jsscan, "abcompare": parse_abcompare,
           "leadcheck": parse_leadcheck}
