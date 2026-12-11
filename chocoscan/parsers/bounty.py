"""
Parseurs des outils de bug bounty :

- subdomains : subfinder (-o fichier.txt, un nom par ligne)
- httpx      : httpx -j (JSON Lines) -> URLs vivantes, titre, serveur, technos
- urls       : gau, katana (une URL par ligne) -> endpoints.txt + URLs intéressantes
- nuclei     : nuclei -j (JSON Lines) -> résultats avec leur sévérité
- arjun      : arjun -oJ (JSON) -> paramètres cachés

Tout ce qui sort du scope (ou est exclu par le programme) est ignoré ici.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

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


def _in_scope(url_or_host: str, state) -> bool:
    if state is None:
        return True
    host = urlsplit(url_or_host).hostname if "://" in url_or_host else url_or_host
    return bool(host) and host_in_scope(host, state.scope, getattr(state, "exclude", []))


def _lines(base: Path, suffix: str, console: str) -> list[str]:
    f = Path(f"{base}{suffix}")
    text = f.read_text(encoding="utf-8", errors="replace") if f.exists() else console
    return [line.strip() for line in text.splitlines() if line.strip()]


def _jsonl(base: Path, suffix: str) -> list[dict]:
    f = Path(f"{base}{suffix}")
    if not f.exists():
        return []
    out = []
    for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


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
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "", "", ""))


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
        res.findings.append(Finding(source="httpx", title=f"{status} {url}", url=url,
                                    status=status if isinstance(status, int) else None,
                                    size=r.get("content_length", r.get("content-length")),
                                    detail=" · ".join(b for b in bits if b)))
    res.urls = list(dict.fromkeys(res.urls))
    return res


# ── gau / katana ──────────────────────────────────────────────────────────────

def interesting(url: str) -> list[tuple[str, str]]:
    """(titre, détail) de ce qui mérite un test dans une URL."""
    p = urlsplit(url)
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
        res.endpoints.append(url)
        p = urlsplit(url)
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
        cves = (info.get("classification") or {}).get("cve-id") or []
        extracted = r.get("extracted-results") or []
        bits = [f"template {r.get('template-id', '?')}", ", ".join(c.upper() for c in cves if c),
                ("extrait : " + ", ".join(map(str, extracted[:3]))) if extracted else "",
                str(info.get("description") or "").strip()[:200]]
        res.findings.append(Finding(source="nuclei", title=name, url=url,
                                    severity=sev if sev in SEVERITIES else "unknown",
                                    detail=" · ".join(b for b in bits if b)))
        if len(res.findings) >= MAX_FINDINGS:
            break
    return res


# ── arjun ─────────────────────────────────────────────────────────────────────

def parse_arjun(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    f = Path(f"{base}.json")
    if not f.exists() or f.stat().st_size == 0:
        return res
    data = json.loads(f.read_text(encoding="utf-8", errors="replace"))
    for url, r in (data.items() if isinstance(data, dict) else []):
        params = [str(p) for p in (r or {}).get("params", [])]
        if not params or not _in_scope(url, state):
            continue
        res.findings.append(Finding(source="arjun", title=f"Paramètres cachés : {', '.join(params[:12])}",
                                    url=url, detail=f"méthode {(r or {}).get('method', 'GET')} · {len(params)} paramètre(s)"))
    return res


PARSERS = {"subdomains": parse_subdomains, "httpx": parse_httpx, "urls": parse_urls,
           "nuclei": parse_nuclei, "arjun": parse_arjun}
