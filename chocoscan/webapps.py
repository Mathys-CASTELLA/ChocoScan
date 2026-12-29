"""
Applications web reconnues avec leur version, pour chercher leurs CVE sur le NVD.

nmap ne voit que le serveur frontal (nginx, Apache…) : l'application derrière
(Langflow, LiteLLM, Grafana, WordPress…) n'était jamais interrogée. On la
reconnaît ici à partir de trois sources :

    - WhatWeb          (sortie console : HTTPServer[nginx/1.18.0], WordPress[6.4.2]…)
    - httpx -td        (technos Wappalyzer : « Grafana:8.3.0 »)
    - chocoscan webver (outil intégré) : quelques requêtes GET vers les routes
      qui donnent la version des applis courantes en CTF (/api/v1/version de
      Langflow, /health/readiness de LiteLLM, /api/health de Grafana…)

Seules les applis du CATALOG sont gardées : il faut connaître leur nom chez le
NVD (éditeur:produit du CPE) pour les interroger. Pas de version = pas de CVE.
"""

from __future__ import annotations

import json
import re
import time
from urllib.parse import urlsplit

from chocoscan.workspace import WebApp, host_in_scope

VERSION_RE = re.compile(r"^v?(\d+(?:\.\d+)+(?:[a-z]+\d*)?)", re.I)
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

# (motif sur le nom vu par l'outil, nom lisible, éditeur NVD, produit NVD)
CATALOG: list[tuple[str, str, str, str]] = [
    # IA / LLM (boxes récentes : Spindle…)
    (r"^langflow$", "Langflow", "langflow", "langflow"),
    (r"^litellm", "LiteLLM", "litellm", "litellm"),
    (r"^ollama$", "Ollama", "ollama", "ollama"),
    (r"^open[ -]?webui$", "Open WebUI", "openwebui", "open_webui"),
    (r"^flowise", "Flowise", "flowiseai", "flowise"),
    (r"^mlflow$", "MLflow", "lfprojects", "mlflow"),
    (r"^gradio$", "Gradio", "gradio_project", "gradio"),
    (r"^n8n$", "n8n", "n8n", "n8n"),
    # Dev, supervision, CI
    (r"^gitea$", "Gitea", "gitea", "gitea"),
    (r"^gitlab", "GitLab", "gitlab", "gitlab"),
    (r"^grafana$", "Grafana", "grafana", "grafana"),
    (r"^jenkins$", "Jenkins", "jenkins", "jenkins"),
    (r"^teamcity$", "TeamCity", "jetbrains", "teamcity"),
    (r"^zabbix$", "Zabbix", "zabbix", "zabbix"),
    (r"^cacti$", "Cacti", "cacti", "cacti"),
    (r"^geoserver$", "GeoServer", "osgeo", "geoserver"),
    (r"^xwiki$", "XWiki", "xwiki", "xwiki"),
    (r"^crushftp$", "CrushFTP", "crushftp", "crushftp"),
    (r"^webmin$|^miniserv$", "Webmin", "webmin", "webmin"),
    # CMS et applis PHP
    (r"^wordpress$", "WordPress", "wordpress", "wordpress"),
    (r"^drupal$", "Drupal", "drupal", "drupal"),
    (r"^joomla!?$", "Joomla!", "joomla", "joomla\\!"),
    (r"^craft[ -]?cms$", "Craft CMS", "craftcms", "craft_cms"),
    (r"^moodle$", "Moodle", "moodle", "moodle"),
    (r"^nextcloud$", "Nextcloud", "nextcloud", "nextcloud_server"),
    (r"^roundcube", "Roundcube", "roundcube", "webmail"),
    (r"^phpmyadmin$", "phpMyAdmin", "phpmyadmin", "phpmyadmin"),
    (r"^freepbx$", "FreePBX", "sangoma", "freepbx"),
    (r"^openstamanager$", "OpenSTAManager", "devcode", "openstamanager"),
    (r"^olivetin$", "OliveTin", "olivetin", "olivetin"),
    (r"^camaleon([ -]?cms)?$", "Camaleon CMS", "tuzitio", "camaleon_cms"),
    (r"^next\.?js$", "Next.js", "vercel", "next.js"),
    # Outils CTF reconnus par leur pied de page / leur route de version (pas de bannière nmap)
    (r"^maltrail$", "Maltrail", "stamparm", "maltrail"),
    (r"^request[ -]?baskets$", "Request Baskets", "request-baskets_project", "request-baskets"),
    # Serveurs et langages (derrière un reverse proxy, nmap ne les voit pas)
    (r"^php$", "PHP", "php", "php"),
    (r"^nginx$", "nginx", "f5", "nginx"),
    (r"^apache$|^apache[ -]httpd$|^apache http server$", "Apache httpd", "apache", "http_server"),
    (r"^(apache[ -])?tomcat$|^apache-coyote$", "Apache Tomcat", "apache", "tomcat"),
    (r"^microsoft-iis$|^iis$", "Microsoft IIS", "microsoft", "internet_information_services"),
    (r"^asp[_.]?net$|^x-aspnet-version$", "ASP.NET", "microsoft", "asp.net"),
    (r"^(microsoft[ -])?share[ -]?point", "SharePoint", "microsoft", "sharepoint_server"),
    (r"^(microsoft[ -])?exchange|^outlook[ -]web[ -](app|access)$|^owa$", "Microsoft Exchange", "microsoft",
     "exchange_server"),
    (r"^lighttpd$", "lighttpd", "lighttpd", "lighttpd"),
    (r"^jetty$", "Jetty", "eclipse", "jetty"),
    (r"^werkzeug$", "Werkzeug", "palletsprojects", "werkzeug"),
]


# Serveurs et langages : tout système les affiche, les proposer depuis un texte collé noierait le reste
_NOT_IN_TEXT = frozenset({"PHP", "nginx", "Apache httpd", "Apache Tomcat", "Microsoft IIS", "ASP.NET",
                          "lighttpd", "Jetty", "Werkzeug"})


def from_text(text: str) -> list[tuple[str, str, str, str]]:
    """`(nom, version, éditeur, produit)` des applications nommées avec leur version dans un texte
    collé : pied de page recopié (« Gitea Version: 1.21.0 »), sortie de `--version`…"""
    out = []
    for _, label, vendor, product in CATALOG:
        if label in _NOT_IN_TEXT or label.split()[0].rstrip("!").lower() not in text.lower():
            continue
        name = re.escape(label.rstrip("!")).replace("\\ ", "[ -]?")
        # séparateurs bornés : des espaces à n'en plus finir ne doivent pas bloquer l'analyse
        m = re.search(rf"(?i)(?<![\w\-/.]){name}!?(?:[ \t]{{1,4}}(?:webmail|server|cms))?[ \t:]{{0,8}}"
                      rf"(?:(?:versione?|release)[ \t:]{{0,8}})?v?(\d{{1,5}}(?:\.\d{{1,5}}){{1,4}})", text)
        if m:
            out.append((label, m.group(1), vendor, product))
    return out


def clean_version(raw: str) -> str:
    m = VERSION_RE.match(str(raw or "").strip())
    return m.group(1) if m else ""


def lookup(name: str) -> tuple[str, str, str] | None:
    """(nom lisible, éditeur, produit) du NVD pour un nom vu par un outil, ou None."""
    n = re.sub(r"\s+", " ", str(name or "").strip().lower())
    for pat, label, vendor, product in CATALOG:
        if re.search(pat, n):
            return label, vendor, product
    return None


def _split(url: str):
    try:
        return urlsplit(url)
    except ValueError:                              # « http://[ » dans un fichier abîmé
        return urlsplit("")


def host_port(url: str) -> tuple[str, int]:
    p = _split(url)
    try:
        port = p.port
    except ValueError:
        port = None
    return (p.hostname or "").lower(), port or (443 if p.scheme == "https" else 80)


def base_url(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def make(url: str, name: str, version: str, source: str, extra: str = "") -> WebApp | None:
    """WebApp si le nom est connu du catalogue et la version exploitable."""
    known, ver = lookup(name), clean_version(version)
    if not known or not ver or not url.startswith(("http://", "https://")):
        return None
    host, port = host_port(url)
    if not host:
        return None
    label, vendor, product = known
    return WebApp(url=base_url(url), host=host, port=port, name=label, version=ver,
                  cpe=f"cpe:/a:{vendor}:{product}", source=source, extra=extra.strip()[:60])


def _dedupe(apps: list[WebApp]) -> list[WebApp]:
    seen, out = set(), []
    for a in apps:
        k = (a.host, a.port, a.cpe)
        if k not in seen:
            seen.add(k)
            out.append(a)
    return out


# ── Bannières : « nginx/1.18.0 (Ubuntu) », « Werkzeug/2.0.2 Python/3.8.10 » ───

BANNER_RE = re.compile(r"([A-Za-z][\w.\-! ]*?)/(v?\d[\w.\-]*)")


def from_banner(url: str, banner: str, source: str) -> list[WebApp]:
    banner = str(banner or "")[:1000]               # un en-tête peut faire 64 Ko : la recherche figerait
    extra = " ".join(re.findall(r"\([^)]*\)", banner))
    out = []
    for name, ver in BANNER_RE.findall(banner):
        app = make(url, name.strip(), ver, source, extra)
        if app:
            out.append(app)
    return out


# ── WhatWeb ───────────────────────────────────────────────────────────────────

def _plugins(text: str) -> list[tuple[str, list[str]]]:
    """« A[x], B[y][z], C » -> [(A, [x]), (B, [y, z]), (C, [])] (virgules dans les crochets gardées)."""
    items, depth, cur = [], 0, ""
    for ch in text:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            items.append(cur)
            cur = ""
        else:
            cur += ch
    items.append(cur)
    out = []
    for it in items:
        it = it.strip()
        m = re.match(r"^([^\[]+)((?:\[[^\]]*\])*)$", it)
        if m:
            out.append((m.group(1).strip(), re.findall(r"\[([^\]]*)\]", m.group(2))))
    return out


def _from_plugins(url: str, plugins: list[tuple[str, list[str]]]) -> list[WebApp]:
    out: list[WebApp] = []
    for name, values in plugins:
        low = name.lower()
        if low in ("httpserver", "x-powered-by", "x-powered-by-header", "uncommonheaders"):
            for v in values:
                out += from_banner(url, v, "whatweb")
        elif low == "metagenerator":
            for v in values:
                m = re.match(r"^(.*?)[\s/]+v?(\d+(?:\.\d+)+\S*)", v.strip()[:300])
                if m:
                    app = make(url, m.group(1), m.group(2), "whatweb")
                    out += [app] if app else []
        else:
            for v in values:
                app = make(url, name, v, "whatweb")
                if app:
                    out.append(app)
                    break
    return out


def from_whatweb(console: str) -> list[WebApp]:
    """Sortie console de WhatWeb (une ligne par URL, ou le format -v « Summary : … »)."""
    text = ANSI_RE.sub("", console or "")
    out: list[WebApp] = []
    current = ""
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"^(https?://\S+)\s+\[[^\]]*\]\s*(.*)$", line)
        if m:
            out += _from_plugins(m.group(1), _plugins(m.group(2)))
            continue
        m = re.match(r"^WhatWeb report for\s+(https?://\S+)", line)
        if m:
            current = m.group(1)
            continue
        m = re.match(r"^Summary\s*:\s*(.*)$", line)
        if m and current:
            out += _from_plugins(current, _plugins(m.group(1)))
    return _dedupe(out)


# ── httpx (technos Wappalyzer) ────────────────────────────────────────────────

def from_httpx(url: str, tech: list, webserver: str = "") -> list[WebApp]:
    out = from_banner(url, webserver, "httpx")
    for t in tech or []:
        name, _, ver = str(t).partition(":")
        app = make(url, name, ver, "httpx")
        if app:
            out.append(app)
    return _dedupe(out)


# ── chocoscan webver : demander sa version à l'application ───────────────────

TITLE_RE = re.compile(r"<title[^<>]*>([^<]{1,200})</title>", re.I)
GENERATOR_RE = re.compile(r"""<meta[^<>]+name=["']generator["'][^<>]+content=["']([^"']{1,120})["']""", re.I)
GITEA_RE = re.compile(r"Powered by (Gitea|Forgejo)[^<]{0,80}?Version:\s*v?(\d+(?:\.\d+)+)", re.I | re.S)
# Roundcube écrit « "rcversion":10610 » (1.6.10) dans chaque page, connexion comprise
RCVERSION_RE = re.compile(r'"rcversion"\s*:\s*(\d{5,6})\b')
# FreePBX suffixe ses feuilles de style de « ?load_version=16.0.1.2 », connexion comprise
FREEPBX_RE = re.compile(r"load_version=(\d+(?:\.\d+){1,3})")
MALTRAIL_RE = re.compile(r'Powered by <b>(Maltrail)</b>[^<]*<span class="ver">v?(\d+(?:\.\d+)+)</span>', re.I | re.S)
# TeamCity répond 401 sans page à la racine ; sa version est au bas de la page de connexion :
# « <span class="vWord">Version</span> 2023.11.3 (build 147512) »
TEAMCITY_RE = re.compile(r"\bVersion(?:\s|&nbsp;|<[^<>]{0,80}>){1,10}(\d{1,4}(?:\.\d{1,3}){1,3})\s{0,5}\(build\s{1,5}\d{3,8}")


def _teamcity(fetch, root: str, headers: dict, page: str, home: str) -> str:
    if ("teamcity-node-id" not in headers and "teamcity" not in home
            and 'realm="teamcity"' not in headers.get("www-authenticate", "").lower()):
        return ""
    m = TEAMCITY_RE.search(page)
    if not m:
        try:
            status, _, body = fetch(root + "/login.html")
        except ConnectionError:
            return ""
        m = TEAMCITY_RE.search(body.decode("utf-8", errors="replace")) if status == 200 else None
    return m.group(1) if m else ""


# Next.js n'écrit pas sa version dans ses en-têtes mais dans ses scripts :
# window.next={version:"15.0.3",…}, ou version:u avec u="15.0.3" plus haut dans le même fichier
NEXT_SCRIPT_RE = re.compile(r"""(?:src|href)=["'](/[^"'\s?#<>]{0,200}_next/static/[^"'\s?#<>]{1,200}\.js)""")
NEXT_VERSION_RE = re.compile(
    r"""window\.next=\{version:(?:["'](\d{1,3}\.\d{1,3}\.\d{1,3})|([A-Za-z_$][\w$]{0,9})(?=[,}]))""")
MAX_NEXT_SCRIPTS = 10


def _nextjs(fetch, root: str, page: str) -> str:
    """Version de Next.js lue dans les scripts que la page d'accueil charge (du même site)."""
    scripts = list(dict.fromkeys(NEXT_SCRIPT_RE.findall(page)))
    scripts.sort(key=lambda s: "main" not in s.rsplit("/", 1)[-1])       # la version est dans « main… »
    for path in scripts[:MAX_NEXT_SCRIPTS]:
        if path.startswith("//"):
            continue
        try:
            status, _, body = fetch(root + path)
        except ConnectionError:
            continue
        if status != 200 or not body:
            continue
        js = body.decode("utf-8", errors="replace")
        m = NEXT_VERSION_RE.search(js)
        if not m:
            continue
        if m.group(1):
            return m.group(1)
        named = re.search(rf"""(?<![\w$]){re.escape(m.group(2))}=["'](\d{{1,3}}\.\d{{1,3}}\.\d{{1,3}})""", js)
        if named:
            return named.group(1)
    return ""


def _json(body: bytes):
    try:
        return json.loads(body.decode("utf-8", errors="replace"))
    except ValueError:
        return None


def _langflow(j, home) -> tuple[str, str] | None:
    if isinstance(j, dict) and j.get("version") and (
            "main_version" in j or str(j.get("package", "")).lower() == "langflow" or "langflow" in home):
        return "Langflow", str(j["version"])
    if isinstance(j, dict) and j.get("version") and "gitea" in home:
        return "Gitea", str(j["version"])
    return None


def _litellm(j, home) -> tuple[str, str] | None:
    if isinstance(j, dict) and j.get("litellm_version"):
        return "LiteLLM", str(j["litellm_version"])
    return None


def _api_version(j, home) -> tuple[str, str] | None:
    if not (isinstance(j, dict) and j.get("version")):
        return None
    if "ollama" in home:
        return "Ollama", str(j["version"])
    if "open webui" in home or "open-webui" in home:
        return "Open WebUI", str(j["version"])
    return None


def _grafana(j, home) -> tuple[str, str] | None:
    if isinstance(j, dict) and j.get("version") and "database" in j:
        return "Grafana", str(j["version"])
    return None


def _openapi(j, home) -> tuple[str, str] | None:
    info = j.get("info") if isinstance(j, dict) else None
    if isinstance(info, dict) and info.get("title") and info.get("version"):
        title = re.sub(r"\s*(api|proxy|server)\b.*$", "", str(info["title"])[:200], flags=re.I).strip()
        if lookup(title):
            return title, str(info["version"])
    return None


def _mlflow(body: bytes, home) -> tuple[str, str] | None:
    text = body.decode("utf-8", errors="replace").strip()
    return ("MLflow", text) if "mlflow" in home and clean_version(text) and len(text) < 40 else None


def _request_baskets(j, home) -> tuple[str, str] | None:
    if isinstance(j, dict) and j.get("name") == "request-baskets" and j.get("version"):
        return "Request Baskets", str(j["version"])
    return None


def _freepbx(body: bytes, home) -> tuple[str, str] | None:
    text = body.decode("utf-8", errors="replace")
    m = FREEPBX_RE.search(text)
    return ("FreePBX", m.group(1)) if m and "freepbx" in text.lower() else None


# (route, lecture de la réponse, n'interroger que si la page d'accueil contient…)
PROBES = [
    ("/api/v1/version", _langflow, ""),            # Langflow (et Gitea)
    ("/health/readiness", _litellm, ""),           # LiteLLM proxy
    ("/openapi.json", _openapi, ""),               # applis FastAPI : titre + version
    ("/api/version", _api_version, ("ollama", "open webui", "open-webui")),
    ("/api/version", _request_baskets, ("request bask", "request-bask")),
    ("/api/health", _grafana, ("grafana",)),
    ("/version", _mlflow, ("mlflow",)),
    ("/admin/config.php", _freepbx, ("freepbx", "url=admin", "url=/admin")),
]


def probe(fetch, url: str) -> list[dict]:
    """
    Interroge une URL : page d'accueil (en-têtes, titre, générateur) puis les routes
    de version. fetch(url) -> (status, headers: dict, body: bytes) ; lève ConnectionError.
    Renvoie [{"url", "name", "version", "evidence"}].
    """
    root = base_url(url)
    found: list[dict] = []
    status, headers, body = fetch(root + "/")
    text = body.decode("utf-8", errors="replace")
    title = (TITLE_RE.search(text).group(1).strip() if TITLE_RE.search(text) else "")
    home = f"{title} {text[:20000]}".lower()
    headers = {k.lower(): v for k, v in (headers or {}).items()}

    def add(name, version, evidence):
        if lookup(name) and clean_version(version):
            found.append({"url": root, "name": name, "version": clean_version(version), "evidence": evidence})

    for h in ("server", "x-powered-by"):
        for name, ver in BANNER_RE.findall(headers.get(h, "")[:500]):
            add(name.strip(), ver, f"en-tête {h.title()}")
    if headers.get("x-jenkins"):
        add("Jenkins", headers["x-jenkins"], "en-tête X-Jenkins")
    # Microsoft : la version est rarement assez précise pour le NVD, mais la techno
    # suffit à relier les CVE KEV récentes (voir kev.py)
    for h, name in (("x-aspnet-version", "ASP.NET"), ("microsoftsharepointteamservices", "SharePoint"),
                    ("x-owa-version", "Microsoft Exchange")):
        if headers.get(h):
            add(name, headers[h], f"en-tête {h}")
    gen = GENERATOR_RE.search(text)
    if gen:
        m = re.match(r"^(.*?)[\s/]+v?(\d+(?:\.\d+)+\S*)", gen.group(1).strip())
        if m:
            add(m.group(1), m.group(2), "balise meta generator")
    m = GITEA_RE.search(text)
    if m:
        add(m.group(1), m.group(2), "pied de page")
    m = RCVERSION_RE.search(text)
    if m:
        n = int(m.group(1))
        add("Roundcube", f"{n // 10000}.{n // 100 % 100}.{n % 100}", "rcversion dans la page")
    res = _freepbx(body, home)
    if res:
        add(*res, "load_version dans la page")
    m = MALTRAIL_RE.search(text)
    if m:
        add(m.group(1), m.group(2), "pied de page")
    if version := _teamcity(fetch, root, headers, text, home):
        add("TeamCity", version, "page de connexion")
    if "_next/static/" in text:
        version = _nextjs(fetch, root, text)
        if version:
            add("Next.js", version, "scripts /_next/static")

    for path, read, needs in PROBES:
        if needs and not any(n in home for n in needs):
            continue
        try:
            st, _, b = fetch(root + path)
        except ConnectionError:
            continue
        if st != 200 or not b:
            continue
        res = read(b if read in (_mlflow, _freepbx) else _json(b), home)
        if res:
            add(res[0], res[1], f"GET {path}")
    seen, out = set(), []
    for f in found:
        k = lookup(f["name"])
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out


def from_webver(rows: list[dict]) -> list[WebApp]:
    out = []
    for r in rows:
        app = make(str(r.get("url", "")), str(r.get("name", "")), str(r.get("version", "")), "webver",
                   str(r.get("extra", "")))
        if app:
            out.append(app)
    return _dedupe(out)


# ── Commande « chocoscan webver » (lancée comme un job) ──────────────────────

def _fetcher(op, timeout: float = 10):
    import urllib.error

    from chocoscan.webtools import MAX_BODY

    def fetch(url: str):
        try:
            with op.open(url, timeout=timeout) as r:
                return r.status, dict(r.headers.items()), r.read(min(MAX_BODY, 512 * 1024))
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers.items()) if e.headers else {}, b""
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise ConnectionError(str(getattr(e, "reason", e)))
    return fetch


def allowed(url: str, state) -> bool:
    """Dans le scope du workspace (s'il en a un) et pas exclu."""
    if state is None:
        return True
    host = _split(url).hostname or ""
    scope, exclude = getattr(state, "scope", []) or [], getattr(state, "exclude", []) or []
    if not host:
        return False
    if not scope:
        return not (exclude and host_in_scope(host, exclude))
    return host_in_scope(host, scope, exclude)


def targets(state, limit: int = 50) -> list[str]:
    out = []
    for u in state.urls:
        if u.startswith(("http://", "https://")) and allowed(u, state):
            b = base_url(u)
            if b not in out:
                out.append(b)
    return out[:limit]


def cmd_webver(args) -> None:
    from chocoscan.webtools import load_workspace, opener, say
    _, state = load_workspace(args.dir)
    op = opener(args.header or "", insecure=args.insecure, state=state, delay=args.delay)
    fetch = _fetcher(op)
    urls = targets(state, args.max)
    if not urls:
        raise SystemExit("Aucune URL web dans le workspace : lance d'abord nmap (ou ajoute une URL).")
    say(f"{len(urls)} site(s) à interroger (délai {args.delay}s)")
    total = 0
    with open(args.out, "w", encoding="utf-8") as out:
        for i, url in enumerate(urls, 1):
            if i > 1 and args.delay:
                time.sleep(args.delay)
            try:
                rows = probe(fetch, url)
            except ConnectionError as e:
                say(f"[{i}/{len(urls)}] ✗ {url} : {e}")
                continue
            for r in rows:
                out.write(json.dumps(r, ensure_ascii=False) + "\n")
            total += len(rows)
            say(f"[{i}/{len(urls)}] {url} : " + (", ".join(f"{r['name']} {r['version']} ({r['evidence']})"
                                                         for r in rows) or "aucune version reconnue"))
    say(f"Terminé : {total} application(s) avec version. Les CVE du NVD sont recherchées ensuite.")


def add_parsers(sub) -> None:
    p = sub.add_parser("webver", help="Version des applis web du workspace (Langflow, LiteLLM, Grafana…) pour leurs CVE")
    p.add_argument("--dir", required=True, help="dossier du workspace")
    p.add_argument("-o", "--out", required=True)
    p.add_argument("-H", "--header", default="")
    p.add_argument("--delay", type=float, default=0.2)
    p.add_argument("--max", type=int, default=50)
    p.add_argument("-k", "--insecure", action="store_true")
    p.set_defaults(func=cmd_webver)

