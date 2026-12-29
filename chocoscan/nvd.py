"""
Recherche des CVE en ligne, sur l'API du NVD (National Vulnerability Database).

Pas de base locale : pour chaque service détecté par nmap (et chaque application
web dont la version est connue : voir webapps.py), on interroge le NVD
avec le CPE du produit (cpe:2.3:a:apache:http_server), puis on compare nous-mêmes
la version exacte aux plages vulnérables de chaque CVE.

    - une requête par produit, gardée 24 h en cache (~/.chocoscan/cache/nvd/) ;
    - sans clé API, le NVD limite à 5 requêtes / 30 s : on attend entre deux ;
      avec NVD_API_KEY (gratuite), c'est 10 fois plus rapide ;
    - hors ligne : on réutilise le cache, sinon on le signale.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field, fields

from chocoscan import filecache, versions
from chocoscan.workspace import Service, home_dir

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL = 24 * 3600
CACHE_FORMAT = 2            # 2 : description complète, vecteur CVSS, CWE, références et leurs tags
MAX_DESC = 4000
MAX_REFS = 40
PAGE = 2000
USER_AGENT = "ChocoScan/2 (+https://github.com/Mathys-CASTELLA/ChocoScan)"

# nmap et le NVD ne nomment pas toujours l'éditeur de la même façon
ALIASES: dict[tuple[str, str], list[tuple[str, str]]] = {
    ("igor_sysoev", "nginx"): [("f5", "nginx"), ("nginx", "nginx")],
    ("nginx", "nginx"): [("f5", "nginx"), ("nginx", "nginx")],
    ("vsftpd", "vsftpd"): [("vsftpd_project", "vsftpd"), ("beasts", "vsftpd")],
    ("beasts", "vsftpd"): [("vsftpd_project", "vsftpd"), ("beasts", "vsftpd")],
    ("mysql", "mysql"): [("oracle", "mysql"), ("mysql", "mysql")],
    ("mortbay", "jetty"): [("eclipse", "jetty"), ("mortbay", "jetty")],
    ("sun", "mysql"): [("oracle", "mysql")],
    ("microsoft", "iis"): [("microsoft", "internet_information_services")],
    ("proftpd_project", "proftpd"): [("proftpd", "proftpd")],
    ("apache", "activemq"): [("apache", "activemq")],
    ("redislabs", "redis"): [("redis", "redis"), ("redislabs", "redis")],
    ("elasticsearch", "elasticsearch"): [("elastic", "elasticsearch")],
    ("elasticsearch", "kibana"): [("elastic", "kibana")],
    ("rejetto", "httpfileserver"): [("rejetto", "http_file_server")],
    ("massimo_melina", "httpfileserver"): [("rejetto", "http_file_server")],
    ("matt_johnston", "dropbear_ssh_server"): [("dropbear_ssh_project", "dropbear_ssh"),
                                               ("matt_johnston", "dropbear_ssh_server")],
    ("apple", "cups"): [("openprinting", "cups"), ("apple", "cups")],
}

# Produits nmap sans CPE dans la sortie (anciens workspaces, signatures incomplètes), ou dont le CPE
# est celui d'autre chose (« Werkzeug httpd » ne donne que celui de Python)
FALLBACK: list[tuple[str, str, str]] = [
    (r"^Apache httpd$", "apache", "http_server"),
    (r"^Apache Tomcat", "apache", "tomcat"),
    (r"^OpenSSH$", "openbsd", "openssh"),
    (r"^nginx$", "f5", "nginx"),
    (r"^vsftpd$", "vsftpd_project", "vsftpd"),
    (r"^ProFTPD$", "proftpd", "proftpd"),
    (r"^Samba smbd", "samba", "samba"),
    (r"^Microsoft IIS httpd$", "microsoft", "internet_information_services"),
    (r"^MySQL$", "oracle", "mysql"),
    (r"^MariaDB", "mariadb", "mariadb"),
    (r"^PostgreSQL", "postgresql", "postgresql"),
    (r"^Exim smtpd$", "exim", "exim"),
    (r"^Postfix smtpd$", "postfix", "postfix"),
    (r"^Dovecot", "dovecot", "dovecot"),
    (r"^lighttpd$", "lighttpd", "lighttpd"),
    (r"^Jetty", "eclipse", "jetty"),
    (r"^MiniServ$", "webmin", "webmin"),
    (r"^OpenSMTPD$", "openbsd", "opensmtpd"),
    (r"^ISC BIND", "isc", "bind"),
    (r"^Redis", "redis", "redis"),
    (r"^Elasticsearch", "elastic", "elasticsearch"),
    (r"^HttpFileServer", "rejetto", "http_file_server"),
    (r"^nostromo", "nazgul", "nostromo_nhttpd"),
    (r"^UnrealIRCd$", "unrealircd", "unrealircd"),
    (r"^Werkzeug\b", "palletsprojects", "werkzeug"),
    (r"^CouchDB\b", "apache", "couchdb"),
    (r"^JAMES (?!3)", "apache", "james_server"),
]
# Application annoncée dans les détails, derrière un serveur web générique (« Indy httpd », PRTG)
BEHIND: list[tuple[str, str, str]] = [
    (r"\bPRTG\b", "paessler", "prtg_network_monitor"),
]


@dataclass
class NvdCve:
    id: str
    desc: str = ""
    score: float | None = None
    severity: str = ""
    vector: str = ""            # NETWORK | ADJACENT_NETWORK | LOCAL | PHYSICAL
    kev: str = ""               # date d'ajout au catalogue CISA KEV (exploitée dans la nature)
    exploits: list[str] = field(default_factory=list)   # références marquées « Exploit »
    matches: list[dict] = field(default_factory=list)   # critères vulnérables pour ce produit
    cvss_vector: str = ""       # CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    cvss_version: str = ""      # 3.1 | 3.0 | 4.0 | 2.0
    cwes: list[str] = field(default_factory=list)       # CWE-94, CWE-306…
    refs: list[dict] = field(default_factory=list)      # {"url", "tags": [Exploit, Patch, Vendor Advisory…]}
    published: str = ""         # date de publication (AAAA-MM-JJ)


class NvdError(Exception):
    pass


# ── Produits à chercher ───────────────────────────────────────────────────────

def _cpe_parts(cpe: str) -> tuple[str, str, str, str] | None:
    """'cpe:/a:apache:http_server:2.4.49' ou 'cpe:2.3:a:apache:…' -> ('a', vendor, product, version ou '')."""
    m = re.match(r"^cpe:(?:/|2\.3:)([aoh]):([^:]+):([^:]+)(?::([^:]*))?", cpe.strip().lower())
    return (m.group(1), m.group(2), m.group(3), (m.group(4) or "").strip("*-")) if m else None


def _same_software(svc: Service, vendor: str, product: str) -> bool:
    """Un CPE sans version : parle-t-il du logiciel dont nmap donne la version ? (« Liferay Portal » et tomcat : non)"""
    name = re.sub(r"[^a-z0-9]", "", svc.product.lower())
    return any(len(w) > 2 and w in name for w in re.split(r"[^a-z0-9]+", f"{vendor} {product}"))


def sought(svc: Service) -> list[tuple[str, str, str]]:
    """
    [(vendor, product, version)] : ce qu'on demande au NVD pour ce service (applications seulement),
    et la version à comparer ("" si nmap ne la connaît pas).

    Un service peut annoncer plusieurs logiciels, chacun avec sa version dans son CPE : « Werkzeug httpd
    2.0.2 (Python 3.8.10) ». Comparer Python à 2.0.2 affichait les failles de Python 2.
    """
    main, raw = versions.version(svc), svc.version.strip().lower()
    if versions.is_mariadb(svc):                    # nmap l'appelle « MySQL »
        return [("mariadb", "mariadb", main)]
    out: list[tuple[str, str, str]] = []

    def add(vendor: str, product: str, version: str) -> None:
        out.extend((v, p, version) for v, p in ALIASES.get((vendor, product), [(vendor, product)]))

    own = False                                     # un CPE pour le logiciel même du service ?
    for cpe in getattr(svc, "cpe", []) or []:
        parts = _cpe_parts(cpe)
        if not parts or parts[0] != "a":
            continue
        _, vendor, product, ver = parts
        if versions.clean(ver) and not raw.startswith(ver):
            add(vendor, product, versions.clean(ver))
        elif ver or not raw or not svc.port or _same_software(svc, vendor, product):
            add(vendor, product, main)
            own = True
    if not own and svc.product:
        for pat, vendor, product in FALLBACK:
            if re.search(pat, svc.product, re.I):
                add(vendor, product, main)
                break
    for pat, vendor, product in BEHIND:
        if re.search(pat, svc.extrainfo, re.I):
            add(vendor, product, main)
    return list(dict.fromkeys(out))


def products_for(svc: Service) -> list[tuple[str, str]]:
    """[(vendor, product)] NVD à interroger pour ce service."""
    return list(dict.fromkeys((v, p) for v, p, _ in sought(svc)))


# ── Lecture de la réponse du NVD ──────────────────────────────────────────────

def _cvss(cve: dict) -> tuple[float | None, str, str, str, str]:
    """(score, sévérité, vecteur d'attaque, chaîne CVSS complète, version CVSS)."""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        items = metrics.get(key) or []
        item = next((m for m in items if m.get("type") == "Primary"), items[0] if items else None)
        if item:
            d = item.get("cvssData", {})
            return (d.get("baseScore"), d.get("baseSeverity", ""), d.get("attackVector", ""),
                    d.get("vectorString", ""), str(d.get("version", "")))
    items = metrics.get("cvssMetricV2") or []
    if items:
        d = items[0].get("cvssData", {})
        return (d.get("baseScore"), items[0].get("baseSeverity", ""), d.get("accessVector", ""),
                d.get("vectorString", ""), str(d.get("version", "2.0")))
    return None, "", "", "", ""


def _cwes(cve: dict) -> list[str]:
    """CWE de la CVE (Primary d'abord), sans les « NVD-CWE-Other / noinfo »."""
    out: list[str] = []
    weak = sorted(cve.get("weaknesses") or [], key=lambda w: w.get("type") != "Primary")
    for w in weak:
        for d in w.get("description") or []:
            v = str(d.get("value", ""))
            if re.match(r"^CWE-\d+$", v):
                out.append(v)
    return list(dict.fromkeys(out))


def _refs(cve: dict) -> list[dict]:
    """Liens de référence (avis, correctifs, exploits) avec leurs tags, exploits en premier."""
    seen, out = set(), []
    for r in cve.get("references") or []:
        url = str(r.get("url", ""))
        if not url.startswith(("http://", "https://")) or url in seen:
            continue
        seen.add(url)
        out.append({"url": url, "tags": [str(t) for t in (r.get("tags") or [])]})
    rank = lambda r: (0 if "Exploit" in r["tags"] else 1 if "Patch" in r["tags"] else   # noqa: E731
                      2 if any("Advisory" in t for t in r["tags"]) else 3)
    return sorted(out, key=rank)[:MAX_REFS]


def parse_cve(item: dict, vendor: str, product: str) -> NvdCve:
    cve = item.get("cve", item)
    desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score, severity, vector, cvss_vector, cvss_version = _cvss(cve)
    exploits = [r["url"] for r in cve.get("references", [])
                if "Exploit" in (r.get("tags") or []) and r.get("url", "").startswith(("http://", "https://"))]
    matches = []
    prefix = f"cpe:2.3:a:{vendor}:{product}:"
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch", []):
                crit = m.get("criteria", "").lower()
                if not m.get("vulnerable") or not crit.startswith(prefix):
                    continue
                fields = crit.split(":")
                matches.append({
                    "version": fields[5] if len(fields) > 5 else "*",
                    "update": fields[6] if len(fields) > 6 else "*",
                    **{k: m[k] for k in ("versionStartIncluding", "versionStartExcluding",
                                         "versionEndIncluding", "versionEndExcluding") if m.get(k)},
                })
    return NvdCve(id=cve.get("id", ""), desc=desc.strip()[:MAX_DESC], score=score, severity=severity,
                  vector=vector, kev=cve.get("cisaExploitAdd", ""), exploits=list(dict.fromkeys(exploits))[:8],
                  matches=matches, cvss_vector=cvss_vector, cvss_version=cvss_version, cwes=_cwes(cve),
                  refs=_refs(cve), published=str(cve.get("published", ""))[:10])


# ── Accès réseau + cache ──────────────────────────────────────────────────────

_lock = threading.Lock()
_last_call = [0.0]


def _api_key() -> str:
    return os.environ.get("NVD_API_KEY", "").strip()


def _http_get(params: dict) -> dict:
    """Une requête au NVD, en respectant la limite de débit."""
    # Les drapeaux sans valeur (noRejected) s'écrivent sans « = »
    query = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
    flags = [k for k, v in params.items() if v is None]
    url = f"{API}?{query}" + "".join(f"&{k}" for k in flags)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if _api_key():
        headers["apiKey"] = _api_key()
    delay = 0.7 if _api_key() else 6.5
    for attempt in range(3):
        with _lock:
            wait = _last_call[0] + delay - time.time()
            if wait > 0:
                time.sleep(wait)
            _last_call[0] = time.time()
        try:
            import http.client
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=40) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 503) and attempt < 2:      # limite de débit : on patiente
                time.sleep(10 * (attempt + 1))
                continue
            raise NvdError(f"le NVD a répondu {e.code}") from e
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as e:
            raise NvdError(f"NVD injoignable ({getattr(e, 'reason', e)})") from e
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise NvdError("réponse du NVD illisible") from e
    raise NvdError("le NVD limite les requêtes : réessaie dans une minute")


def cache_file(vendor: str, product: str):
    safe = re.sub(r"[^a-z0-9_.-]", "_", f"{vendor}__{product}")
    return home_dir() / "cache" / "nvd" / f"{safe}.json"


def _atomic_write(path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload), encoding="utf-8")
    filecache.swap(tmp, path)


def cached(vendor: str, product: str, max_age: float | None = None) -> list[NvdCve] | None:
    """CVE en cache pour ce produit, ou None. max_age=None : peu importe l'âge."""
    f = cache_file(vendor, product)
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    fetched = data.get("fetched")
    fetched_num = float(fetched) if isinstance(fetched, (int, float)) else 0.0
    if max_age is not None and (time.time() - fetched_num > max_age
                                or (data.get("format") or 1) < CACHE_FORMAT):
        return None                 # trop vieux, ou ancien format sans les détails : on recharge
    names = {x.name for x in fields(NvdCve)}
    raw_cves = data.get("cves")
    if not isinstance(raw_cves, list):
        return None
    return [NvdCve(**{k: v for k, v in c.items() if k in names})
            for c in raw_cves if isinstance(c, dict) and c.get("id")]


def fetch(vendor: str, product: str, force: bool = False) -> list[NvdCve]:
    """Toutes les CVE du produit (toutes versions), depuis le cache ou le NVD."""
    if not force:
        hit = cached(vendor, product, CACHE_TTL)
        if hit is not None:
            return hit
    out, start = [], 0
    while True:
        data = _http_get({"virtualMatchString": f"cpe:2.3:a:{vendor}:{product}",
                          "noRejected": None, "resultsPerPage": PAGE, "startIndex": start})
        items = data.get("vulnerabilities", [])
        out += [parse_cve(i, vendor, product) for i in items]
        start += len(items)
        if not items or start >= int(data.get("totalResults", 0)):
            break
    _atomic_write(cache_file(vendor, product),
                  {"format": CACHE_FORMAT, "fetched": time.time(), "vendor": vendor, "product": product,
                   "cves": [asdict(c) for c in out]})
    return out


# ── Une CVE précise (détails d'une CVE du catalogue KEV) ─────────────────────

def cve_cache_file(cve_id: str):
    return home_dir() / "cache" / "nvd" / "cve" / f"{re.sub(r'[^A-Z0-9-]', '_', cve_id.upper())}.json"


def cached_cve(cve_id: str, max_age: float | None = None) -> NvdCve | None:
    try:
        data = json.loads(cve_cache_file(cve_id).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    fetched = data.get("fetched")
    fetched_num = float(fetched) if isinstance(fetched, (int, float)) else 0.0
    if max_age is not None and time.time() - fetched_num > max_age:
        return None
    names = {x.name for x in fields(NvdCve)}
    c = data.get("cve")
    return NvdCve(**{k: v for k, v in c.items() if k in names}) if isinstance(c, dict) and c.get("id") else None


def fetch_cve(cve_id: str, force: bool = False) -> NvdCve | None:
    """Score CVSS, description et références d'une CVE (cache 24 h). None si le NVD ne la connaît pas encore."""
    if not force:
        hit = cached_cve(cve_id, CACHE_TTL)
        if hit is not None:
            return hit
    data = _http_get({"cveId": cve_id})
    items = data.get("vulnerabilities") or []
    if not items:
        return None
    out = parse_cve(items[0], "", "")
    _atomic_write(cve_cache_file(cve_id), {"fetched": time.time(), "cve": asdict(out)})
    return out
