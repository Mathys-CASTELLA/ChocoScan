"""
Catalogue CISA KEV en local : relier une techno détectée aux CVE exploitées récemment.

Le NVD (nvd.py) ne donne une CVE que si la version exacte tombe dans une plage
vulnérable. Pour les produits Microsoft très courants (IIS, ASP.NET / .NET,
Exchange, SharePoint, RDP), la version visible ne suffit jamais : « IIS 10.0 »
couvre toutes les versions de Windows Server depuis 2016, et
X-AspNet-Version: 4.0.30319 ne donne pas le build de System.Web.dll. Résultat :
aucune CVE, même quand la box repose sur une RCE IIS ajoutée au KEV la semaine
d'avant (DarkTrust, CVE-2026-142748).

Ici, on garde une copie locale du catalogue KEV de la CISA, et pour chaque
techno reconnue (FAMILIES) on remonte les CVE ajoutées au catalogue ces
derniers mois, en « à vérifier » avec l'avertissement « vérifier le build ».

    - catalogue gardé 12 h dans ~/.chocoscan/cache/kev/kev.json ;
    - source : le flux JSON de la CISA, puis le miroir GitHub officiel (cisagov/kev-data) ;
    - hors ligne : on réutilise le cache, même vieux.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field, fields
from datetime import date, timedelta

from chocoscan import filecache
from chocoscan.workspace import Service, home_dir

SOURCES = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
CACHE_TTL = 12 * 3600
DEFAULT_DAYS = 92               # « les trois derniers mois »
USER_AGENT = "ChocoScan/2"
MS = r"^microsoft$"


@dataclass
class Family:
    """Une techno courante dont la version visible ne suffit pas à trouver ses CVE."""
    id: str
    label: str
    service: str                # motif sur le produit nmap (ou le nom d'une appli web)
    kev: str                    # motif sur « produit | nom de la vulnérabilité » du KEV
    vendor: str = MS            # motif sur l'éditeur du KEV
    service_name: str = ""      # motif sur le nom de service nmap (ms-wbt-server…)
    cpe: str = ""               # motif sur les CPE nmap


FAMILIES: list[Family] = [
    Family("iis", "IIS / ASP.NET",
           service=r"Microsoft[ -]IIS|\bIIS\b|^ASP\.NET",
           kev=r"Internet Information Services|\bIIS\b|HTTP\.sys|\.NET Framework|ASP\.NET|\.NET Core|^\.NET\b",
           cpe=r":microsoft:(iis|internet_information_services|asp\.net|\.net_framework)\b"),
    Family("exchange", "Exchange",
           service=r"Microsoft Exchange|Outlook Web (App|Access)|\bExchange\b",
           kev=r"Exchange Server|^Exchange$",
           cpe=r":microsoft:exchange_server\b"),
    Family("sharepoint", "SharePoint",
           service=r"SharePoint",
           kev=r"SharePoint",
           cpe=r":microsoft:sharepoint"),
    Family("rdp", "Bureau à distance (RDP)",
           service=r"Microsoft Terminal Serv|Remote Desktop",
           kev=r"Remote Desktop",
           service_name=r"^ms-wbt-server$",
           cpe=r":microsoft:(remote_desktop|terminal_services)"),
]


@dataclass
class KevEntry:
    cve: str
    vendor: str = ""
    product: str = ""
    name: str = ""
    added: str = ""             # AAAA-MM-JJ
    desc: str = ""
    action: str = ""
    due: str = ""
    ransomware: str = ""        # Known | Unknown
    cwes: list[str] = field(default_factory=list)
    notes: str = ""


class KevError(Exception):
    pass


# ── Familles ──────────────────────────────────────────────────────────────────

def families_for(svc: Service) -> list[Family]:
    """Familles de techno reconnues pour ce service (ou cette appli web), sans regarder la version."""
    text = f"{svc.product} {svc.extrainfo}".strip()
    cpes = " ".join(getattr(svc, "cpe", []) or []).lower()
    out = []
    for fam in FAMILIES:
        if ((text and re.search(fam.service, text, re.I))
                or (fam.service_name and re.search(fam.service_name, svc.name or "", re.I))
                or (fam.cpe and re.search(fam.cpe, cpes))):
            out.append(fam)
    return out


def entry_matches(fam: Family, e: KevEntry) -> bool:
    return bool(re.search(fam.vendor, e.vendor.strip(), re.I)
                and re.search(fam.kev, f"{e.product} | {e.name}", re.I))


def recent(entries: list[KevEntry], fam: Family, days: int = DEFAULT_DAYS,
           today: date | None = None) -> list[KevEntry]:
    """CVE du KEV de cette famille ajoutées ces `days` derniers jours, les plus récentes d'abord."""
    since = ((today or date.today()) - timedelta(days=days)).isoformat()
    rows = [e for e in entries if e.added >= since and entry_matches(fam, e)]
    return sorted(rows, key=lambda e: e.added, reverse=True)


def window_days() -> int:
    try:
        return max(1, int(os.environ.get("CHOCOSCAN_KEV_DAYS", DEFAULT_DAYS)))
    except ValueError:
        return DEFAULT_DAYS


# ── Catalogue local ───────────────────────────────────────────────────────────

def cache_file():
    return home_dir() / "cache" / "kev" / "kev.json"


def parse(data: dict) -> list[KevEntry]:
    out = []
    for v in data.get("vulnerabilities") or []:
        cve = str(v.get("cveID", "")).strip()
        if not re.match(r"^CVE-\d{4}-\d{4,7}$", cve):
            continue
        out.append(KevEntry(
            cve=cve, vendor=str(v.get("vendorProject", "")), product=str(v.get("product", "")),
            name=str(v.get("vulnerabilityName", "")), added=str(v.get("dateAdded", ""))[:10],
            desc=str(v.get("shortDescription", ""))[:2000], action=str(v.get("requiredAction", ""))[:500],
            due=str(v.get("dueDate", ""))[:10], ransomware=str(v.get("knownRansomwareCampaignUse", "")),
            cwes=[str(c) for c in (v.get("cwes") or []) if re.match(r"^CWE-\d+$", str(c))],
            notes=str(v.get("notes", ""))[:1000]))
    return out


def _http_get(url: str) -> dict:
    import http.client
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise KevError(f"{url.split('/')[2]} a répondu {e.code}") from e
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as e:
        raise KevError(f"{url.split('/')[2]} injoignable ({getattr(e, 'reason', e)})") from e
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise KevError("catalogue KEV illisible") from e


_memo: dict = {}
_memo_lock = __import__("threading").Lock()


def cached(max_age: float | None = None) -> list[KevEntry] | None:
    """Catalogue en cache, ou None. max_age=None : peu importe l'âge."""
    f = cache_file()
    try:
        st = f.stat()
        key = (str(f), st.st_mtime_ns, st.st_size)
    except OSError:
        return None
    with _memo_lock:
        if _memo.get("key") != key:                      # relu à chaque fin de job : on garde la dernière lecture
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
            if not isinstance(data, dict):
                return None
            names = {x.name for x in fields(KevEntry)}
            raw_entries = data.get("entries")
            if not isinstance(raw_entries, list):
                return None
            fetched = data.get("fetched")
            fetched_num = float(fetched) if isinstance(fetched, (int, float)) else 0.0
            _memo.update(key=key, fetched=fetched_num,
                         entries=[KevEntry(**{k: v for k, v in e.items() if k in names})
                                  for e in raw_entries if isinstance(e, dict) and e.get("cve")])
        if max_age is not None and time.time() - _memo["fetched"] > max_age:
            return None
        return list(_memo["entries"])


def catalog_info() -> dict:
    try:
        data = json.loads(cache_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    entries = data.get("entries")
    return {"version": data.get("version", ""), "fetched": data.get("fetched", 0),
            "count": len(entries) if isinstance(entries, list) else 0}


def fetch(force: bool = False) -> list[KevEntry]:
    """Le catalogue KEV, depuis le cache (12 h) ou la CISA (puis son miroir GitHub)."""
    if not force:
        hit = cached(CACHE_TTL)
        if hit is not None:
            return hit
    errors = []
    for url in SOURCES:
        try:
            data = _http_get(url)
        except KevError as e:
            errors.append(str(e))
            continue
        entries = parse(data)
        if not entries:
            errors.append("catalogue KEV vide")
            continue
        f = cache_file()
        f.parent.mkdir(parents=True, exist_ok=True)
        tmp = f.with_name(f.name + ".tmp")
        tmp.write_text(json.dumps({"fetched": time.time(), "version": str(data.get("catalogVersion", "")),
                                   "entries": [asdict(e) for e in entries]}), encoding="utf-8")
        filecache.swap(tmp, f)
        return entries
    raise KevError(" ; ".join(errors) or "catalogue KEV introuvable")
