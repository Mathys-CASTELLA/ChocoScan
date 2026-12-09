"""
CVE « peu mais fiables ».

Chaque service détecté par nmap est comparé à cves.yaml (+ tes ajouts dans
~/.chocoscan/cves.d/*.yaml). Trois niveaux de confiance :

    confirmé     la commande de vérification a trouvé la preuve
    probable     version exacte dans la plage, pas de signe de backport
    à vérifier   version partielle, backport possible (Ubuntu, Debian…),
                 ou vulnérabilité qui dépend de la configuration ("*")
    écarté       la vérification n'a pas trouvé la preuve (masqué par défaut)

Pas de version détectée = pas de CVE. C'est la principale source de faux
positifs de la v1.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from chocoscan.workspace import Finding, Service, home_dir

CVES_FILE = Path(__file__).with_name("cves.yaml")
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
VERSION_RE = re.compile(r"^\d+(?:\.\d+)+[a-z]*\d*", re.I)   # 2.4.49, 8.9p1, 3.2.8.1
DISTRO_RE = re.compile(r"\b(ubuntu|debian|deb\d+u\d+|el\d|centos|red ?hat|rhel|fedora|suse|"
                       r"amzn|alpine|raspbian|\d+ubuntu\d)", re.I)
OPS = ("==", ">=", "<=", ">", "<")

CONFIRMED, PROBABLE, VERIFY, DISMISSED = "confirmé", "probable", "à vérifier", "écarté"


def nvd_url(cve_id: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}"


# ── Comparaison de versions ───────────────────────────────────────────────────

def vkey(version: str) -> tuple:
    """'8.9p1' -> (8, 9, 'p', 1) ; '2.4.49' -> (2, 4, 49)."""
    parts = re.findall(r"\d+|[a-z]+", version.lower())
    return tuple(int(p) if p.isdigit() else p for p in parts)


def _cmp(a: tuple, b: tuple) -> int:
    for x, y in zip(a, b):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        # chiffre contre lettre : 1.0 < 1.0p1, et 1.0rc1 < 1.0.1
        if isinstance(x, str) and isinstance(y, str):
            return -1 if x < y else 1
        return 1 if isinstance(x, int) else -1
    return (len(a) > len(b)) - (len(a) < len(b))


def in_range(version: str, spec: str) -> bool:
    """spec : '>=2.4.49,<=2.4.50' (ET entre les conditions)."""
    v = vkey(version)
    for cond in spec.split(","):
        cond = cond.strip()
        op = next(o for o in OPS if cond.startswith(o))
        c = _cmp(v, vkey(cond[len(op):].strip()))
        ok = {"==": c == 0, ">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0}[op]
        if not ok:
            return False
    return True


def precision(spec: str) -> int:
    """Nombre de composants numériques le plus fin utilisé dans la plage."""
    return max(len(re.findall(r"\d+", c)) for c in spec.split(","))


# ── Base ──────────────────────────────────────────────────────────────────────

@dataclass
class Check:
    cmd: str
    confirm: str
    needs: str = ""


@dataclass
class Vuln:
    id: str
    title: str
    product: str
    versions: list[str]
    exploit: str = ""
    backport: bool = True
    ports: list[int] = field(default_factory=list)
    check: Check | None = None

    def __post_init__(self):
        self._product_re = re.compile(self.product, re.I)


def validate_vuln(raw: dict) -> Vuln:
    allowed = {"id", "title", "product", "versions", "exploit", "backport", "ports", "check"}
    if not isinstance(raw, dict) or set(raw) - allowed:
        raise ValueError(f"Entrée invalide : {raw!r:.80}")
    if not CVE_ID_RE.match(str(raw.get("id", ""))):
        raise ValueError(f"id invalide : {raw.get('id')}")
    for key in ("title", "product", "versions"):
        if not raw.get(key):
            raise ValueError(f"{raw['id']} : champ {key} manquant")
    re.compile(raw["product"])
    for spec in raw["versions"]:
        if spec != "*":
            for cond in str(spec).split(","):
                cond = cond.strip()
                if not cond.startswith(OPS) or not re.search(r"\d", cond):
                    raise ValueError(f"{raw['id']} : plage invalide « {spec} »")
    check = None
    if raw.get("check"):
        c = raw["check"]
        if not c.get("cmd") or not c.get("confirm"):
            raise ValueError(f"{raw['id']} : check doit avoir cmd et confirm")
        re.compile(c["confirm"])
        check = Check(cmd=c["cmd"], confirm=c["confirm"], needs=c.get("needs", ""))
    return Vuln(id=raw["id"], title=raw["title"], product=raw["product"],
                versions=[str(v) for v in raw["versions"]], exploit=raw.get("exploit", ""),
                backport=bool(raw.get("backport", True)),
                ports=[int(p) for p in raw.get("ports", [])], check=check)


def load_vulns(path: Path = CVES_FILE) -> dict[str, Vuln]:
    vulns: dict[str, Vuln] = {}
    files = [path, *sorted((home_dir() / "cves.d").glob("*.yaml"))]
    for f in files:
        if not f.exists():
            continue
        for raw in yaml.safe_load(f.read_text(encoding="utf-8")) or []:
            try:
                v = validate_vuln(raw)
            except (ValueError, re.error) as e:
                if f == path:
                    raise
                print(f"[chocoscan] {f.name} : {e}")
                continue
            vulns[v.id] = v
    return vulns


# ── Correspondance ────────────────────────────────────────────────────────────

def match_service(svc: Service, vulns: dict[str, Vuln]) -> list[tuple[Vuln, str, str]]:
    """Renvoie [(vuln, confiance, raison)] pour un service."""
    out = []
    full = f"{svc.product} {svc.version} {getattr(svc, 'extrainfo', '')}"
    m = VERSION_RE.match(svc.version.strip())
    version = m.group(0) if m else ""
    distro = DISTRO_RE.search(full)

    for v in vulns.values():
        if not svc.product or not v._product_re.search(svc.product):
            continue
        if v.ports and svc.port not in v.ports:
            continue
        if v.versions == ["*"]:
            out.append((v, VERIFY, "dépend de la configuration ou de l'OS : à confirmer"))
            continue
        if not version:
            continue                                    # pas de version = pas de CVE
        spec = next((s for s in v.versions if s != "*" and in_range(version, s)), None)
        if spec is None:
            continue
        if len(re.findall(r"\d+", version)) < precision(spec):
            out.append((v, VERIFY, f"version partielle ({version}) pour la plage {spec}"))
        elif v.backport and distro:
            out.append((v, VERIFY, f"{version} est dans la plage {spec}, mais paquet "
                                   f"{distro.group(0)} : correctif peut-être rétroporté"))
        else:
            out.append((v, PROBABLE, f"{version} est dans la plage {spec}"))
    return out


def finding_for(svc: Service, vuln: Vuln, confidence: str, reason: str) -> Finding:
    return Finding(
        source="cve", title=f"{vuln.id} — {vuln.title}", url=nvd_url(vuln.id),
        detail=f"{svc.host}:{svc.port} {svc.product} {svc.version}".strip()
               + f" · {reason}" + (f" · {vuln.exploit}" if vuln.exploit else ""),
        cve=vuln.id, confidence=confidence, host=svc.host, port=svc.port,
        checkable=vuln.check is not None,
    )


def refresh(state, vulns: dict[str, Vuln] | None = None) -> int:
    """
    Recalcule les CVE du workspace après chaque scan. Garde les verdicts des
    vérifications déjà faites (confirmé / écarté). Renvoie le nombre de CVE.
    """
    vulns = vulns if vulns is not None else load_vulns()
    old = {(f.cve, f.host, f.port): f for f in state.findings if f.source == "cve"}
    fresh = []
    for svc in state.services:
        for vuln, conf, reason in match_service(svc, vulns):
            key = (vuln.id, svc.host, svc.port)
            prev = old.get(key)
            if prev and prev.confidence in (CONFIRMED, DISMISSED):
                fresh.append(prev)
            else:
                fresh.append(finding_for(svc, vuln, conf, reason))
    state.findings = [f for f in state.findings if f.source != "cve"] + fresh
    return len(fresh)


def apply_verdict(state, cve_id: str, host: str, port: int, vulnerable: bool) -> None:
    for f in state.findings:
        if f.source == "cve" and f.cve == cve_id and f.host == host and f.port == port:
            f.confidence = CONFIRMED if vulnerable else DISMISSED
            note = "vérifié : preuve trouvée" if vulnerable else "vérifié : preuve non trouvée"
            f.detail = re.sub(r" · vérifié : [^·]*$", "", f.detail) + f" · {note}"
