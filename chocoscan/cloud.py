"""
Cloud : scope des comptes autorisés, garde-fous et lecture des sorties des outils cloud.

Le scope cloud est une liste d'entrées :
  - un ID de compte AWS (12 chiffres)
  - un ID de tenant Entra ID (GUID)
  - un domaine (contoso.com, contoso.onmicrosoft.com)
  - un mot-clé (contoso) : noms de buckets / stockages à chercher

Les outils sans identifiants (recon, buckets publics) ne visent qu'un mot-clé, un
domaine ou un bucket du scope. Les outils authentifiés ne partent que si « Qui suis-je »
a confirmé, il y a moins de 12 h, que le profil AWS ou la session az pointe vers un
compte / tenant du scope : on n'audite jamais le mauvais compte par erreur.
"""

from __future__ import annotations

import csv
import io
import json
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

ACCOUNT_RE = re.compile(r"^\d{12}$")
GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
KEYWORD_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,62}$")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9_.+=@-]{1,64}$")
SESSION_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
MAX_SCOPE = 50
MAX_ASSETS = 300
MAX_PROWLER = 300
IDENTITY_TTL = 12 * 3600

# Badge « accès » de chaque outil cloud (champ access de tools.yaml)
ACCESS = {
    "anon": "🌐 Sans identifiants",
    "aws": "🔑 Profil AWS",
    "azure": "🔑 Compte Entra ID",
    "azcli": "🔑 Session az login",
    "token": "🔑 Jeton ROADrecon",
}
ACCESS_HELP = {
    "anon": "Ne demande aucun compte : seulement des informations publiques. Disponible aussi en bug bounty.",
    "aws": "Utilise un profil AWS (aws configure --profile …). « Qui suis-je (AWS) » doit d'abord confirmer que son compte est dans le scope.",
    "azure": "Se connecte avec un compte Entra ID (utilisateur et mot de passe de l'onglet Identifiants). Le tenant doit être dans le scope.",
    "azcli": "Utilise ta session « az login ». « Qui suis-je (Azure) » doit d'abord confirmer que son tenant est dans le scope.",
    "token": "Réutilise le jeton obtenu par « ROADrecon : connexion » (fichier .roadtools_auth du workspace).",
}

PACU_MODULES = ("iam__enum_permissions", "iam__enum_users_roles_policies_groups",
                "iam__bruteforce_permissions", "iam__privesc_scan")
SEVERITIES = ("critical", "high", "medium", "low")


# ── Scope ─────────────────────────────────────────────────────────────────────

def kind_of(entry: str) -> str:
    e = entry.strip().lower()
    if ACCOUNT_RE.match(e):
        return "account"
    if GUID_RE.match(e):
        return "tenant"
    if DOMAIN_RE.match(e):
        return "domain"
    if KEYWORD_RE.match(e):
        return "keyword"
    return ""


def validate_scope_entry(value: str) -> str:
    v = value.strip().lower()
    if not kind_of(v):
        raise ValueError(f"Scope cloud : {value.strip()!r} n'est ni un ID de compte AWS (12 chiffres), ni un ID de tenant "
                         "(GUID), ni un domaine, ni un mot-clé (3 caractères au moins : lettres, chiffres, - _)")
    return v


def validate_scope(entries: list[str]) -> list[str]:
    out = []
    for e in entries:
        if e.strip():
            v = validate_scope_entry(e)
            if v not in out:
                out.append(v)
    if len(out) > MAX_SCOPE:
        raise ValueError(f"Scope cloud : {MAX_SCOPE} entrées au plus")
    return out


def keywords(state) -> set[str]:
    """Mots-clés du scope, plus le premier mot de chaque domaine (contoso.com -> contoso)."""
    out = set()
    for e in state.cloud_scope:
        k = kind_of(e)
        if k == "keyword":
            out.add(e)
        elif k == "domain":
            label = e.split(".")[0]
            if len(label) >= 3:
                out.add(label)
    return out


def domain_allowed(state, domain: str, workspace: bool = True) -> bool:
    """Domaine du scope cloud (ou un de ses sous-domaines) ; pour la recon publique, aussi le scope de la cible."""
    d = domain.strip().lower().rstrip(".")
    for e in state.cloud_scope:
        if kind_of(e) == "domain" and (d == e or d.endswith("." + e)):
            return True
    if not workspace:
        return False
    from chocoscan.workspace import host_in_scope
    try:
        return host_in_scope(d, state.scope, state.exclude)
    except ValueError:
        return False


def tenant_allowed(state, value: str) -> bool:
    """Tenant (GUID ou domaine) dans le scope, directement ou par un tenant trouvé par cloud-recon."""
    v = value.strip().lower()
    if not v:
        return False
    if v in state.cloud_scope or (DOMAIN_RE.match(v) and domain_allowed(state, v, workspace=False)):
        return True
    for t in state.cloud_tenants:
        names = {t.get("domain", ""), t.get("tenant_id", "")} - {""}
        if v in names and any(n in state.cloud_scope or (DOMAIN_RE.match(n) and domain_allowed(state, n, workspace=False))
                              for n in names):
            return True
    return False


def bucket_allowed(state, bucket: str) -> bool:
    b = bucket.strip().lower()
    return b in state.cloud_scope or any(k in b for k in keywords(state))


def account_allowed(state, account: str) -> bool:
    return account in state.cloud_scope


# ── Identité (« Qui suis-je ») ────────────────────────────────────────────────

def identity(state, provider: str, profile: str = "") -> dict:
    ident = state.cloud_identity.get(provider) or {}
    if provider == "aws":
        ident = ident.get(profile) or {}
    return ident


def identity_status(state, provider: str, profile: str = "", now: float | None = None) -> tuple[bool, str]:
    """(utilisable ?, raison) pour un outil authentifié."""
    now = now or time.time()
    ident = identity(state, provider, profile)
    who = f"le profil AWS « {profile} »" if provider == "aws" else "ta session az"
    tool = "Qui suis-je (AWS)" if provider == "aws" else "Qui suis-je (Azure)"
    if not ident:
        return False, f"Lance d'abord « {tool} » : ChocoScan vérifie que {who} pointe vers un compte du scope"
    if now - float(ident.get("ts", 0)) > IDENTITY_TTL:
        return False, f"Vérification de {who} trop ancienne (plus de 12 h) : relance « {tool} »"
    if provider == "aws" and not account_allowed(state, ident.get("account", "")):
        return False, (f"{who.capitalize()} pointe vers le compte {ident.get('account') or '?'}, qui n'est pas dans le scope cloud")
    if provider == "azure" and not tenant_allowed(state, ident.get("tenant", "")):
        return False, f"Ta session az pointe vers le tenant {ident.get('tenant') or '?'}, qui n'est pas dans le scope cloud"
    return True, ""


def identity_summary(state, ident: dict) -> str:
    """Résumé d'une vérification « Qui suis-je » pour la liste des jobs."""
    if not ident:
        return "identité non vérifiée"
    if ident.get("provider") == "aws":
        who, ok = f"compte {ident.get('account') or '?'}", account_allowed(state, ident.get("account", ""))
    else:
        who, ok = f"tenant {ident.get('tenant') or '?'}", tenant_allowed(state, ident.get("tenant", ""))
    return who + (" : dans le scope" if ok else " : HORS SCOPE, outils authentifiés bloqués")


# ── Garde-fous au lancement ──────────────────────────────────────────────────

def check_values(tool, values: dict, state, mode: str = "") -> None:
    """ValueError = valeur invalide (400), PermissionError = hors scope (403)."""
    tool_vars = set(tool.variables)
    access = getattr(tool, "access", "") or ""
    if mode == "bounty" and access and access != "anon":
        raise PermissionError("Bug bounty : seuls les outils cloud sans identifiants (🌐) sont disponibles")
    if not state.cloud_scope:
        raise PermissionError("Renseigne d'abord le scope cloud (comptes, tenants, domaines ou mots-clés autorisés)")

    def val(k):
        return str(values.get(k, "") or "").strip()

    if "aws_profile" in tool_vars and not PROFILE_RE.match(val("aws_profile")):
        raise ValueError("Profil AWS invalide (lettres, chiffres, _ . + = @ -)")
    if "pacu_session" in tool_vars and not SESSION_RE.match(val("pacu_session")):
        raise ValueError("Session Pacu invalide (lettres, chiffres, _ . -)")
    if "cloud_keyword" in tool_vars:
        k = val("cloud_keyword").lower()
        if not KEYWORD_RE.match(k):
            raise ValueError("Mot-clé invalide : 3 caractères au moins, lettres minuscules, chiffres, - _")
        if k not in keywords(state):
            raise PermissionError(f"Le mot-clé « {k} » n'est pas dans le scope cloud")
    if "cloud_domain" in tool_vars:
        d = val("cloud_domain").lower().rstrip(".")
        if not DOMAIN_RE.match(d):
            raise ValueError("Domaine invalide (ex : contoso.com)")
        if not domain_allowed(state, d):
            raise PermissionError(f"Le domaine {d} n'est pas dans le scope cloud")
    if "bucket" in tool_vars:
        b = val("bucket").lower()
        if not BUCKET_RE.match(b):
            raise ValueError("Nom de bucket invalide (minuscules, chiffres, . -)")
        if not bucket_allowed(state, b):
            raise PermissionError(f"Le bucket {b} ne correspond à aucun mot-clé du scope cloud")
    if "cloud_tenant" in tool_vars:
        t = val("cloud_tenant").lower()
        if not (GUID_RE.match(t) or DOMAIN_RE.match(t)):
            raise ValueError("Tenant invalide : ID (GUID) ou domaine (contoso.onmicrosoft.com)")
        if not tenant_allowed(state, t):
            raise PermissionError(f"Le tenant {t} n'est pas dans le scope cloud")
    if getattr(tool, "parser", None) == "cloudident":
        return                              # « Qui suis-je » : c'est lui qui fait la vérification
    if access == "aws":
        ok, why = identity_status(state, "aws", val("aws_profile"))
        if not ok:
            raise PermissionError(why)
    if access == "azcli":
        ok, why = identity_status(state, "azure")
        if not ok:
            raise PermissionError(why)


# ── Fusion dans le workspace ─────────────────────────────────────────────────

def bucket_name(url: str) -> str:
    """Nom du bucket / compte de stockage à partir de l'URL trouvée par cloud_enum."""
    host = (urlsplit(url if "://" in url else f"http://{url}").hostname or "").lower()
    for suffix in (".s3.amazonaws.com", ".blob.core.windows.net", ".file.core.windows.net",
                   ".queue.core.windows.net", ".table.core.windows.net"):
        if host.endswith(suffix):
            return host[: -len(suffix)]
    if host == "storage.googleapis.com":
        path = urlsplit(url).path.strip("/")
        return path.split("/")[0] if path else ""
    return host


def merge_assets(state, assets: list[dict]) -> int:
    known = {a["url"]: a for a in state.cloud_assets}
    added = 0
    for a in assets:
        if a["url"] in known:
            known[a["url"]].update(a)
        else:
            state.cloud_assets.append(a)
            known[a["url"]] = a
            added += 1
    # Les ouverts d'abord, puis les protégés
    order = {"public": 0, "protected": 1}
    state.cloud_assets.sort(key=lambda a: order.get(a.get("access"), 2))
    del state.cloud_assets[MAX_ASSETS:]
    return added


def merge_tenants(state, tenants: list[dict]) -> int:
    added = 0
    for t in tenants:
        old = next((x for x in state.cloud_tenants if x.get("domain") == t.get("domain")), None)
        if old is None:
            state.cloud_tenants.append(t)
            added += 1
        else:
            old.update({k: v for k, v in t.items() if v not in ("", None)})
    return added


def merge_identity(state, ident: dict) -> None:
    provider = ident.get("provider")
    if provider == "aws" and ident.get("profile"):
        state.cloud_identity.setdefault("aws", {})[ident["profile"]] = {
            k: ident.get(k, "") for k in ("account", "arn", "user_id", "ts")}
    elif provider == "azure":
        state.cloud_identity["azure"] = {k: ident.get(k, "") for k in ("tenant", "subscription", "subscription_name", "user", "ts")}


# ── Lecture des sorties ──────────────────────────────────────────────────────

def parse_cloud_enum(text: str) -> list[dict]:
    """Journal JSON de cloud_enum (-l fichier -f json) : une ligne par ressource trouvée."""
    out = []
    for line in text.splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if not isinstance(r, dict) or not r.get("target"):
            continue
        url = str(r["target"])[:300]
        out.append({"platform": str(r.get("platform", ""))[:10], "kind": str(r.get("msg", "")).rstrip(":")[:60],
                    "url": url, "access": str(r.get("access", ""))[:12], "name": bucket_name(url)})
    return out


def parse_prowler_csv(text: str) -> list[dict]:
    """CSV de Prowler v4/v5 (séparateur « ; ») : les contrôles en échec, non masqués."""
    sample = text[:4096]
    delim = ";" if sample.count(";") >= sample.count(",") else ","
    rows = []
    for r in csv.DictReader(io.StringIO(text), delimiter=delim):
        r = {str(k).strip().upper(): (v or "").strip() for k, v in r.items() if k}
        if r.get("STATUS", "").upper() != "FAIL" or r.get("MUTED", "").lower() == "true":
            continue
        rows.append(r)
    return rows


def latest(jobs_dir: Path, pattern: str) -> list[Path]:
    if not jobs_dir.exists():
        return []
    return sorted(jobs_dir.glob(pattern), key=lambda p: p.stat().st_mtime, reverse=True)
