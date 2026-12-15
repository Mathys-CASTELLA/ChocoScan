"""
Outils intégrés de l'onglet Cloud, lancés comme des jobs (jamais de shell) :

  chocoscan cloud-recon  --domain D -o OUT
      Le domaine est-il sur Microsoft 365 / Entra ID ? Authentification gérée ou fédérée
      (ADFS…), ID et région du tenant. Deux requêtes publiques à login.microsoftonline.com,
      sans compte, comme le ferait la page de connexion de Microsoft.

  chocoscan cloud-whoami --provider aws --profile P -o OUT
  chocoscan cloud-whoami --provider azure -o OUT
      Qui suis-je : compte AWS du profil (sts get-caller-identity) ou tenant de la session
      « az login ». ChocoScan s'en sert pour refuser les outils authentifiés hors scope.

  chocoscan cloud-pacu --profile P --session S --module M [--scan-only]
      Pacu sans interaction : crée la session au premier lancement, importe les clés du
      profil AWS et exécute un module IAM (énumération ou scan de privesc, jamais l'exploitation).
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from chocoscan.cloud import DOMAIN_RE, PACU_MODULES, PROFILE_RE, SESSION_RE

LOGIN = "https://login.microsoftonline.com"
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) ChocoScan"


def add_parsers(sub) -> None:
    p = sub.add_parser("cloud-recon", help="Le domaine est-il sur Microsoft 365 / Entra ID ? (ID du tenant, fédération)")
    p.add_argument("--domain", required=True)
    p.add_argument("-o", "--out", required=True)
    p.set_defaults(func=cmd_recon)

    p = sub.add_parser("cloud-whoami", help="Compte AWS d'un profil, ou tenant de la session az login")
    p.add_argument("--provider", choices=("aws", "azure"), required=True)
    p.add_argument("--profile", default="default")
    p.add_argument("-o", "--out", required=True)
    p.set_defaults(func=cmd_whoami)

    p = sub.add_parser("cloud-pacu", help="Pacu sans interaction : un module IAM sur un profil AWS")
    p.add_argument("--profile", required=True)
    p.add_argument("--session", required=True)
    p.add_argument("--module", choices=PACU_MODULES, required=True)
    p.add_argument("--scan-only", action="store_true")
    p.set_defaults(func=cmd_pacu)


# ── cloud-recon ───────────────────────────────────────────────────────────────

def _get_json(url: str, timeout: float = 15) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read(1_000_000).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:       # 400 = domaine inconnu de Microsoft, avec un JSON d'erreur
        try:
            return json.loads(e.read(1_000_000).decode("utf-8", "replace"))
        except ValueError:
            return {}


def tenant_info(domain: str, fetch=_get_json) -> dict:
    """Ce que Microsoft dit publiquement d'un domaine (getuserrealm + openid-configuration)."""
    info = {"domain": domain, "m365": False, "namespace": "", "brand": "", "auth_url": "",
            "tenant_id": "", "region": "", "cloud": ""}
    realm = fetch(f"{LOGIN}/getuserrealm.srf?" + urllib.parse.urlencode({"login": f"chocoscan@{domain}", "json": "1"}))
    ns = str(realm.get("NameSpaceType", ""))
    info["namespace"] = ns
    info["m365"] = ns in ("Managed", "Federated")
    info["brand"] = str(realm.get("FederationBrandName", ""))[:100]
    info["auth_url"] = str(realm.get("AuthURL", ""))[:300]
    info["cloud"] = str(realm.get("CloudInstanceName", ""))[:60]
    oid = fetch(f"{LOGIN}/{urllib.parse.quote(domain)}/.well-known/openid-configuration")
    issuer = str(oid.get("issuer", ""))
    # issuer : https://sts.windows.net/<tenant-id>/
    parts = [p for p in issuer.split("/") if p]
    if parts and len(parts[-1]) == 36 and parts[-1].count("-") == 4:
        info["tenant_id"] = parts[-1].lower()
        info["m365"] = True
    info["region"] = str(oid.get("tenant_region_scope", ""))[:10]
    return info


def cmd_recon(args) -> None:
    domain = args.domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        sys.exit("Domaine invalide")
    print(f"Microsoft 365 / Entra ID pour {domain} (requêtes publiques à {LOGIN})", flush=True)
    try:
        info = tenant_info(domain)
    except (OSError, ValueError) as e:
        sys.exit(f"Impossible de joindre {LOGIN} : {e}")
    info["ts"] = time.time()
    if not info["m365"]:
        print(f"[-] {domain} n'est pas connu de Microsoft 365 / Entra ID (NameSpaceType : {info['namespace'] or '?'})")
    else:
        print(f"[+] {domain} est sur Microsoft 365 / Entra ID")
        if info["tenant_id"]:
            print(f"[+] ID du tenant : {info['tenant_id']}" + (f" (région {info['region']})" if info["region"] else ""))
        if info["brand"]:
            print(f"    Nom affiché : {info['brand']}")
        if info["namespace"] == "Federated":
            print(f"[!] Authentification FÉDÉRÉE : les mots de passe sont vérifiés par {info['auth_url'] or 'un ADFS / IdP tiers'}")
            print("    Le spraying passe alors par l'IdP du client (ADFS), pas par Microsoft.")
        elif info["namespace"] == "Managed":
            print("[+] Authentification gérée par Entra ID (comptes cloud ou synchronisés)")
    Path(f"{args.out}.json").write_text(json.dumps(info, indent=2), encoding="utf-8")


# ── cloud-whoami ──────────────────────────────────────────────────────────────

def _run_json(argv: list[str]) -> dict:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=60, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        sys.exit(f"{argv[0]} n'est pas installé")
    except subprocess.TimeoutExpired:
        sys.exit(f"{argv[0]} ne répond pas")
    if p.returncode != 0:
        sys.exit((p.stderr or p.stdout).strip()[:2000] or f"{argv[0]} a échoué")
    try:
        return json.loads(p.stdout)
    except ValueError:
        sys.exit("Réponse illisible : " + p.stdout[:500])


def whoami(provider: str, profile: str = "default", run=_run_json) -> dict:
    if provider == "aws":
        r = run(["aws", "sts", "get-caller-identity", "--profile", profile, "--output", "json"])
        return {"provider": "aws", "profile": profile, "account": str(r.get("Account", "")),
                "arn": str(r.get("Arn", "")), "user_id": str(r.get("UserId", ""))}
    r = run(["az", "account", "show", "--output", "json"])
    user = r.get("user") or {}
    return {"provider": "azure", "tenant": str(r.get("tenantId", "")).lower(), "subscription": str(r.get("id", "")),
            "subscription_name": str(r.get("name", ""))[:100], "user": str(user.get("name", ""))[:200]}


def cmd_whoami(args) -> None:
    if args.provider == "aws" and not PROFILE_RE.match(args.profile):
        sys.exit("Profil AWS invalide")
    ident = whoami(args.provider, args.profile)
    ident["ts"] = time.time()
    if args.provider == "aws":
        print(f"[+] Profil « {ident['profile']} » : compte {ident['account']}")
        print(f"    {ident['arn']}")
        if ":root" in ident["arn"]:
            print("[!] Clés du compte ROOT : tout est permis, sois très prudent.")
    else:
        print(f"[+] Session az : tenant {ident['tenant']}")
        print(f"    utilisateur {ident['user'] or '?'}, abonnement {ident['subscription_name'] or ident['subscription']}")
    print("ChocoScan compare maintenant ce compte au scope cloud avant chaque outil authentifié.")
    Path(f"{args.out}.json").write_text(json.dumps(ident, indent=2), encoding="utf-8")


# ── cloud-pacu ────────────────────────────────────────────────────────────────

def pacu_session_exists(name: str, db: Path | None = None) -> bool:
    db = db or Path.home() / ".local/share/pacu/sqlite.db"
    if not db.exists():
        return False
    try:
        with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as con:
            return con.execute("SELECT 1 FROM pacu_session WHERE name = ?", (name,)).fetchone() is not None
    except sqlite3.Error:
        return False


def pacu_argv(pacu: str, profile: str, session: str, module: str, scan_only: bool, exists: bool) -> list[str]:
    argv = [pacu, "--session" if exists else "--new-session", session, "--import-keys", profile,
            "--module-name", module]
    if module == "iam__privesc_scan":
        scan_only = True                    # jamais d'exploitation automatique depuis ChocoScan
    if scan_only:
        argv.append("--module-args=--scan-only")
    return argv + ["--exec"]


def cmd_pacu(args) -> None:
    if not PROFILE_RE.match(args.profile) or not SESSION_RE.match(args.session):
        sys.exit("Profil ou session invalide")
    pacu = shutil.which("pacu")
    if not pacu:
        sys.exit("pacu n'est pas installé")
    argv = pacu_argv(pacu, args.profile, args.session, args.module, args.scan_only, pacu_session_exists(args.session))
    print("$ " + " ".join(argv), flush=True)
    try:
        sys.exit(subprocess.run(argv).returncode)
    except KeyboardInterrupt:
        pass
