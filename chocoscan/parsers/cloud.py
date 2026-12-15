"""
Parseurs de l'onglet Cloud :

- cloudrecon : chocoscan cloud-recon -> tenant Microsoft 365 / Entra ID du domaine
- cloudenum  : cloud_enum (-l {out}.json -f json) -> buckets / stockages trouvés
- cloudident : chocoscan cloud-whoami -> compte AWS / tenant Azure de la session
- prowler    : CSV de Prowler -> contrôles en échec (critique, haut, moyen) dans les résultats
"""

from __future__ import annotations

import json
from pathlib import Path

from chocoscan import cloud
from chocoscan.parsers import ParseResult
from chocoscan.workspace import Finding

KIND_LABEL = {"aws": "Bucket S3", "azure": "Stockage Azure", "gcp": "Bucket GCP"}


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(errors="replace", encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def parse_cloudrecon(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    info = _read_json(Path(f"{base}.json"))
    if info.get("domain"):
        res.cloud_tenants.append({k: info.get(k, "") for k in
                                  ("domain", "m365", "namespace", "brand", "auth_url", "tenant_id", "region", "cloud", "ts")})
        if info.get("namespace") == "Federated":
            res.findings.append(Finding(source="cloud", severity="info",
                                        title=f"{info['domain']} : authentification fédérée ({info.get('brand') or 'IdP tiers'})",
                                        url=str(info.get("auth_url", "")),
                                        detail="Les mots de passe sont vérifiés par l'IdP du client (souvent ADFS) : "
                                               "c'est lui qu'il faut regarder pour le spraying et la MFA."))
    return res


def parse_cloudenum(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    try:
        text = Path(f"{base}.json").read_text(errors="replace", encoding="utf-8")
    except OSError:
        text = ""
    for a in cloud.parse_cloud_enum(text):
        res.cloud_assets.append(a)
        if a["access"] == "public":
            res.findings.append(Finding(source="cloud", severity="high", url=a["url"],
                                        title=f"{KIND_LABEL.get(a['platform'], 'Stockage')} ouvert : {a['name']}",
                                        detail="Accessible sans authentification. Vérifie qu'il appartient bien au client "
                                               "(un nom proche peut appartenir à quelqu'un d'autre), puis liste son contenu."))
    return res


def parse_cloudident(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    ident = _read_json(Path(f"{base}.json"))
    if ident.get("provider") in ("aws", "azure"):
        res.cloud_identity = ident
    return res


def _prowler_csv(base: Path) -> Path | None:
    exact = Path(f"{base}.csv")
    if exact.exists():
        return exact
    found = sorted(base.parent.glob(f"{base.name}*.csv"))
    return found[0] if found else None


def parse_prowler(base: Path, console: str, state) -> ParseResult:
    res = ParseResult()
    f = _prowler_csv(base)
    if f is None:
        return res
    try:
        rows = cloud.parse_prowler_csv(f.read_text(errors="replace", encoding="utf-8"))
    except (OSError, ValueError):
        return res
    rank = {s: i for i, s in enumerate(cloud.SEVERITIES)}
    rows = [r for r in rows if r.get("SEVERITY", "").lower() in ("critical", "high", "medium")]
    rows.sort(key=lambda r: rank.get(r.get("SEVERITY", "").lower(), 9))
    for r in rows[: cloud.MAX_PROWLER]:
        resource = r.get("RESOURCE_UID") or r.get("RESOURCE_NAME") or r.get("RESOURCE_ARN") or ""
        where = " · ".join(x for x in (r.get("PROVIDER", ""), r.get("ACCOUNT_UID", ""), r.get("REGION", "")) if x)
        detail = "\n".join(x for x in (
            r.get("STATUS_EXTENDED", ""), f"Ressource : {resource}" if resource else "", where,
            f"Risque : {r['RISK']}" if r.get("RISK") else "",
            f"Correction : {r['REMEDIATION_RECOMMENDATION_TEXT']}" if r.get("REMEDIATION_RECOMMENDATION_TEXT") else "",
        ) if x)
        res.findings.append(Finding(source="prowler", severity=r.get("SEVERITY", "").lower(),
                                    title=(r.get("CHECK_TITLE") or r.get("CHECK_ID") or "Contrôle en échec")[:200],
                                    url=resource[:300], detail=detail[:2000], host=r.get("ACCOUNT_UID", "")[:64]))
    return res


PARSERS = {"cloudrecon": parse_cloudrecon, "cloudenum": parse_cloudenum,
           "cloudident": parse_cloudident, "prowler": parse_prowler}
