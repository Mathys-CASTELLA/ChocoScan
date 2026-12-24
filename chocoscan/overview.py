"""
Vue d'ensemble : toutes les cibles de la session sur une seule carte.

Chaque cible est résumée (avancement, ports, résultats, identifiants, flags, rapports bug
bounty, jobs en cours, dernière activité), puis rangée par mode et par réseau : les box
HTB d'un même /24 ensemble, les cibles internes atteintes par pivot dans leur propre
réseau, les programmes de bug bounty par domaine.
"""

from __future__ import annotations

import ipaddress

from chocoscan.cves import CONFIRMED, PROBABLE

STAGES = ("nouvelle", "énumération", "accès", "root")      # du moins au plus avancé
HIGH = ("critical", "high")


def network_of(target: str, domain: str = "") -> str:
    """Groupe de la cible : son /24 (ou son CIDR) pour une IP, le domaine principal sinon."""
    try:
        net = ipaddress.ip_network(target, strict=False)
        if net.num_addresses == 1:
            return str(ipaddress.ip_network(f"{net.network_address}/{24 if net.version == 4 else 64}", strict=False))
        return str(net)
    except ValueError:
        pass
    name = (domain or target).lower().strip(".")
    labels = name.split(".")
    # « shop.example.co.uk » -> « example.co.uk » : un suffixe de deux lettres + co/com/org/gouv…
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in ("co", "com", "org", "gouv", "ac", "net", "gov"):
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _flags(st) -> dict:
    flags = [e for e in st.journal if e.kind == "flag"]
    text = lambda e: f"{e.text} {e.phase}".lower()
    return {"user": any("user" in text(e) for e in flags),
            "root": any("root" in text(e) or "admin" in text(e) or "system" in text(e) for e in flags),
            "total": len(flags)}


def stage(st, flags: dict) -> str:
    kinds = {e.kind for e in st.journal}
    if flags["root"] or "privesc" in kinds:
        return "root"
    if flags["user"] or "foothold" in kinds or any(c.valid for c in st.creds):
        return "accès"
    if st.services or st.subdomains or st.urls or st.findings:
        return "énumération"
    return "nouvelle"


def stage_of(st) -> str:
    return stage(st, _flags(st))


def last_activity(st, jobs: list[dict]) -> float:
    ts = [e.ts for e in st.journal] + [j.get("ended") or j.get("started") or 0 for j in jobs]
    return max(ts, default=0.0)


def summary(name: str, st, jobs: list[dict], dash: dict) -> dict:
    flags = _flags(st)
    high = [f for f in st.findings if f.severity in HIGH
            or (f.source == "cve" and f.confidence in (CONFIRMED, PROBABLE) and (f.kev or (f.score or 0) >= 7))]
    out = {
        "name": name, "target": st.target, "domain": st.domain, "mode": st.mode,
        "network": network_of(st.target, st.domain if st.mode == "bounty" else ""),
        "stage": stage(st, flags), "flags": flags,
        "phases": [{"id": p["id"], "label": p["label"], "status": p["status"]} for p in dash.get("phases", [])],
        "counts": {
            "hosts": dash["counts"]["hosts"], "ports": len(st.services), "findings": len(st.findings),
            "high": len(high), "creds": len(st.creds), "creds_valid": len([c for c in st.creds if c.valid]),
            "users": dash["counts"]["users"],
        },
        "running": len([j for j in jobs if j.get("status") == "running"]),
        "jobs": len(jobs),
        "last": last_activity(st, jobs),
        "ai": {"on": bool(st.ai_mode), "objective": st.ai_objective, "steps": len(st.ai_steps)},
        "next": (dash.get("actions") or [{}])[0].get("label", ""),
    }
    if st.mode == "bounty":
        b = dash.get("bounty") or {}
        subs = st.submissions
        out["bounty"] = {
            "subdomains": len(st.subdomains), "live": b.get("live", 0), "leads": b.get("leads", 0),
            "idor": b.get("idor", 0) + b.get("verified", 0),
            "sent": len([s for s in subs if s.get("status") != "brouillon"]),
            "paid": round(sum(float(s.get("bounty") or 0) for s in subs if s.get("status") == "payé"), 2),
            "pending": len([s for s in subs if s.get("status") in ("envoyé", "trié")]),
        }
    return out


def totals(items: list[dict]) -> dict:
    ok = [i for i in items if "error" not in i]
    return {
        "targets": len(ok),
        "by_mode": {m: len([i for i in ok if i["mode"] == m]) for m in ("ctf", "reel", "bounty")},
        "by_stage": {s: len([i for i in ok if i["stage"] == s]) for s in STAGES},
        "running": sum(i["running"] for i in ok),
        "user_flags": len([i for i in ok if i["flags"]["user"]]),
        "root_flags": len([i for i in ok if i["flags"]["root"]]),
        "high": sum(i["counts"]["high"] for i in ok),
        "sent": sum(i.get("bounty", {}).get("sent", 0) for i in ok),
        "pending": sum(i.get("bounty", {}).get("pending", 0) for i in ok),
        "paid": round(sum(i.get("bounty", {}).get("paid", 0) for i in ok), 2),
    }
