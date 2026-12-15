"""
Journal de bord : chaque étape d'une box, horodatée.

Les jobs y ajoutent automatiquement leur commande exacte et ce qu'ils ont trouvé
(ports, hashes, mots de passe cassés, CVE confirmées, descriptions suspectes).
Le reste vient de toi : lignes de console épinglées, notes, accès obtenu, flags.
"""

from __future__ import annotations

import time
import uuid

from chocoscan.cves import CONFIRMED
from chocoscan.workspace import SUSPICIOUS_DESC, Entry, State

MAX_ENTRIES = 3000
MANUAL_KINDS = {"note", "pin", "vuln", "foothold", "privesc", "flag"}
KINDS = {"start", "job", "port", "cred", "cracked", "user"} | MANUAL_KINDS
PHASES = ("osint", "recon", "enum", "ad", "exploits", "access", "pivot", "post", "wifi", "cloud")


def add_entry(state: State, kind: str, text: str, ts: float | None = None, **kw) -> Entry:
    if kind not in KINDS:
        raise ValueError(f"Type d'entrée inconnu : {kind}")
    entry = Entry(id=uuid.uuid4().hex[:8], ts=ts or time.time(), kind=kind, text=text[:500], **kw)
    state.journal.append(entry)
    del state.journal[:-MAX_ENTRIES]
    return entry


def snapshot(state: State) -> dict:
    return {
        "svc": {s.key for s in state.services},
        "creds": {c.id for c in state.creds},
        "users": {u.name.lower() for u in state.users},
        "vulns": {(f.cve, f.host, f.port) for f in state.findings
                  if f.source == "cve" and f.confidence == CONFIRMED},
        "nuclei": {(f.title, f.url) for f in state.findings if f.source == "nuclei"},
        "subs": len(state.subdomains),
    }


def changes(before: dict, state: State) -> list[tuple[str, str, str]]:
    """Ce qui est apparu depuis `before` : [(kind, texte, détail)]."""
    out = []
    svcs = [s for s in state.services if s.key not in before["svc"]]
    if svcs:
        label = lambda s: f"{s.port}/{s.protocol} {s.name}".strip() + (
            f" ({s.product} {s.version})".replace(" )", ")") if s.product else "")
        out.append(("port", f"{len(svcs)} port(s) ouvert(s) : " + ", ".join(f"{s.port}/{s.name or s.protocol}" for s in svcs[:12])
                    + ("…" if len(svcs) > 12 else ""), "\n".join(label(s) for s in svcs)))
    new_creds = [c for c in state.creds if c.id not in before["creds"]]
    cracked = [c for c in new_creds if c.source.startswith("cassé")]
    if cracked:
        out.append(("cracked", "Mot de passe cassé : " + ", ".join(c.user or "?" for c in cracked), ""))
    by_kind: dict[str, list[str]] = {}
    for c in new_creds:
        if c not in cracked:
            by_kind.setdefault(c.kind, []).append(c.user or "?")
    for kind, users in by_kind.items():
        what = "identifiant(s)" if kind == "mot de passe" else kind
        out.append(("cred", f"{len(users)} {what} récupéré(s) : " + ", ".join(users[:10])
                    + ("…" if len(users) > 10 else ""), ""))
    for u in state.users:
        if u.name.lower() not in before["users"] and u.desc and SUSPICIOUS_DESC.search(u.desc):
            out.append(("user", f"Description suspecte : {u.name}", u.desc))
    for f in state.findings:
        if (f.source == "cve" and f.confidence == CONFIRMED
                and (f.cve, f.host, f.port) not in before["vulns"]):
            out.append(("vuln", f"{f.cve} confirmée sur {f.host}:{f.port}", f.title))
        elif (f.source == "nuclei" and f.severity in ("critical", "high", "medium")
              and (f.title, f.url) not in before.get("nuclei", set())):
            out.append(("vuln", f"nuclei [{f.severity}] {f.title} sur {f.url}", f.detail))
    new_subs = len(state.subdomains) - before.get("subs", len(state.subdomains))
    if new_subs > 0:
        out.append(("note", f"{new_subs} sous-domaine(s) trouvé(s)", ", ".join(state.subdomains[:20])))
    return out


def record_job(state: State, job, phase: str, found: list[tuple[str, str, str]]) -> None:
    """Une entrée pour le job (commande exacte), puis ce qu'il a trouvé."""
    ts = job.ended or time.time()
    add_entry(state, "job", job.tool_name, ts=ts, detail=job.parsed, phase=phase,
              job=job.id, command=job.command, status=job.status)
    for kind, text, detail in found:
        add_entry(state, kind, text, ts=ts, detail=detail, phase=phase, job=job.id)


def phase_for_pin(state: State, phase: str, ts: float) -> str:
    """Une ligne épinglée depuis un shell après l'accès initial relève de la post-exploitation."""
    if phase == "access" and any(e.kind == "foothold" and e.ts <= ts for e in state.journal):
        return "post"
    return phase
