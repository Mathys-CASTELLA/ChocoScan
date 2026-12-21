"""
Gestion des tickets Kerberos (.ccache) par workspace (`kerberos/`).

Quand un ticket `.ccache` est activé (obtenu via `impacket-getTGT`, `certipy auth`
ou importé manuellement), ChocoScan injecte automatiquement `KRB5CCNAME=<chemin>`
dans l'environnement des jobs lancés sur ce workspace.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

MAX_CCACHE = 5 * 1024 * 1024       # 5 Mo max pour un fichier .ccache


def krb_dir(ws) -> Path:
    d = ws.dir / "kerberos"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _meta_path(ws) -> Path:
    return ws.dir / "kerberos.json"


def safe_ccache_name(name: str) -> str:
    raw = re.split(r"[\\/]", str(name or "").strip())[-1].strip()
    clean = re.sub(r"[^A-Za-z0-9._@-]", "_", raw).lstrip(".")[:120]
    if not clean:
        raise ValueError("Nom de ticket invalide")
    if not clean.lower().endswith(".ccache"):
        clean += ".ccache"
    return clean


def load_meta(ws) -> dict:
    try:
        data = json.loads(_meta_path(ws).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    return {"active": str(data.get("active") or "")}


def save_meta(ws, meta: dict) -> dict:
    ws.dir.mkdir(parents=True, exist_ok=True)
    p = _meta_path(ws)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps({"active": str(meta.get("active") or "")}, indent=2), encoding="utf-8")
    tmp.replace(p)
    return {"active": str(meta.get("active") or "")}


def sync_from_jobs(ws) -> list[str]:
    """Repère les .ccache créés dans jobs/ (impacket-getTGT, certipy auth…) et les copie dans kerberos/."""
    copied: list[str] = []
    if not ws.jobs_dir.is_dir():
        return copied
    dest_dir = krb_dir(ws)
    for src in ws.jobs_dir.glob("*.ccache"):
        if not src.is_file() or src.stat().st_size == 0 or src.stat().st_size > MAX_CCACHE:
            continue
        dest = dest_dir / safe_ccache_name(src.name)
        if not dest.exists() or src.stat().st_mtime > dest.stat().st_mtime:
            tmp = dest.with_name(dest.name + ".tmp")
            tmp.write_bytes(src.read_bytes())
            tmp.replace(dest)
            dest.chmod(0o600)
            copied.append(dest.name)
    return copied


def save_ticket(ws, filename: str, data: bytes) -> Path:
    if not data:
        raise ValueError("Ticket vide")
    if len(data) > MAX_CCACHE:
        raise ValueError("Ticket trop lourd (5 Mo max)")
    name = safe_ccache_name(filename)
    dest = krb_dir(ws) / name
    tmp = dest.with_name(dest.name + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(dest)
    dest.chmod(0o600)
    return dest


def ticket_path(ws, filename: str) -> Path | None:
    d = (ws.dir / "kerberos").resolve()
    if not d.is_dir():
        return None
    f = (d / str(filename or "")).resolve()
    if not f.is_relative_to(d) or not f.is_file():
        return None
    return f


def active_path(ws) -> str:
    """Chemin absolu du ticket .ccache actif pour `KRB5CCNAME`, ou chaîne vide."""
    name = load_meta(ws)["active"]
    if not name:
        return ""
    p = ticket_path(ws, name)
    return str(p) if p is not None else ""


def set_active(ws, filename: str) -> dict:
    sync_from_jobs(ws)
    name = str(filename or "").strip()
    if name:
        p = ticket_path(ws, name)
        if p is None:
            raise ValueError("Ticket Kerberos introuvable")
        save_meta(ws, {"active": p.name})
    else:
        save_meta(ws, {"active": ""})
    return view(ws)


def delete_ticket(ws, filename: str) -> dict:
    p = ticket_path(ws, filename)
    if p is None:
        raise ValueError("Ticket Kerberos introuvable")
    p.unlink()
    meta = load_meta(ws)
    if meta["active"] == p.name:
        save_meta(ws, {"active": ""})
    return view(ws)


def view(ws) -> dict:
    """Vue complète pour l'onglet AD : tickets disponibles, ticket actif et KRB5CCNAME."""
    sync_from_jobs(ws)
    d = ws.dir / "kerberos"
    meta = load_meta(ws)
    active = meta["active"]
    items: list[dict] = []
    if d.is_dir():
        files = [f for f in d.iterdir() if f.is_file() and f.name.endswith(".ccache")]
        files.sort(key=lambda f: f.stat().st_mtime, reverse=True)
        for f in files:
            items.append({
                "name": f.name,
                "path": str(f),
                "size": f.stat().st_size,
                "ts": int(f.stat().st_mtime),
                "active": f.name == active,
            })
    active_full = next((it["path"] for it in items if it["active"]), "")
    if active and not active_full:
        save_meta(ws, {"active": ""})
        active = ""
    return {
        "tickets": items,
        "active": active,
        "krb5ccname": active_full,
    }
