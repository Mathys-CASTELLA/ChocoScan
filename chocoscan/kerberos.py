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

from chocoscan.workspace import shown_name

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
    if clean.lower().endswith(".ccache"):
        clean = clean[:-7] + ".ccache"
    else:
        clean += ".ccache"
    return clean


def load_meta(ws) -> dict:
    try:
        data = json.loads(_meta_path(ws).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    dismissed = data.get("dismissed") if isinstance(data.get("dismissed"), dict) else {}
    return {
        "active": str(data.get("active") or ""),
        "dismissed": {str(k): float(v) for k, v in dismissed.items() if isinstance(v, (int, float))},
    }


def save_meta(ws, meta: dict) -> dict:
    ws.dir.mkdir(parents=True, exist_ok=True)
    p = _meta_path(ws)
    clean = {
        "active": str(meta.get("active") or ""),
        "dismissed": dict(meta.get("dismissed") or {}),
    }
    lock = getattr(ws, "_lock", None)
    if lock is not None:
        with lock:
            tmp = p.with_name(p.name + ".tmp")
            tmp.write_text(json.dumps(clean, indent=2), encoding="utf-8")
            tmp.replace(p)
    else:
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(json.dumps(clean, indent=2), encoding="utf-8")
        tmp.replace(p)
    return clean


def sync_from_jobs(ws) -> list[str]:
    """Repère les .ccache créés dans jobs/ (impacket-getTGT, certipy auth…) et les copie dans kerberos/."""
    copied: list[str] = []
    if not ws.jobs_dir.is_dir():
        return copied
    meta = load_meta(ws)
    dismissed = meta["dismissed"]
    dest_dir = krb_dir(ws)
    for src in ws.jobs_dir.iterdir():
        if not src.is_file() or not src.name.lower().endswith(".ccache"):
            continue
        try:
            st = src.stat()
        except OSError:
            continue
        if st.st_size == 0 or st.st_size > MAX_CCACHE:
            continue
        name = safe_ccache_name(src.name)
        if name in dismissed and st.st_mtime <= dismissed[name]:
            continue
        dest = dest_dir / name
        if not dest.exists() or st.st_mtime > dest.stat().st_mtime:
            tmp = dest.with_name(dest.name + ".tmp")
            tmp.write_bytes(src.read_bytes())
            tmp.replace(dest)
            try:
                dest.chmod(0o600)
            except OSError:
                pass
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
    try:
        dest.chmod(0o600)
    except OSError:
        pass
    meta = load_meta(ws)
    if name in meta["dismissed"]:
        meta["dismissed"].pop(name, None)
        save_meta(ws, meta)
    return dest


def ticket_path(ws, filename: str) -> Path | None:
    d = (ws.dir / "kerberos").resolve()
    if not d.is_dir():
        return None
    try:
        f = (d / str(filename or "")).resolve()
        if f.parent != d or not f.is_file() or not f.name.lower().endswith(".ccache"):
            return None
    except (ValueError, OSError):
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
    meta = load_meta(ws)
    if name:
        p = ticket_path(ws, name)
        if p is None:
            raise ValueError("Ticket Kerberos introuvable")
        save_meta(ws, {**meta, "active": p.name})
    else:
        save_meta(ws, {**meta, "active": ""})
    return view(ws)


def delete_ticket(ws, filename: str) -> dict:
    p = ticket_path(ws, filename)
    if p is None:
        raise ValueError("Ticket Kerberos introuvable")
    p.unlink()
    meta = load_meta(ws)
    dismissed = dict(meta["dismissed"])
    # Empêche sync_from_jobs de recopier immédiatement un ticket supprimé depuis jobs/
    if ws.jobs_dir.is_dir():
        for src in ws.jobs_dir.iterdir():
            if src.is_file() and src.name.lower().endswith(".ccache"):
                if safe_ccache_name(src.name) == p.name:
                    try:
                        dismissed[p.name] = max(dismissed.get(p.name, 0.0), src.stat().st_mtime)
                    except OSError:
                        pass
    active = "" if meta["active"] == p.name else meta["active"]
    save_meta(ws, {"active": active, "dismissed": dismissed})
    return view(ws)


def view(ws) -> dict:
    """Vue complète pour l'onglet AD : tickets disponibles, ticket actif et KRB5CCNAME."""
    sync_from_jobs(ws)
    d = ws.dir / "kerberos"
    meta = load_meta(ws)
    active = meta["active"]
    items: list[dict] = []
    if d.is_dir():
        files = [f for f in d.iterdir() if f.is_file() and f.name.lower().endswith(".ccache")]
        files.sort(key=lambda f: f.stat().st_mtime, reverse=True)
        for f in files:
            items.append({
                "name": shown_name(f.name),
                "path": shown_name(str(f)),
                "size": f.stat().st_size,
                "ts": int(f.stat().st_mtime),
                "active": f.name == active,
            })
    active_full = next((it["path"] for it in items if it["active"]), "")
    if active and not active_full:
        save_meta(ws, {**meta, "active": ""})
        active = ""
    return {
        "tickets": items,
        "active": active,
        "krb5ccname": active_full,
    }
