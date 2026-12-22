"""
Sauvegardes de session : une photo d'une cible, à reprendre plus tard.

    ~/.chocoscan/sauvegardes/<cible>/
        20261216-1432-ab12.zip     le dossier du workspace tel quel (state.json, jobs/, hashes/…)
        20261216-1432-ab12.json    résumé (nom, date, compteurs) pour l'historique

Le workspace reste enregistré en continu : une sauvegarde sert à garder un point de
reprise (avant un essai risqué, à la fin d'une soirée de CTF), à revenir en arrière,
à dupliquer une cible ou à la passer sur un autre PC (export / import du .zip).
Restaurer par-dessus la cible sauvegarde d'abord l'état actuel : rien ne se perd.
"""

from __future__ import annotations

import json
import re
import shutil
import stat
import time
import uuid
import zipfile
from pathlib import Path, PurePosixPath

from chocoscan import __version__
from chocoscan.workspace import NAME_RE, State, Workspace, home_dir

SAVE_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{4}$")
META_NAME = "chocoscan-sauvegarde.json"      # résumé rangé aussi dans le .zip (pour l'import)
MAX_LABEL = 120
MAX_MEMBERS = 50_000
MAX_UNCOMPRESSED = 4 * 1024 ** 3             # 4 Gio : au-delà, archive refusée (bombe zip)
MAX_IMPORT = 1024 ** 3                       # 1 Gio envoyé par l'interface


def saves_root() -> Path:
    return home_dir() / "sauvegardes"


def _check_name(name: str) -> str:
    if not NAME_RE.match(name or "") or name.startswith("."):
        raise ValueError("Nom de cible invalide (lettres, chiffres, . _ -)")
    return name


def _check_id(save_id: str) -> str:
    if not SAVE_ID_RE.match(save_id or ""):
        raise KeyError(save_id)
    return save_id


def saves_dir(ws_name: str) -> Path:
    return saves_root() / _check_name(ws_name)


def archive_path(ws_name: str, save_id: str) -> Path:
    path = saves_dir(ws_name) / f"{_check_id(save_id)}.zip"
    if not path.is_file():
        raise KeyError(save_id)
    return path


def _counts(st: State, jobs: int) -> dict:
    return {"services": len(st.services), "findings": len(st.findings), "creds": len(st.creds),
            "users": len(st.users), "journal": len(st.journal), "jobs": jobs,
            "flags": sum(1 for e in st.journal if e.kind == "flag")}


# ── Sauvegarder ───────────────────────────────────────────────────────────────

def save(ws: Workspace, label: str = "", auto: bool = False) -> dict:
    """Range tout le dossier de la cible dans un .zip daté ; renvoie son résumé."""
    if not ws.exists():
        raise FileNotFoundError("Workspace introuvable")
    label = " ".join((label or "").split())[:MAX_LABEL]
    out_dir = saves_dir(ws.name)
    out_dir.mkdir(parents=True, exist_ok=True)
    save_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
    with ws._lock:                                        # state.json cohérent (pas pendant une écriture)
        state_bytes = ws.state_file.read_bytes()
    st = State.from_dict(json.loads(state_bytes))
    files = sorted(p for p in ws.dir.rglob("*")
                   if p.is_file() and not p.is_symlink() and not p.name.endswith(".tmp") and p != ws.state_file)
    jobs = sum(1 for p in files if p.parent == ws.jobs_dir and p.name.endswith(".job.json"))
    meta = {"id": save_id, "workspace": ws.name, "label": label or ("Sauvegarde auto" if auto else ""),
            "auto": auto, "ts": time.time(), "target": st.target, "domain": st.domain, "mode": st.mode,
            "counts": _counts(st, jobs), "version": __version__, "ws_dir": str(ws.dir)}
    zpath = out_dir / f"{save_id}.zip"
    tmp = zpath.with_name(zpath.name + ".tmp")
    try:
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            z.writestr(META_NAME, json.dumps(meta, indent=2, ensure_ascii=False))
            z.writestr("state.json", state_bytes)
            for p in files:
                try:
                    z.write(p, p.relative_to(ws.dir).as_posix())
                except OSError:
                    continue                          # fichier supprimé pendant la sauvegarde (job en cours)
        tmp.replace(zpath)
    finally:
        tmp.unlink(missing_ok=True)
    meta["size"] = zpath.stat().st_size
    _write_meta(out_dir / f"{save_id}.json", meta)
    return {k: v for k, v in meta.items() if k != "ws_dir"}


def _write_meta(path: Path, meta: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


# ── Historique ────────────────────────────────────────────────────────────────

def list_saves(ws_name: str) -> list[dict]:
    """Sauvegardes d'une cible, la plus récente d'abord."""
    d = saves_dir(ws_name)
    out = []
    if d.is_dir():
        for meta in d.glob("*.json"):
            save_id = meta.stem
            if not SAVE_ID_RE.match(save_id) or not (d / f"{save_id}.zip").is_file():
                continue
            try:
                m = json.loads(meta.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue                              # résumé abîmé : la liste reste lisible
            if isinstance(m, dict):
                m.pop("ws_dir", None)
                out.append({**m, "id": save_id, "workspace": ws_name})
    return sorted(out, key=lambda m: -float(m.get("ts") or 0))


def list_all() -> list[dict]:
    """Toutes les sauvegardes, même celles d'une cible qui n'existe plus."""
    root = saves_root()
    if not root.is_dir():
        return []
    out = []
    for d in root.iterdir():
        if d.is_dir() and not d.name.startswith(".") and NAME_RE.match(d.name):
            out += list_saves(d.name)
    return sorted(out, key=lambda m: -float(m.get("ts") or 0))


def rename(ws_name: str, save_id: str, label: str) -> dict:
    archive_path(ws_name, save_id)
    path = saves_dir(ws_name) / f"{save_id}.json"
    meta = json.loads(path.read_text(encoding="utf-8"))
    meta["label"] = " ".join((label or "").split())[:MAX_LABEL]
    _write_meta(path, meta)
    meta.pop("ws_dir", None)
    return meta


def delete(ws_name: str, save_id: str) -> None:
    archive_path(ws_name, save_id).unlink()
    (saves_dir(ws_name) / f"{save_id}.json").unlink(missing_ok=True)


# ── Restaurer / importer ──────────────────────────────────────────────────────

def _safe_members(z: zipfile.ZipFile) -> list[tuple[zipfile.ZipInfo, PurePosixPath]]:
    """Refuse tout ce qui sortirait du dossier de la cible (zip slip), les liens et les bombes zip."""
    infos = z.infolist()
    if len(infos) > MAX_MEMBERS:
        raise ValueError("Archive refusée : trop de fichiers")
    if sum(i.file_size for i in infos) > MAX_UNCOMPRESSED:
        raise ValueError("Archive refusée : trop volumineuse une fois décompressée")
    out = []
    for i in infos:
        name = i.filename
        rel = PurePosixPath(name)
        mode = i.external_attr >> 16
        if not rel.parts:
            if i.is_dir():
                continue
            raise ValueError(f"Archive refusée : chemin interdit ({name[:80]})")
        if (not name or "\\" in name or "\x00" in name or rel.is_absolute() or ":" in rel.parts[0]
                or any(part in ("..", "") for part in rel.parts[:-1]) or ".." in rel.parts):
            raise ValueError(f"Archive refusée : chemin interdit ({name[:80]})")
        if stat.S_ISLNK(mode):
            raise ValueError(f"Archive refusée : lien symbolique ({name[:80]})")
        if i.is_dir() or name == META_NAME:
            continue
        out.append((i, rel))
    if not any(str(rel) == "state.json" for _, rel in out):
        raise ValueError("Ce n'est pas une sauvegarde ChocoScan (state.json absent)")
    return out


def read_meta(zpath: Path) -> dict:
    with zipfile.ZipFile(zpath) as z:
        try:
            m = json.loads(z.read(META_NAME))
        except (KeyError, ValueError):
            return {}
    return m if isinstance(m, dict) else {}


def _rewrite_ws_path(path_str: str, old_dir: str, new_dir: Path) -> str:
    old_norm = old_dir.rstrip("/\\")
    if not old_norm:
        return path_str
    if path_str.startswith(old_norm + "/") or path_str.startswith(old_norm + "\\"):
        tail = path_str[len(old_norm) + 1:]
        parts = [p for p in re.split(r"[\\/]", tail) if p]
        return str(new_dir.joinpath(*parts))
    return path_str


def _extract(zpath: Path, dest_name: str) -> Path:
    """Décompresse dans un dossier temporaire à côté des workspaces, prêt à prendre la place."""
    base = home_dir() / "workspaces"
    base.mkdir(parents=True, exist_ok=True)
    tmp = base / f".restauration-{uuid.uuid4().hex[:8]}"
    try:
        with zipfile.ZipFile(zpath) as z:
            members = _safe_members(z)
            meta = read_meta(zpath)
            tmp.mkdir()
            for info, rel in members:
                target = tmp.joinpath(*rel.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(info) as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
                if rel.parts and rel.parts[0] in ("keys", "kerberos", "loot"):
                    try:
                        target.chmod(0o600)
                    except OSError:
                        pass
        state_file = tmp / "state.json"
        try:
            st = State.from_dict(json.loads(state_file.read_text(encoding="utf-8")))
        except (ValueError, TypeError) as e:
            raise ValueError(f"state.json illisible dans la sauvegarde : {e}") from None
        # Le nom et les chemins absolus suivent le dossier où la cible arrive
        new_dir = base / dest_name
        old_dir = str(meta.get("ws_dir") or "")
        st.name = dest_name
        if old_dir and old_dir != str(new_dir):
            st.wifi_captures = [_rewrite_ws_path(c, old_dir, new_dir) for c in st.wifi_captures]
        tmp_ws = Workspace(tmp.name, root=base)       # dossier temporaire, renommé ensuite
        tmp_ws.jobs_dir.mkdir(exist_ok=True)
        tmp_ws.save(st)                               # réécrit state.json et les listes (users.txt…)
        return tmp
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def restore(ws_name: str, save_id: str, into: str = "") -> dict:
    """Recharge une sauvegarde.

    Sans `into` : remplace la cible (l'état actuel est d'abord sauvegardé, « Avant restauration »).
    Avec `into` : crée une nouvelle cible à partir de la sauvegarde (copie, l'originale ne bouge pas).
    """
    zpath = archive_path(ws_name, save_id)
    dest = _check_name(into or ws_name)
    ws = Workspace(dest)
    before = None
    if into and ws.dir.exists():
        raise FileExistsError(f"La cible {dest} existe déjà : choisis un autre nom")
    label = (read_meta(zpath).get("label") or save_id)
    if not into and ws.exists():
        before = save(ws, f"Avant restauration de « {label} »", auto=True)
    tmp = _extract(zpath, dest)
    with ws._lock:
        old = None
        try:
            if ws.dir.exists():
                old = ws.dir.with_name(f".ancien-{uuid.uuid4().hex[:8]}")
                ws.dir.rename(old)
            tmp.rename(ws.dir)
        except OSError:
            if old is not None and old.exists() and not ws.dir.exists():
                old.rename(ws.dir)                    # remet la cible telle qu'elle était
            shutil.rmtree(tmp, ignore_errors=True)
            raise
    if old is not None:
        shutil.rmtree(old, ignore_errors=True)
    return {"name": dest, "restored": save_id, "backup": before["id"] if before else ""}


def import_archive(zpath: Path, name: str = "") -> dict:
    """Crée une cible depuis un .zip exporté (autre PC, collègue…) et le range dans son historique."""
    try:
        meta = read_meta(zpath)
        with zipfile.ZipFile(zpath) as z:
            _safe_members(z)
    except zipfile.BadZipFile:
        raise ValueError("Ce fichier n'est pas une archive .zip") from None
    dest = _check_name(name or str(meta.get("workspace") or ""))
    ws = Workspace(dest)
    if ws.dir.exists():
        raise FileExistsError(f"La cible {dest} existe déjà : choisis un autre nom")
    tmp = _extract(zpath, dest)
    with ws._lock:
        try:
            tmp.rename(ws.dir)
        except OSError:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
    label = meta.get("label") or "sans nom"
    saved = save(ws, f"Importée : {label}", auto=True)
    return {"name": dest, "save": saved["id"]}
