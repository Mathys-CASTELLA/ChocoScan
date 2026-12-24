"""
Placard à CVE : les PoC trouvés sur GitHub, gardés sous la main pour toutes les cibles.

Exploit-DB (searchsploit) ne contient qu'une partie des exploits publics : beaucoup de PoC
ne sortent que sur GitHub. Ce module sait :

    search()   chercher des dépôts pour une CVE (index nomi-sec/PoC-in-GitHub + recherche
               GitHub) ou pour un produit (« vsftpd 2.3.4 », recherche GitHub seule) ;
    add()      ranger un lien trouvé à la main : dépôt, dossier, fichier ou gist ;
    copy_to()  copier un fichier du placard dans `exploits/` d'une cible, où l'on retrouve
               « Adapter », l'Atelier et « Lancer ».

Rien n'est jamais exécuté ici, ni rendu exécutable, et ni le pilote automatique ni « Tenter
l'accès » ne piochent dans le placard : un PoC GitHub n'est relu par personne (Exploit-DB, si),
et de faux PoC piégés visent justement les pentesters. Il faut le lire avant de le lancer.

    ~/.chocoscan/placard/<id>/meta.json    lien, CVE, note, commit
    ~/.chocoscan/placard/<id>/files/       les fichiers du dépôt
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import tarfile
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from chocoscan import exploits, installer
from chocoscan.workspace import home_dir

CVE_RE = re.compile(r"CVE[-_](\d{4})[-_](\d{4,7})(?!\d)", re.I)
ID_RE = re.compile(r"^[0-9a-f]{12}\Z")
_NAME = r"[A-Za-z0-9_.-]+"
GH_RE = re.compile(rf"^https://(?:www\.)?github\.com/({_NAME})/({_NAME})(?:/(tree|blob|raw)/([^/]+)(?:/(.+))?)?$")
RAW_RE = re.compile(rf"^https://raw\.githubusercontent\.com/({_NAME})/({_NAME})/(?:refs/heads/)?([^/]+)/(.+)$")
GIST_RE = re.compile(rf"^https://gist\.github\.com/(?:({_NAME})/)?([0-9a-f]{{8,64}})$")

INDEX = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master"
MAX_ARCHIVE = 20_000_000        # archive du dépôt, compressée
MAX_UNPACKED = 200_000_000      # lu dans l'archive avant d'abandonner (bombe de décompression)
MAX_FILES = 400
MAX_TOTAL = 40_000_000          # gardé sur le disque
CODE_EXTS = (".py", ".sh", ".rb", ".pl", ".ps1", ".c", ".cpp", ".cs", ".go", ".js", ".php", ".java", ".rs", ".nse", ".lua")
# Noms que Windows refuse (ou interprète) : fichier ignoré, sur tous les systèmes
_BAD_PART = re.compile(r'[<>:"\\|?*\x00-\x1f]|[. ]$|^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)', re.I)

_lock = threading.RLock()


def root() -> Path:
    return home_dir() / "placard"


def cve_ids(*texts: str) -> list[str]:
    """Les CVE citées (« cve_2021_41773 » compris), normalisées et sans doublon."""
    return list(dict.fromkeys(f"CVE-{y}-{n}" for t in texts for y, n in CVE_RE.findall(t or "")))


# ── Liens acceptés ────────────────────────────────────────────────────────────

@dataclass
class Source:
    kind: str            # repo | file | gist
    owner: str
    repo: str            # dépôt, ou identifiant du gist
    ref: str = "HEAD"    # branche, tag ou commit
    path: str = ""       # dossier (repo) ou fichier (file)

    @property
    def label(self) -> str:
        base = f"gist {self.repo[:8]}" if self.kind == "gist" else f"{self.owner}/{self.repo}"
        return f"{base}/{self.path}" if self.path else base

    @property
    def url(self) -> str:
        if self.kind == "gist":
            return "https://gist.github.com/" + (f"{self.owner}/" if self.owner else "") + self.repo
        base = f"https://github.com/{self.owner}/{self.repo}"
        if self.kind == "repo" and self.ref == "HEAD":
            return base
        view = "blob" if self.kind == "file" else "tree"
        return f"{base}/{view}/{self.ref}" + (f"/{urllib.parse.quote(self.path)}" if self.path else "")

    @property
    def id(self) -> str:
        return hashlib.sha256(self.url.lower().encode()).hexdigest()[:12]


def parse_url(url: str) -> Source:
    url = (url or "").strip()
    if url.startswith(("github.com/", "www.github.com/", "gist.github.com/", "raw.githubusercontent.com/")):
        url = "https://" + url
    url = urllib.parse.unquote(url.split("#", 1)[0].split("?", 1)[0].rstrip("/"))
    if m := GIST_RE.match(url):
        return Source("gist", m[1] or "", m[2])
    if m := RAW_RE.match(url):
        src = Source("file", m[1], m[2], m[3], m[4])
    elif m := GH_RE.match(url):
        kind = "file" if m[3] in ("blob", "raw") else "repo"
        src = Source(kind, m[1], m[2].removesuffix(".git"), m[4] or "HEAD", m[5] or "")
    else:
        raise ValueError("Lien invalide : colle un dépôt, un dossier ou un fichier https://github.com/…, "
                         "ou un gist https://gist.github.com/…")
    if src.kind == "file" and not src.path:
        raise ValueError("Lien invalide : il manque le chemin du fichier")
    if any(p in ("", ".", "..") for p in [src.owner, src.repo, src.ref, *(src.path.split("/") if src.path else [])]):
        raise ValueError("Lien invalide")
    return src


# ── Recherche ─────────────────────────────────────────────────────────────────

def _result(r: dict) -> dict | None:
    full = str(r.get("full_name") or "")
    if not re.fullmatch(rf"{_NAME}/{_NAME}", full):
        return None
    return {"name": full, "url": f"https://github.com/{full}", "description": str(r.get("description") or "")[:300],
            "stars": int(r.get("stargazers_count") or 0), "updated": str(r.get("pushed_at") or r.get("updated_at") or "")[:10],
            "fork": bool(r.get("fork"))}


def search(query: str, limit: int = 30) -> dict:
    """
    Dépôts GitHub pour une CVE ou un mot-clé, sans rien télécharger.

    Pour une CVE, l'index PoC-in-GitHub n'a pas de limite de requêtes : il répond même quand
    l'API GitHub refuse (10 recherches par minute sans jeton). Les dépôts qui citent la CVE dans
    leur nom ou leur description passent devant les listes très étoilées qui la mentionnent juste.
    """
    query = " ".join((query or "").split())
    if not 3 <= len(query) <= 120:
        raise ValueError("Indique une CVE (CVE-2021-41773) ou un produit et sa version")
    cve = next(iter(cve_ids(query)), "")
    found: dict[str, dict] = {}
    errors, answered = [], False

    def collect(items) -> None:
        for r in items if isinstance(items, list) else []:
            res = _result(r) if isinstance(r, dict) else None
            if res:
                found.setdefault(res["name"].lower(), res)

    if cve:
        try:
            collect(installer._get(f"{INDEX}/{cve.split('-')[1]}/{cve}.json", limit=10_000_000))
            answered = True
        except (OSError, ValueError) as e:
            # 404 : la CVE n'est pas (encore) dans l'index, ce n'est pas une panne
            if "introuvable" not in str(e):
                errors.append(f"index PoC-in-GitHub : {e}")
    # Une CVE entre guillemets : sinon GitHub cherche « CVE », « 2021 » et « 41773 » séparément
    q = f'"{cve}" in:name,description,readme' if cve else query
    try:
        data = installer._get(f"{installer.API}/search/repositories?" + urllib.parse.urlencode(
            {"q": q, "sort": "stars", "order": "desc", "per_page": 50}))
        collect(data.get("items") if isinstance(data, dict) else [])
        answered = True
    except (OSError, ValueError) as e:
        errors.append(f"recherche GitHub : {e}")
    if errors and not answered:
        raise ConnectionError(" ; ".join(errors))

    saved = {e["url"].lower() for e in entries()}
    rows = sorted(found.values(), key=lambda r: (
        bool(cve) and cve not in cve_ids(r["name"], r["description"]), r["fork"], -r["stars"]))
    return {"query": query, "cve": cve, "total": len(rows), "errors": errors,
            "results": [{**r, "saved": r["url"].lower() in saved} for r in rows[:limit]]}


# ── Téléchargement ────────────────────────────────────────────────────────────

def _safe_path(name: str) -> PurePosixPath | None:
    """Chemin relatif sûr, ou None (« .. », absolu, caractères interdits sous Windows)."""
    parts = name.split("/")
    if len(name) > 200 or any(not p or p in (".", "..") or _BAD_PART.search(p) for p in parts):
        return None
    return PurePosixPath(*parts)


def _write(dest: Path, name: str, data: bytes) -> bool:
    rel = _safe_path(name)
    if rel is None:
        return False
    out = dest / rel
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    return True


def _unpack(blob: bytes, dest: Path, folder: str) -> tuple[str, int]:
    """Extrait les fichiers ordinaires de l'archive ; renvoie (commit, nombre de fichiers ignorés)."""
    kept = total = seen = skipped = 0
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r|gz") as tar:
        for m in tar:
            seen += m.size
            if seen > MAX_UNPACKED:
                raise ValueError("Archive trop volumineuse une fois décompressée")
            name = m.name.partition("/")[2]                  # sans le dossier « dépôt-commit/ »
            if folder:
                if not name.startswith(folder + "/"):
                    continue
                name = name[len(folder) + 1:]
            if not name or m.isdir():
                continue
            # Liens symboliques ignorés : ils pourraient viser un fichier de ta machine
            if not m.isreg() or m.size > exploits.MAX_SIZE or kept >= MAX_FILES or total + m.size > MAX_TOTAL:
                skipped += 1
                continue
            if _write(dest, name, tar.extractfile(m).read()):
                kept += 1
                total += m.size
            else:
                skipped += 1
        commit = str(tar.pax_headers.get("comment") or "")    # git archive y note le commit
    return commit if re.fullmatch(r"[0-9a-f]{40,64}", commit) else "", skipped


def _download(src: Source, dest: Path) -> dict:
    """Télécharge la source dans `dest` ; renvoie description, étoiles, commit et fichiers ignorés."""
    info = {"description": "", "stars": None, "commit": "", "skipped": 0}
    if src.kind == "gist":
        g = installer._get(f"{installer.API}/gists/{src.repo}", limit=MAX_ARCHIVE)
        info["description"] = str(g.get("description") or "")[:300]
        for name, f in (g.get("files") or {}).items():
            if f.get("truncated") or not _write(dest, name, str(f.get("content") or "").encode("utf-8")):
                info["skipped"] += 1
        return info
    ref, path = urllib.parse.quote(src.ref), urllib.parse.quote(src.path)
    if src.kind == "file":
        data = installer._get(f"https://raw.githubusercontent.com/{src.owner}/{src.repo}/{ref}/{path}",
                              raw=True, limit=exploits.MAX_SIZE)
        if not _write(dest, src.path.rsplit("/", 1)[-1], data):
            raise ValueError("Nom de fichier non pris en charge")
    else:
        # codeload plutôt que l'API : pas de limite de requêtes
        try:
            blob = installer._get(f"https://codeload.github.com/{src.owner}/{src.repo}/tar.gz/{ref}",
                                  raw=True, limit=MAX_ARCHIVE)
        except ValueError as e:
            if "volumineuse" in str(e):
                raise ValueError(f"Dépôt trop gros ({MAX_ARCHIVE // 1_000_000} Mo max) : colle plutôt le lien "
                                 f"du fichier qui t'intéresse") from e
            raise
        try:
            info["commit"], info["skipped"] = _unpack(blob, dest, src.path)
        except (tarfile.TarError, EOFError) as e:
            raise ValueError(f"Archive illisible : {e}") from e
    try:                                                     # confort : ne bloque pas l'ajout
        r = installer._get(f"{installer.API}/repos/{src.owner}/{src.repo}")
        info["description"] = str(r.get("description") or "")[:300]
        info["stars"] = r.get("stargazers_count")
    except (OSError, ValueError):
        pass
    return info


# ── Contenu du placard ────────────────────────────────────────────────────────

def _dir(entry_id: str) -> Path:
    if not ID_RE.match(entry_id or ""):
        raise ValueError("Identifiant invalide")
    return root() / entry_id


def _meta(d: Path) -> dict | None:
    try:
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        return meta if isinstance(meta, dict) and meta.get("id") == d.name else None
    except (OSError, ValueError):
        return None


def _rank(path: str) -> tuple:
    """Le script à lire en premier : du code, nommé exploit/poc/cve, près de la racine."""
    name = path.rsplit("/", 1)[-1].lower()
    return (not name.endswith(CODE_EXTS), not re.search(r"exploit|poc|cve|rce", name), path.count("/"), path.lower())


def _files(d: Path) -> list[dict]:
    base = d / "files"
    rows = [{"path": p.relative_to(base).as_posix(), "size": p.stat().st_size}
            for p in base.rglob("*") if p.is_file() and not p.is_symlink()]
    return sorted(rows, key=lambda f: _rank(f["path"]))


def entries(cve: str = "") -> list[dict]:
    """Les PoC rangés, du plus récent au plus ancien ; `cve` ne garde que ceux de cette CVE."""
    if not root().is_dir():
        return []
    want = next(iter(cve_ids(cve)), "")
    if cve and not want:
        raise ValueError("CVE invalide")
    out = []
    for d in root().iterdir():
        meta = _meta(d) if ID_RE.match(d.name) else None
        if meta and (not want or want in meta["cves"]):
            out.append({**meta, "files": _files(d)})
    return sorted(out, key=lambda e: e["added"], reverse=True)


def add(url: str, cve: str = "", note: str = "") -> dict:
    """
    Range un lien GitHub. La CVE est lue dans le lien, la description ou les noms de fichiers si
    elle n'est pas donnée. Un lien déjà rangé est mis à jour : fichiers retéléchargés, CVE
    ajoutées aux précédentes, note gardée si la nouvelle est vide.
    """
    src = parse_url(url)
    given = cve_ids(cve)
    if (cve or "").strip() and not given:
        raise ValueError("CVE invalide (format attendu : CVE-2021-41773)")
    root().mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=".tmp-", dir=root()))
    try:
        (tmp / "files").mkdir()
        info = _download(src, tmp / "files")
        files = _files(tmp)
        if not files:
            raise ValueError("Aucun fichier à garder à cette adresse")
        cves = given or cve_ids(src.url, info["description"]) or cve_ids(*(f["path"] for f in files))[:10]
        with _lock:
            dest = _dir(src.id)
            old = _meta(dest) or {}
            meta = {"id": src.id, "url": src.url, "name": src.label,
                    "cves": list(dict.fromkeys([*old.get("cves", []), *cves])),
                    "note": (note or "").strip()[:2000] or old.get("note", ""), "added": time.time(), **info}
            (tmp / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
            if dest.exists():
                shutil.rmtree(dest)
            tmp.rename(dest)
        return {**meta, "files": files, "updated": bool(old)}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def remove(entry_id: str) -> None:
    d = _dir(entry_id)
    with _lock:
        if not d.is_dir():
            raise FileNotFoundError(entry_id)
        shutil.rmtree(d)


def _locate(entry_id: str, path: str) -> Path:
    base = (_dir(entry_id) / "files").resolve()
    rel = _safe_path(path or "")
    if rel is None:
        raise ValueError("Chemin invalide")
    p = (base / rel).resolve()
    if not p.is_relative_to(base) or not p.is_file():
        raise FileNotFoundError(path)
    return p


def read(entry_id: str, path: str) -> str:
    data = _locate(entry_id, path).read_bytes()
    if b"\0" in data[:8000]:
        raise ValueError("Fichier binaire : pas d'aperçu (tu peux quand même le copier dans la cible)")
    return data.decode("utf-8", errors="replace")


# ── Copie dans une cible ──────────────────────────────────────────────────────

def copy_to(ws, entry_id: str, path: str) -> dict:
    """
    Copie un fichier du placard dans `exploits/` de la cible, sans droit d'exécution.

    Déjà copié : la version de la cible est gardée, elle a pu être adaptée. Le nom d'origine est
    conservé (un script peut importer son voisin), sauf s'il est pris par un autre fichier ou s'il
    commence par un chiffre : « 49757.py » passerait pour la copie de EDB-49757, que le pilote
    automatique lance sans clic.
    """
    src = _locate(entry_id, path)
    meta = _meta(_dir(entry_id)) or {}
    key = f"{entry_id}:{path}"
    with _lock:
        d = exploits.exploit_dir(ws)
        d.mkdir(parents=True, exist_ok=True)
        origins = exploits.origins(ws)
        for name, o in origins.items():
            if o.get("key") == key and (d / name).is_file():
                return {**exploits.describe(d / name), "url": o.get("url", ""), "source": o.get("source", ""), "kept": True}
        base = re.sub(r"[^A-Za-z0-9._-]", "_", src.name).lstrip("._-") or "poc"
        base = base[-100:].lstrip("._-")
        if base[0].isdigit():
            base = f"gh-{base}"
        name, n = base, 2
        while (d / name).exists():
            name, n = f"{Path(base).stem}-{n}{Path(base).suffix}", n + 1
        dest = d / name
        shutil.copyfile(src, dest)
        dest.chmod(0o644)
        origin = {"key": key, "url": meta.get("url", ""), "source": meta.get("name", ""), "cves": meta.get("cves", [])}
        exploits.save_origins(ws, {**origins, name: origin})
        return {**exploits.describe(dest), "url": origin["url"], "source": origin["source"]}
