"""
Outil intégré « chocoscan smb-grab » : télécharger les fichiers d'un partage SMB.

Jusqu'ici ChocoScan savait *lister* les partages (smbclient -L, NetExec --shares,
enum4linux-ng), mais pas en *rapatrier le contenu* : il fallait sortir de l'outil et
lancer à la main `smbclient //IP/PARTAGE -N -c 'recurse ON; prompt OFF; mget *'`, puis
fouiller les fichiers un par un. C'est pourtant l'étape qui donne le plus souvent le
premier identifiant sur une box HTB (un web.config, un script de sauvegarde, un .kdbx…).

smb-grab fait ça en un clic, sans shell (comme tout ChocoScan : chaque argument reste un
argument), depuis le partage choisi ou tous les partages lisibles :

  1. liste les partages (session nulle, invité, ou avec un identifiant trouvé) ;
  2. pour chaque partage accessible, descend dans l'arborescence (smbclient `ls`) ;
  3. télécharge les fichiers lisibles sous `loot/smb/<partage>/…` du workspace, en
     respectant un plafond de taille (pas d'ISO de 4 Go rapatriée par erreur) ;
  4. affiche un récapitulatif et surligne les fichiers au nom parlant (mot de passe,
     config, clé, sauvegarde…) à regarder en premier.

Aucune écriture sur la cible : seules les commandes smbclient `ls` et `get` sont utilisées.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from chocoscan import docsecrets, gpp, loot, winsupport

# Un seul appel smbclient peut traîner si l'hôte filtre : on borne chaque commande.
CALL_TIMEOUT = 45
DEFAULT_MAX_MB = 50
MAX_FILES = 500                  # garde-fou : au-delà c'est un partage qu'on explore à la main
MAX_DEPTH = 12                   # profondeur de récursion (boucles de liens évitées)
# Partages d'administration / tuyaux : jamais téléchargés par défaut (IPC$, C$, ADMIN$, print$…)
ADMIN_SHARES = {"ipc$", "admin$", "print$"}
SHARE_RE = re.compile(r"^[^\s/\\:*?\"<>|;!-][^/\\:*?\"<>|;!]{0,79}$")
# smbclient `-c` a son propre mini-langage : « ; » sépare les commandes et « ! » échappe
# vers un shell LOCAL. Un partage malveillant pourrait nommer un fichier « x;!cmd;.txt »
# pour faire exécuter `cmd` sur NOTRE poste au moment du `get`. On refuse donc tout nom qui
# porte un de ces caractères (ou un guillemet / caractère de contrôle) au lieu de le passer.
_UNSAFE_NAME = re.compile(r'[;!"\r\n\x00]')
# Noms de fichiers à regarder en premier : la moisson classique d'un partage.
INTERESTING = re.compile(
    r"pass|pwd|mot.?de.?passe|cred|secret|\.kdbx?$|\.key$|id_rsa|\.ppk$|\.pfx$|\.config$|"
    r"\.ini$|\.conf$|\.env|\.bak$|\.old$|backup|\.ps1$|\.bat$|\.vbs$|unattend|sysprep|\.xml$|"
    r"web\.config|\.sql$|\.db$|notes?|todo|\.vnc$|\.rdp$|\.ovpn$",
    re.I,
)

# Ligne d'un `ls` smbclient : « <nom>  <attrs>  <taille>  <jour mois jj hh:mm:ss aaaa> »
# Attributs : une lettre chacun, casse comprise (R lecture seule, n non indexé, r point d'analyse…)
_LS_RE = re.compile(
    r"^\s{2}(?P<name>.+?)\s+(?P<attr>[VDAHSNRdtsrcone]+)\s+(?P<size>\d+)\s+"
    r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+.*\d{4}\s*$"
)


class SmbError(RuntimeError):
    pass


def _smbclient(argv_rest: list[str]) -> list[str]:
    """argv complet pour lancer smbclient (natif, ou via Kali/WSL sous Windows)."""
    argv = winsupport.command(["smbclient", *argv_rest])
    if argv is None:
        raise SmbError("smbclient n'est pas installé (paquet smbclient ; sous Windows, dans Kali/WSL)")
    return argv


def auth_args(user: str, password: str, guest: bool) -> list[str]:
    """Arguments d'authentification smbclient, sans jamais passer par un shell.

    - invité : -U guest%  (compte guest, mot de passe vide) ;
    - identifiant : -U user%password (le mot de passe peut être vide) ;
    - sinon : session nulle (-N -U %).
    """
    if guest:
        return ["-U", "guest%"]
    if user:
        return ["-U", f"{user}%{password}"]
    return ["-N", "-U", "%"]


def _run(argv_rest: list[str]) -> subprocess.CompletedProcess:
    argv = _smbclient(argv_rest)
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=CALL_TIMEOUT)


def list_shares(target: str, auth: list[str], nt1: list[str]) -> list[dict]:
    """Partages disques annoncés par l'hôte : [{name, comment}]. Vide si le listing est refusé."""
    try:
        res = _run([*auth, *nt1, "-g", "-L", f"//{target}"])
    except subprocess.TimeoutExpired:
        return []
    return parse_shares(res.stdout)


def parse_shares(text: str) -> list[dict]:
    """Analyse la sortie `-g -L` (lignes « Disk|nom|commentaire ») et, en secours, le tableau classique."""
    shares: list[dict] = []
    seen: set[str] = set()

    def add(name: str, comment: str = "") -> None:
        name = name.strip()
        key = name.lower()
        if name and key not in seen:
            seen.add(key)
            shares.append({"name": name, "comment": comment.strip()})

    table = False
    for line in (text or "").splitlines():
        if line.startswith("Disk|"):                       # format -g : Disk|nom|commentaire
            parts = line.split("|")
            if len(parts) >= 2:
                add(parts[1], parts[2] if len(parts) > 2 else "")
            continue
        if re.match(r"^\s*Sharename\s+Type\s+Comment", line):   # tableau classique (secours)
            table = True
            continue
        if table:
            if not line.strip() or line.lstrip().startswith("---"):
                continue
            m = re.match(r"^\s+(\S+)\s+Disk\s*(.*)$", line)
            if m:
                add(m.group(1), m.group(2))
            elif re.match(r"^\s+\S+\s+(IPC|Printer)", line):
                continue
            else:
                table = False
    return shares


def parse_ls(text: str) -> tuple[list[dict], list[str]]:
    """(fichiers, sous-dossiers) d'une sortie `ls`. Chaque fichier : {name, size}."""
    files, dirs = [], []
    for line in (text or "").splitlines():
        m = _LS_RE.match(line)
        if not m:
            continue
        name = m.group("name").strip()
        if name in (".", ".."):
            continue
        if "D" in m.group("attr"):
            dirs.append(name)
        else:
            files.append({"name": name, "size": int(m.group("size")), "attr": m.group("attr")})
    return files, dirs


def _remote(prefix: str, name: str) -> str:
    """Chemin distant SMB (séparateur « \\ »), à partir d'un préfixe de dossier et d'un nom."""
    return (prefix + "\\" + name) if prefix else name


def _safe_segments(remote: str) -> list[str]:
    """Chemin distant -> segments locaux sûrs (jamais de remontée de dossier)."""
    return [loot.safe_name(seg) for seg in remote.split("\\") if seg not in ("", ".", "..")]


def walk_share(target: str, share: str, auth: list[str], nt1: list[str], *,
               recurse: bool, include_hidden: bool, max_bytes: int) -> dict:
    """Parcourt un partage et renvoie le plan de téléchargement.

    {accessible, files: [{remote, size, too_big, hidden}], dirs, error}
    """
    base = [*auth, *nt1, f"//{target}/{share}"]
    out: dict = {"accessible": False, "files": [], "error": ""}
    try:
        probe = _run([*base, "-c", "ls"])
    except subprocess.TimeoutExpired:
        out["error"] = "délai dépassé"
        return out
    if "NT_STATUS_ACCESS_DENIED" in probe.stdout or "NT_STATUS_ACCESS_DENIED" in probe.stderr:
        out["error"] = "accès refusé"
        return out
    if "NT_STATUS_BAD_NETWORK_NAME" in probe.stdout + probe.stderr:
        out["error"] = "partage inexistant"
        return out
    # Mauvais mot de passe, hôte injoignable… : smbclient le dit sur l'une ou l'autre sortie, sans rien lister
    failed = [ln.strip() for ln in (probe.stdout + "\n" + probe.stderr).splitlines() if "NT_STATUS_" in ln]
    if failed and not any(_LS_RE.match(ln) for ln in probe.stdout.splitlines()):
        out["error"] = failed[-1][:120]
        return out

    out["accessible"] = True
    files: list[dict] = []
    unsafe = 0
    queue = [("", probe.stdout, 0)]
    while queue:
        prefix, listing, depth = queue.pop(0)
        got_files, subdirs = parse_ls(listing)
        for f in got_files:
            name = f["name"]
            hidden = "H" in f["attr"]
            if hidden and not include_hidden:
                continue
            if _UNSAFE_NAME.search(name):      # nom dangereux pour smbclient -c : on n'y touche pas
                unsafe += 1
                continue
            files.append({"remote": _remote(prefix, name), "size": f["size"], "hidden": hidden,
                          "too_big": f["size"] > max_bytes})
            if len(files) >= MAX_FILES:
                out["error"] = f"arrêt à {MAX_FILES} fichiers"
                break
        if len(files) >= MAX_FILES:
            break
        if recurse and depth < MAX_DEPTH:
            for d in subdirs:
                if _UNSAFE_NAME.search(d):     # dossier au nom dangereux : on n'y descend pas
                    unsafe += 1
                    continue
                sub_prefix = _remote(prefix, d)
                try:
                    sub = _run([*base, "-c", f'ls "{sub_prefix}\\*"'])
                except subprocess.TimeoutExpired:
                    continue
                queue.append((sub_prefix, sub.stdout, depth + 1))
    out["files"] = files
    out["unsafe"] = unsafe
    return out


def download(target: str, share: str, auth: list[str], nt1: list[str], remote: str,
             dest: Path) -> bool:
    """Télécharge un fichier distant vers `dest`. Vrai si le fichier est bien arrivé."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    base = [*auth, *nt1, f"//{target}/{share}"]
    part = dest.with_name(dest.name + ".part")     # un échec ne doit pas passer pour l'ancien fichier
    part.unlink(missing_ok=True)
    try:
        res = _run([*base, "-c", f'get "{remote}" "{part}"'])
    except subprocess.TimeoutExpired:
        res = None
    if res is None or res.returncode != 0 or not part.exists():
        part.unlink(missing_ok=True)
        return False
    part.replace(dest)
    return True


# ── Outil intégré « chocoscan smb-grab » ──────────────────────────────────────

def add_parsers(sub) -> None:
    p = sub.add_parser("smb-grab", help="Télécharge les fichiers lisibles d'un partage SMB dans loot/")
    p.add_argument("--target", required=True, help="IP ou nom de la cible")
    p.add_argument("--dir", required=True, dest="ws_dir", help="dossier du workspace")
    p.add_argument("--share", default="", help="partage précis (vide = tous les partages lisibles)")
    p.add_argument("--user", default="", help="identifiant (vide = session nulle)")
    p.add_argument("--password", default="", help="mot de passe (peut être vide)")
    p.add_argument("--guest", action="store_true", help="session invité (guest, mot de passe vide)")
    p.add_argument("--no-recurse", action="store_true", help="ne pas descendre dans les sous-dossiers")
    p.add_argument("--include-hidden", action="store_true", help="inclure les fichiers cachés")
    p.add_argument("--max-mb", type=int, default=DEFAULT_MAX_MB, help="taille max d'un fichier (Mo)")
    p.add_argument("--nt1", action="store_true", help="autoriser SMBv1 (vieilles box)")
    p.set_defaults(func=cmd_smb_grab)


def cmd_smb_grab(args) -> None:
    from chocoscan.webtools import load_workspace

    ws, state = load_workspace(args.ws_dir)
    auth = auth_args(args.user, args.password, args.guest)
    nt1 = ["-m", "NT1", "--option=client min protocol=NT1"] if args.nt1 else []
    max_bytes = max(1, int(args.max_mb)) * 1024 * 1024

    who = "invité" if args.guest else (f"« {args.user} »" if args.user else "session nulle")
    print(f"$ smb-grab {args.target} ({who})", flush=True)

    if args.share:
        if not SHARE_RE.match(args.share):
            sys.exit(f"Nom de partage invalide : {args.share!r}")
        targets = [{"name": args.share, "comment": ""}]
    else:
        try:
            shares = list_shares(args.target, auth, nt1)
        except SmbError as e:
            sys.exit(str(e))
        if not shares:
            sys.exit("Aucun partage listé : la session est peut-être refusée, ou le listing "
                     "des partages (RPC) est fermé. Indique un partage précis avec --share, "
                     "ou essaie --guest / un identifiant / --nt1.")
        print(f"Partages annoncés : {', '.join(s['name'] for s in shares)}", flush=True)
        targets = [s for s in shares if s["name"].lower() not in ADMIN_SHARES
                   and not (s["name"].endswith("$") and not args.include_hidden)]
        if not targets:
            sys.exit("Seuls des partages d'administration ($) sont annoncés (rien à aspirer sans compte privilégié).")

    loot.loot_dir(ws)                                   # crée loot/ si besoin
    base_dir = ws.dir / "loot" / "smb"
    total_files = total_bytes = skipped_big = 0
    interesting: list[str] = []
    fetched: list[Path] = []
    taken: set[str] = set()     # « é.txt » et « è.txt » deviennent tous deux « _.txt »
    gpp_found: list[dict] = []

    try:
        for sh in targets:
            name = sh["name"]
            plan = walk_share(args.target, name, auth, nt1, recurse=not args.no_recurse,
                              include_hidden=args.include_hidden, max_bytes=max_bytes)
            if not plan["accessible"]:
                print(f"  [-] {name} : {plan['error'] or 'inaccessible'}", flush=True)
                continue
            downloadable = [f for f in plan["files"] if not f["too_big"]]
            big = [f for f in plan["files"] if f["too_big"]]
            skipped_big += len(big)
            unsafe = plan.get("unsafe", 0)
            label = f"{name}" + (f"  ({sh['comment']})" if sh["comment"] else "")
            print(f"  [+] {label} : {len(plan['files'])} fichier(s), "
                  f"{len(downloadable)} à rapatrier" + (f", {len(big)} trop gros" if big else "")
                  + (f", {unsafe} au nom risqué ignoré(s)" if unsafe else ""), flush=True)
            for f in downloadable:
                segments = [loot.safe_name(name)] + _safe_segments(f["remote"])
                stem, suffix, i = Path(segments[-1]).stem, Path(segments[-1]).suffix, 2
                while "/".join(segments).lower() in taken:
                    segments[-1], i = f"{stem}-{i}{suffix}", i + 1
                taken.add("/".join(segments).lower())
                dest = base_dir.joinpath(*segments)
                if download(args.target, name, auth, nt1, f["remote"], dest):
                    total_files += 1
                    total_bytes += f["size"]
                    rel = "smb/" + "/".join(segments)
                    fetched.append(dest)
                    tag = " [+]" if INTERESTING.search(f["remote"]) else ""
                    if tag:
                        interesting.append(rel)
                    print(f"      ↓ {f['remote']}  ->  loot/{rel}{tag}", flush=True)
                    if dest.suffix.lower() == ".xml":
                        try:
                            hits = gpp.find_cpasswords(dest.read_text(errors="ignore"))
                        except OSError:
                            hits = []
                        for h in hits:
                            h["file"] = rel
                            gpp_found.append(h)
            for f in big:
                print(f"      ⏭ {f['remote']} ignoré ({f['size'] // (1024 * 1024)} Mo > {args.max_mb} Mo, "
                      "relance avec --max-mb plus haut)", flush=True)
    except SmbError as e:
        sys.exit(str(e))

    print("", flush=True)
    kb = total_bytes / 1024
    print(f"Terminé : {total_files} fichier(s) rapatrié(s) ({kb:.1f} Ko) dans loot/smb/"
          + (f", {skipped_big} ignoré(s) (trop gros)" if skipped_big else ""), flush=True)
    if interesting:
        print(f"[+] À regarder en premier ({len(interesting)}) : " + ", ".join(interesting[:15]), flush=True)
    elif total_files:
        print("Pense à y chercher des identifiants : grep -riE 'pass|pwd|secret|user' loot/smb/", flush=True)
    for h in gpp_found:
        print(f"[GPP] cpassword déchiffré ({h['file']}) : user={h['user']} password={h['password']}", flush=True)
    hosts: set[str] = set()
    hits = docsecrets.scan_path(ws.dir / "loot", files=fetched, hosts=hosts, domain=state.domain)
    if hits:
        print(f"[+] {len(hits)} mot(s) de passe ou hash(es) lu(s) dans les fichiers :", flush=True)
        docsecrets.report(hits)
    if hosts:
        print(f"[+] {len(hosts)} nom(s) d'hôte mentionné(s) dans les fichiers :", flush=True)
        docsecrets.report([], hosts)
    if not docsecrets.pdftotext() and any(p.suffix.lower() == ".pdf" for p in fetched):
        print("PDF non lus : installe poppler-utils (pdftotext).", flush=True)
