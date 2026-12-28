"""
Outils intégrés de cassage de mots de passe avec John the Ripper.

« chocoscan crack-file » : il n'existe pas de commande unique pour casser un
fichier protégé (clé SSH, .zip, base KeePass, document Office/PDF, volume LUKS).
Il faut d'abord extraire un hash avec le bon convertisseur *2john (ssh2john,
zip2john, keepass2john, office2john, pdf2john, luks2john…), l'écrire dans un
fichier, puis lancer john dessus. ChocoScan fait ces étapes en un clic, sans
shell, depuis le butin (loot/) du workspace. Le type est détecté par le contenu
du fichier ; `--kind` force un type (nécessaire pour VeraCrypt, indétectable par
nature — voir `filecrack.py`).

« chocoscan crack-hash » : un complément à hashcat pour les formats qu'il ne
gère pas (yescrypt...), ou simplement pour essayer john en plus sur un fichier
de hashes déjà produit par le bouton « Casser » de l'onglet Identifiants.

« chocoscan firefox-crack » : le Primary Password d'un profil Firefox (key4.db ou key3.db)
rapatrié dans le butin. Pur Python (voir `nsscrypt`) : pas de *2john, pas de john, pas de
hashcat — chaque mot de la wordlist est essayé directement contre le petit bloc de
vérification NSS, indépendant du nombre d'identifiants du profil.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
from pathlib import Path

from chocoscan import filecrack
from chocoscan.registry import extra_path

MARK_FILE = "CHOCOSCAN_CRACKED"
MARK_HASH = "CHOCOSCAN_CRACKED_HASH"
MARK_FIREFOX = "CHOCOSCAN_FIREFOX_CRACKED"
NO_PASSWORD = ("0 password hash", "password hashes cracked", "no password hashes")


def add_parsers(sub) -> None:
    p = sub.add_parser("crack-file", help="Casse un fichier protégé (clé SSH, .zip, KeePass, Office, PDF, LUKS…) avec john")
    p.add_argument("--file", required=True, help="Fichier protégé (butin du workspace)")
    p.add_argument("--wordlist", required=True)
    p.add_argument("--rules", default="", help="Règles john (ex. best64)")
    p.add_argument("--kind", default="", help="Force le type au lieu de le détecter (ex. veracrypt, indétectable par nature)")
    p.set_defaults(func=cmd_crack_file)

    p2 = sub.add_parser("crack-hash", help="Lance john sur un fichier de hashes (formats que hashcat ne gère pas)")
    p2.add_argument("--hashfile", required=True)
    p2.add_argument("--wordlist", required=True)
    p2.add_argument("--rules", default="", help="Règles john (ex. best64)")
    p2.set_defaults(func=cmd_crack_hash)

    p3 = sub.add_parser("firefox-crack", help="Casse le Primary Password d'un profil Firefox (key4.db/key3.db)")
    p3.add_argument("--file", required=True, help="key4.db ou key3.db (butin du workspace)")
    p3.add_argument("--wordlist", required=True)
    p3.set_defaults(func=cmd_firefox_crack)


def _john(path_env: str | None) -> str:
    john = shutil.which("john", path=path_env)
    if not john:
        sys.exit("john n'est pas installé")
    return john


def _run_john(john: str, hashfile: Path, wordlist: str, rules: str) -> None:
    argv = [john]
    if rules:
        argv.append(f"--rules={rules}")
    argv += [f"--wordlist={wordlist}", str(hashfile)]
    print(f"$ {' '.join(argv)}", flush=True)
    try:
        subprocess.run(argv)
    except KeyboardInterrupt:
        pass


def _show(john: str, hashfile: Path) -> str:
    show = subprocess.run([john, "--show", str(hashfile)], capture_output=True,
                           text=True, encoding="utf-8", errors="replace")
    return show.stdout


def _shown_password(shown: str, source: str) -> str:
    """
    Mot de passe d'une ligne de « john --show » (« login:motdepasse[:champs suivants] »), « : »
    compris. `source` : la ligne « login:hash[:champs suivants] » donnée à john, dont il recopie la fin.
    """
    rest = shown.partition(":")[2]
    fields = source.split(":", 2)
    tail = f":{fields[2]}" if len(fields) > 2 else ""
    if not tail:
        return rest
    return rest[:-len(tail)] if rest.endswith(tail) else rest.split(":")[0]


def cmd_crack_file(args) -> None:
    path = Path(args.file)
    if not path.is_file():
        sys.exit(f"Fichier introuvable : {args.file}")

    forced = (getattr(args, "kind", "") or "").strip().lower()
    if forced:
        if forced not in filecrack.KINDS:
            sys.exit(f"Type inconnu : {forced} (attendu : {', '.join(filecrack.KINDS)})")
        kind = forced
        print(f"$ type forcé : {filecrack.label(kind)}", flush=True)
    else:
        kind = filecrack.detect_kind(path)
        if kind is None:
            sys.exit("Type de fichier non reconnu (clé SSH, .zip, KeePass, Office, PDF, LUKS attendus — "
                      "sinon force le type avec --kind, ex. veracrypt)")
        print(f"$ type détecté : {filecrack.label(kind)}", flush=True)

    path_env = extra_path()
    converter = filecrack.find_converter(kind, path_env)
    if not converter:
        names = "/".join(filecrack.converter_names(kind))
        sys.exit(f"{names} n'est pas installé (fourni par john en version « jumbo », ex. Kali)")

    conv_argv = [converter, str(path)]
    print(f"$ {' '.join(conv_argv)}", flush=True)
    conv = subprocess.run(conv_argv, capture_output=True, text=True, encoding="utf-8", errors="replace")
    hash_text = conv.stdout.strip()
    if not hash_text or "$" not in hash_text:
        sys.exit(f"{Path(converter).name} n'a trouvé aucun hash à casser "
                  f"({conv.stderr.strip() or 'le fichier est peut-être déjà en clair'})")

    hashfile = path.with_name(path.name + ".john-hash")
    hashfile.write_text(conv.stdout, encoding="utf-8")

    john = _john(path_env)
    _run_john(john, hashfile, args.wordlist, args.rules)
    out = _show(john, hashfile)
    print(out, end="" if out.endswith("\n") else "\n", flush=True)

    for line in out.splitlines():
        if ":" not in line or line.lower().startswith(NO_PASSWORD):
            continue
        login = line.partition(":")[0]
        source = next((s for s in hash_text.splitlines() if s.partition(":")[0] == login), "")
        password = _shown_password(line, source)
        if password:
            print(f"{MARK_FILE}:{kind}:{path.name}:{password}", flush=True)
            return
    print("Mot de passe non trouvé avec cette wordlist.", flush=True)


def cmd_crack_hash(args) -> None:
    path_env = extra_path()
    john = _john(path_env)
    src = Path(args.hashfile)
    if not src.is_file():
        sys.exit(f"Fichier de hashes introuvable : {args.hashfile}")

    # john --show affiche « ? » comme identifiant pour un fichier sans colonne « login »
    # (le cas courant ici : un hash par ligne, écrit par le bouton « Casser » des Identifiants) :
    # impossible de relier ensuite le mot de passe cassé à SON hash. On préfixe chaque ligne avec
    # son numéro (un identifiant que john accepte comme login) pour retrouver le hash d'origine.
    lines = [l for l in src.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
    hashfile = src.with_name(src.name + ".indexed")
    hashfile.write_text("".join(f"{i}:{line}\n" for i, line in enumerate(lines)), encoding="utf-8")

    _run_john(john, hashfile, args.wordlist, args.rules)
    out = _show(john, hashfile)
    print(out, end="" if out.endswith("\n") else "\n", flush=True)

    found = False
    for line in out.splitlines():
        if ":" not in line or line.lower().startswith(NO_PASSWORD):
            continue
        idx_s = line.partition(":")[0]
        if not (idx_s.isdigit() and int(idx_s) < len(lines)):
            continue
        idx = int(idx_s)
        password = _shown_password(line, f"{idx}:{lines[idx]}")
        if password:
            print(f"{MARK_HASH}:{lines[idx]}:{password}", flush=True)
            found = True
    if not found:
        print("Aucun mot de passe cassé avec cette wordlist.", flush=True)


def cmd_firefox_crack(args) -> None:
    from chocoscan import nsscrypt
    path = Path(args.file)
    if not path.is_file():
        sys.exit(f"Fichier introuvable : {args.file}")
    wordlist = Path(args.wordlist)
    if not wordlist.is_file():
        sys.exit(f"Wordlist introuvable : {args.wordlist}")
    kind = nsscrypt.classify(path)
    if kind not in ("key4", "key3"):
        sys.exit(f"{path.name} n'est pas reconnu comme key4.db ou key3.db")
    print(f"$ type détecté : {'key4.db (profil récent)' if kind == 'key4' else 'key3.db (vieux profil)'}", flush=True)
    start = last = time.monotonic()

    def progress(done: int) -> None:
        nonlocal last
        now = time.monotonic()
        if now - last >= 10:
            last = now
            print(f"  {done} mots essayés ({done / (now - start):.0f}/s)", flush=True)

    try:
        found = nsscrypt.crack_wordlist(path, wordlist, progress)
    except nsscrypt.UnrecognizedProfile as e:
        sys.exit(str(e))
    if found is None:
        print("Primary Password non trouvé avec cette wordlist.", flush=True)
        return
    print(f"{MARK_FIREFOX}:{path.name}:{found}", flush=True)
