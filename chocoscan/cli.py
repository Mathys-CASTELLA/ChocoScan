"""Point d'entrée : `chocoscan gui`, `chocoscan tools`, et les jobs bug bounty `chocoscan js` / `burp` / `ab` / `leads`."""

from __future__ import annotations

import argparse
import os
import secrets
import shlex
import signal
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path

from rich.console import Console
from rich.table import Table

from chocoscan import version
from chocoscan.registry import load_registry

console = Console()


def port_free(host: str, port: int) -> str:
    """'' si on peut écouter sur host:port, sinon la raison (port pris, adresse inconnue…)."""
    if not (1 <= int(port) <= 65535):
        return f"port {port} invalide (1 à 65535)"
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        return f"adresse {host} inconnue ({e.strerror})"
    family, _, _, _, addr = infos[0]
    with socket.socket(family, socket.SOCK_STREAM) as s:
        if os.name != "nt":   # sous Windows, SO_REUSEADDR laisse se lier à un port déjà pris
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)   # comme uvicorn
        try:
            s.bind(addr)
        except OSError as e:
            if e.errno in (48, 98, 10048) or getattr(e, "winerror", 0) == 10048:
                return "déjà utilisé"
            if getattr(e, "winerror", 0) == 10013:   # plage de ports réservée (Hyper-V, WSL, Docker)
                return "réservé par Windows (netsh interface ipv4 show excludedportrange protocol=tcp)"
            return e.strerror or str(e)
    return ""


def port_owner(port: int) -> tuple[int, list[str]]:
    """(PID, commande) du programme qui écoute sur ce port, lus dans /proc. (0, []) si on ne peut pas le savoir :
    Windows, macOS, ou programme d'un autre compte."""
    sockets = set()
    for table in ("tcp", "tcp6"):
        try:
            rows = Path(f"/proc/net/{table}").read_text().splitlines()[1:]
        except OSError:
            continue
        for row in map(str.split, rows):
            if row[3] == "0A" and int(row[1].rpartition(":")[2], 16) == port:      # 0A : en écoute
                sockets.add(f"socket:[{row[9]}]")
    for pid in sorted(int(d) for d in os.listdir("/proc") if d.isdigit()) if sockets else ():
        try:
            if any(os.readlink(f"/proc/{pid}/fd/{fd}") in sockets for fd in os.listdir(f"/proc/{pid}/fd")):
                return pid, Path(f"/proc/{pid}/cmdline").read_text(errors="replace").rstrip("\0").split("\0")
        except OSError:                                    # terminé entre-temps, ou d'un autre compte
            continue
    return 0, []


def busy_port(host: str, port: int) -> list[str]:
    """Le port est pris : quoi faire, ligne par ligne. Si c'est un ChocoScan resté ouvert (souvent après une mise
    à jour), propose de le fermer ; [] une fois le port libéré."""
    another = f"Pour prendre un autre port : chocoscan gui --port {port + 1}"
    pid, argv = port_owner(port)
    if not pid:
        close = [f"Pour fermer le programme qui l'occupe : sudo fuser -k -TERM {port}/tcp"] if sys.platform == "linux" else []
        return ["ChocoScan tourne peut-être déjà.", *close, another]
    # « python …/bin/chocoscan [gui] » ou « python -m chocoscan [gui] », pas « chocoscan ssrf-listen »
    at = next((i for i, arg in enumerate(argv[:3]) if Path(arg).name == "chocoscan"), None)
    if at is None or (argv[at + 1:] or ["gui"])[0] != "gui":
        return [f"Il est pris par : {shlex.join(argv)[:200]}", f"Pour fermer ce programme : kill {pid}", another]
    if sys.stdin.isatty():
        try:
            reply = console.input("Un ChocoScan est déjà ouvert sur ce port. Le fermer et ouvrir celui-ci ? "
                                  "Ses shells et scans en cours s'arrêteront. (o/N) ")
        except (EOFError, KeyboardInterrupt):
            reply = ""
        if reply.strip().lower() in ("o", "oui", "y", "yes"):
            os.kill(pid, signal.SIGTERM)
            for _ in range(100):
                if not port_free(host, port):
                    return []
                time.sleep(0.1)
            return [f"L'ancien ChocoScan ne se ferme pas. Pour le forcer : kill -9 {pid}"]
    return ["C'est un ChocoScan déjà ouvert.", f"Pour le fermer : kill {pid}", another]


def gui_url(host: str, port: int, token: str) -> str:
    shown = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    if ":" in shown:                                  # IPv6 : http://[::1]:8000
        shown = f"[{shown}]"
    return f"http://{shown}:{port}/#t={token}"


def can_open_browser() -> bool:
    """Sans écran (en SSH), Python lance lynx ou w3m : l'interface n'y marche pas, et le serveur attendrait
    qu'on le quitte pour démarrer."""
    return sys.platform != "linux" or any(os.environ.get(v) for v in ("DISPLAY", "WAYLAND_DISPLAY", "BROWSER"))


def cmd_gui(args) -> None:
    import uvicorn

    from chocoscan import toolinstall
    threading.Thread(target=toolinstall.prefetch, daemon=True).start()
    from chocoscan.server import create_app

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        console.print("[bold red]⚠ Le serveur lance des commandes sur ta machine.[/] "
                      f"L'exposer sur {args.host} le rend accessible depuis le réseau "
                      "(protégé uniquement par le jeton).")
    # Avant d'ouvrir le navigateur : sinon il tombe sur l'autre programme qui a le port
    # (souvent un ChocoScan déjà lancé, avec un autre jeton → « Accès refusé »).
    problem = port_free(args.host, args.port)
    advice = (busy_port(args.host, args.port) if problem == "déjà utilisé"
              else [f"Choisis un autre port : chocoscan gui --port {args.port + 1}"])
    if problem and advice:
        console.print(f"[bold red]Impossible d'écouter sur {args.host}:{args.port} : {problem}.[/]")
        for line in advice:
            console.print(line, markup=False, soft_wrap=True)       # une commande à copier reste sur une ligne
        sys.exit(1)
    token = secrets.token_urlsafe(24)
    url = gui_url(args.host, args.port, token)
    console.print(f"[bold #5b8bd6]ChocoScan {version.label()}[/] → [link={url}]{url}[/link]")
    app = create_app(token, host=args.host, port=args.port)
    if not args.no_browser and can_open_browser():
        webbrowser.open(url)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


def cmd_tools(args) -> None:
    from chocoscan import winsupport
    reg = load_registry()
    winsupport.prefetch(t.needs for t in reg.tools.values())   # Windows : un seul appel à Kali
    table = Table(title="Outils disponibles")
    for col in ("Phase", "Outil", "Binaire", "Installé"):
        table.add_column(col)
    for t in reg.tools.values():
        table.add_row(reg.phases[t.phase], t.name, t.needs,
                      ("[green]oui (Kali)[/]" if t.via_wsl else "[green]oui[/]") if t.installed else "[red]non[/]")
    console.print(table)

    from chocoscan import toolinstall
    specs = toolinstall.load_specs()
    missing = {t.needs: t for t in reg.tools.values() if not t.installed}
    anything = bool(missing)
    if winsupport.WINDOWS and missing:
        # Windows : la méthode native d'abord (winget, pipx, go, .exe), Kali pour le reste
        native = {n: [m for m in toolinstall.methods_for(t, specs) if m["kind"] != "apt"] for n, t in missing.items()}
        if any(native.values()):
            console.print("\n[bold]Installer ce qui manque, version Windows[/] :")
        for name, methods in native.items():
            if methods:          # de préférence une méthode dont l'outil (go, pipx, winget) est là
                pick = next((m for m in methods if m["available"]), methods[0])
                console.print(f"  {name} : {pick['command']}", soft_wrap=True, highlight=False)
        missing = {n: t for n, t in missing.items() if not native[n]}
    batch = toolinstall.missing_batch(missing.values(), specs)
    apt = batch["packages"] if batch else []
    if apt and winsupport.WINDOWS:
        console.print("\n[bold]Outils sans version Windows[/] : dans Kali (WSL2), depuis PowerShell :")
        if not winsupport.distro_installed():
            console.print(f"  {winsupport.INSTALL_CMD}   [dim](administrateur, une seule fois)[/]", highlight=False)
        console.print(f"  {winsupport.apt_command(apt)}", soft_wrap=True, highlight=False)
    elif apt:
        console.print("\n[bold]Installer ce qui manque[/] (Kali / Debian) :")
        console.print(f"  {batch['command']}", soft_wrap=True, highlight=False)
    # Le reste : sans paquet apt, ou absent des dépôts de cette distribution
    for name, t in missing.items():
        if toolinstall.spec_for(t, specs).get("apt") in apt:
            continue
        methods = [m for m in toolinstall.methods_for(t, specs) if m["kind"] != "apt"]
        pick = next((m for m in methods if m["available"]), methods[0] if methods else None)
        console.print(f"  {name} : " + ((pick["command"] or pick["package"]) if pick else "pas de méthode connue ici"),
                      soft_wrap=True, highlight=False)
    if anything:
        console.print("[dim]Ou depuis l'interface : bouton « Installer » sur la carte de l'outil.[/]")


def cmd_wordlists(args) -> None:
    from chocoscan import wordlists
    reg = load_registry()
    if args.download:
        ids = list(args.download)
        if "defaut" in ids:            # les 4 listes utilisées par défaut, si elles manquent (+ les autres ids)
            st = wordlists.status(reg.defaults)
            missing = [v["id"] for v in st["variables"].values() if v["id"] and not v["present"]]
            ids = list(dict.fromkeys(x for i in ids for x in (missing if i == "defaut" else [i])))
            if not ids:
                console.print("[green]Les wordlists par défaut sont déjà là.[/]")
                return
        wordlists._main(["download", *ids], handle_sigterm=True)
        return
    st = wordlists.status(reg.defaults)
    table = Table(title=f"Wordlists (téléchargées dans {st['dir']})")
    for col in ("Id", "Type", "Liste", "Taille", "Sur ta machine"):
        table.add_column(col)
    for it in st["items"]:
        where = "[green]oui[/]" if it["present"] else ("[yellow]à décompresser[/]" if it["gz"] else "[red]non[/]")
        table.add_row(it["id"], st["kinds"][it["kind"]], it["label"],
                      wordlists._fmt(it["size"]), where)
    console.print(table)
    missing = [v for v in st["variables"].values() if not v["present"]]
    if missing:
        console.print(f"\n{len(missing)} wordlist(s) par défaut absente(s). Pour les télécharger (sans sudo) :")
        console.print("  chocoscan wordlists --download defaut", highlight=False)
    console.print("[dim]Une seule : chocoscan wordlists --download <id>. Ou depuis l'interface, fenêtre de lancement d'un outil.[/]")


def cmd_session(args) -> None:
    """Sauvegarder / lister / restaurer / importer une session, sans ouvrir l'interface."""
    import time
    from pathlib import Path
    from chocoscan import sessions
    from chocoscan.workspace import Workspace
    try:
        if args.action == "sauver":
            ws = Workspace(args.cible)
            m = sessions.save(ws, args.nom or "")
            console.print(f"[green]Session sauvegardée[/] : {m['id']} ({m['label'] or 'sans nom'})", highlight=False)
        elif args.action == "liste":
            items = sessions.list_saves(args.cible) if args.cible else sessions.list_all()
            table = Table(title="Sessions sauvegardées")
            for col in ("Cible", "Id", "Nom", "Date", "Résultats", "Identifiants"):
                table.add_column(col, no_wrap=col in ("Id", "Date"))
            for m in items:
                c = m.get("counts", {})
                table.add_row(m["workspace"], m["id"], m.get("label") or "", time.strftime(
                    "%d/%m/%Y %H:%M", time.localtime(float(m.get("ts") or 0))),
                    str(c.get("findings", 0)), str(c.get("creds", 0)))
            console.print(table)
        elif args.action == "restaurer":
            if not args.id:
                raise SystemExit("Indique l'id de la sauvegarde (chocoscan session liste <cible>)")
            r = sessions.restore(args.cible, args.id, args.vers or "")
            console.print(f"[green]Restaurée dans {r['name']}[/]"
                          + (f" (état précédent gardé : {r['backup']})" if r["backup"] else ""), highlight=False)
            if not args.vers:
                console.print("[dim]Si l'interface tourne avec des jobs sur cette cible, arrête-les d'abord.[/]")
        elif args.action == "importer":
            if not args.cible:
                raise SystemExit("Indique le chemin de l'archive .zip à importer")
            arc = Path(args.cible)
            if arc.is_dir():
                raise SystemExit(f"Archive attendue, dossier reçu : {arc}")
            r = sessions.import_archive(arc, args.vers or "")
            console.print(f"[green]Session importée dans la cible {r['name']}[/]", highlight=False)
    except KeyError:
        raise SystemExit("Sauvegarde introuvable")
    except (ValueError, FileExistsError, FileNotFoundError, OSError) as e:
        raise SystemExit(str(e))


def cmd_shell(args) -> None:
    """Attache un REPL interactif (ou exécute --cmd) sur un job de shell ChocoScan via l'API."""
    import json
    import urllib.error
    import urllib.parse
    import urllib.request

    base = (args.url or os.environ.get("CHOCOSCAN_URL") or "http://127.0.0.1:8000").rstrip("/")
    token = args.token or os.environ.get("CHOCOSCAN_TOKEN") or ""
    if not token:
        raise SystemExit("Jeton requis : passe --token <T> ou exporte CHOCOSCAN_TOKEN")
    ws = urllib.parse.quote(args.ws, safe="")
    job = urllib.parse.quote(args.job, safe="")
    endpoint = f"{base}/api/workspaces/{ws}/shells/{job}/exec"

    def run_one(cmd: str) -> dict:
        req = urllib.request.Request(
            endpoint,
            data=json.dumps({"cmd": cmd, "timeout": args.timeout}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Token": token},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=args.timeout + 10) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            msg = e.read().decode("utf-8", errors="replace")
            raise SystemExit(f"Erreur API ({e.code}) : {msg}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise SystemExit(f"Serveur ChocoScan injoignable ({base}) : {getattr(e, 'reason', e)}")

    if args.cmd_text:
        res = run_one(args.cmd_text)
        if res.get("stdout"):
            print(res["stdout"])
        if res.get("timed_out"):
            console.print(f"[yellow]Timeout après {args.timeout}s (sortie partielle ci-dessus).[/]")
            sys.exit(124)
        if not res.get("ok"):
            sys.exit(1)
        return

    console.print(f"[bold #5b8bd6]Attaché au shell {args.job}[/] (workspace {args.ws}) — tape [bold]exit[/] ou Ctrl+D pour détacher.")
    while True:
        try:
            line = input(f"chocoscan:{args.job}> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line in ("exit", "quit", ":q"):
            break
        res = run_one(line)
        if res.get("stdout"):
            print(res["stdout"])
        if res.get("timed_out"):
            console.print(f"[yellow]Timeout ({args.timeout}s)[/]")
        if res.get("closed"):
            console.print("[red]Session fermée.[/]")
            break


def main(argv: list[str] | None = None) -> None:
    if os.name == "nt":   # Windows : sortie redirigée en cp1252, les accents et les tableaux y plantent
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(prog="chocoscan", description="Boîte à outils de pentest avec interface web.")
    p.add_argument("--version", action="version", version=version.label())
    sub = p.add_subparsers(dest="cmd")

    gui = sub.add_parser("gui", help="Lance l'interface web (par défaut)")
    gui.add_argument("--host", default="127.0.0.1")
    gui.add_argument("--port", type=int, default=8000)
    gui.add_argument("--no-browser", action="store_true")
    gui.set_defaults(func=cmd_gui)

    tools = sub.add_parser("tools", help="Liste les outils et vérifie lesquels sont installés")
    tools.set_defaults(func=cmd_tools)

    wl = sub.add_parser("wordlists", help="Liste les wordlists connues et télécharge celles qui manquent")
    wl.add_argument("--download", nargs="+", metavar="ID", help="ids à télécharger, ou « defaut » pour les listes par défaut")
    wl.set_defaults(func=cmd_wordlists)

    se = sub.add_parser("session", help="Sauvegarde, liste, restaure ou importe une session (point de reprise d'une cible)")
    se.add_argument("action", choices=["sauver", "liste", "restaurer", "importer"])
    se.add_argument("cible", nargs="?", default="", help="nom de la cible (ou chemin du .zip pour « importer »)")
    se.add_argument("id", nargs="?", default="", help="id de la sauvegarde (pour « restaurer »)")
    se.add_argument("-m", "--nom", help="nom de la sauvegarde (« avant le privesc »)")
    se.add_argument("--vers", help="restaurer / importer dans une nouvelle cible de ce nom")
    se.set_defaults(func=cmd_session)

    sh = sub.add_parser("shell", help="Attache un REPL interactif (ou exécute --cmd) sur un job de shell actif")
    sh.add_argument("job", help="identifiant du job de shell (ex : 20261218-...-listener-ab12)")
    sh.add_argument("--ws", required=True, help="nom du workspace")
    sh.add_argument("--url", default="", help="URL du serveur ChocoScan (défaut : $CHOCOSCAN_URL ou http://127.0.0.1:8000)")
    sh.add_argument("--token", default="", help="jeton API (défaut : $CHOCOSCAN_TOKEN)")
    sh.add_argument("--cmd", dest="cmd_text", default="", help="exécute une commande unique et affiche sa sortie")
    sh.add_argument("--timeout", type=float, default=15.0, help="délai max par commande en secondes (défaut : 15)")
    sh.set_defaults(func=cmd_shell)

    from chocoscan import update
    update.add_parsers(sub)                # chocoscan update (depuis le clone ou GitHub)
    from chocoscan import webtools
    webtools.add_parsers(sub)              # chocoscan js / chocoscan burp (lancés comme des jobs)
    from chocoscan import webapps
    webapps.add_parsers(sub)               # chocoscan webver (version des applis web, pour leurs CVE)
    from chocoscan import manualtests
    manualtests.add_parsers(sub)           # chocoscan ab / chocoscan leads (aides au test manuel)
    from chocoscan import webprobe
    webprobe.add_parsers(sub)              # chocoscan webprobe (tests web guidés)
    from chocoscan import webupload
    webupload.add_parsers(sub)             # chocoscan upload-probe (contournement de filtre d'upload)
    from chocoscan import graphql
    graphql.add_parsers(sub)               # chocoscan graphql-probe (introspection, batching)
    from chocoscan import wifitools
    wifitools.add_parsers(sub)             # chocoscan wifi-pmkid (hcxdumptool limité à un BSSID)
    from chocoscan import cloudtools
    cloudtools.add_parsers(sub)            # chocoscan cloud-recon / cloud-whoami / cloud-pacu
    from chocoscan import osinttools
    osinttools.add_parsers(sub)            # chocoscan osint-mail (MX / SPF / DMARC)
    from chocoscan import sitewords
    sitewords.add_parsers(sub)             # chocoscan site-words (mots propres au site, pour la wordlist sur mesure)
    from chocoscan import cracktools
    cracktools.add_parsers(sub)            # chocoscan crack-file / crack-hash (ssh2john, zip2john, keepass2john + john)
    from chocoscan import kerberos_clock
    kerberos_clock.add_parsers(sub)        # chocoscan clock-check (écart d'horloge avec le DC, NTP UDP/123)
    from chocoscan import smbtools
    smbtools.add_parsers(sub)              # chocoscan smb-grab (rapatrie les fichiers d'un partage SMB)
    from chocoscan import rsynctools
    rsynctools.add_parsers(sub)            # chocoscan rsync-grab (copie un module rsync dans loot/)
    from chocoscan import docsecrets
    docsecrets.add_parsers(sub)            # chocoscan secrets (mots de passe dans un dossier : texte, Word, PDF…)
    from chocoscan import filescan
    filescan.add_parsers(sub)              # chocoscan file-scan (capture, image, programme, archive : lu, jamais exécuté)
    from chocoscan import ssrf
    ssrf.add_parsers(sub)                  # chocoscan ssrf-listen (écoute SSRF / injections aveugles)
    from chocoscan import defaultcreds
    defaultcreds.add_parsers(sub)          # chocoscan default-creds-http (Basic Auth, ex. Tomcat Manager)

    args = p.parse_args(argv)
    if not args.cmd:
        args = p.parse_args(["gui", *(argv if argv is not None else sys.argv[1:])])
    args.func(args)
