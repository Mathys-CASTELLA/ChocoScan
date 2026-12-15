"""Point d'entrée : `chocoscan gui`, `chocoscan tools`, et les jobs bug bounty `chocoscan js` / `burp` / `ab` / `leads`."""

from __future__ import annotations

import argparse
import os
import secrets
import socket
import sys
import webbrowser

from rich.console import Console
from rich.table import Table

from chocoscan import __version__
from chocoscan.registry import load_registry

console = Console()


def port_free(host: str, port: int) -> str:
    """'' si on peut écouter sur host:port, sinon la raison (port pris, adresse inconnue…)."""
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


def gui_url(host: str, port: int, token: str) -> str:
    shown = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    if ":" in shown:                                  # IPv6 : http://[::1]:8000
        shown = f"[{shown}]"
    return f"http://{shown}:{port}/#t={token}"


def cmd_gui(args) -> None:
    import uvicorn

    from chocoscan.server import create_app

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        console.print("[bold red]⚠ Le serveur lance des commandes sur ta machine.[/] "
                      f"L'exposer sur {args.host} le rend accessible depuis le réseau "
                      "(protégé uniquement par le jeton).")
    # Avant d'ouvrir le navigateur : sinon il tombe sur l'autre programme qui a le port
    # (souvent un ChocoScan déjà lancé, avec un autre jeton → « Accès refusé »).
    problem = port_free(args.host, args.port)
    if problem:
        console.print(f"[bold red]Impossible d'écouter sur {args.host}:{args.port} : {problem}.[/] "
                      f"ChocoScan tourne peut-être déjà. Choisis un autre port : "
                      f"chocoscan gui --port {args.port + 1}")
        sys.exit(1)
    token = secrets.token_urlsafe(24)
    url = gui_url(args.host, args.port, token)
    console.print(f"[bold #5b8bd6]ChocoScan {__version__}[/] → [link={url}]{url}[/link]")
    if not args.no_browser:
        webbrowser.open(url)
    uvicorn.run(create_app(token, host=args.host, port=args.port), host=args.host, port=args.port, log_level="warning")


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
    apt = sorted({toolinstall.spec_for(t, specs).get("apt") for t in missing.values()} - {None})
    if apt and winsupport.WINDOWS:
        console.print("\n[bold]Outils sans version Windows[/] : dans Kali (WSL2), depuis PowerShell :")
        if not winsupport.distro_installed():
            console.print(f"  {winsupport.INSTALL_CMD}   [dim](administrateur, une seule fois)[/]", highlight=False)
        console.print(f"  {winsupport.apt_command(apt)}", soft_wrap=True, highlight=False)
    elif apt:
        console.print("\n[bold]Installer ce qui manque[/] (Kali / Debian) :")
        console.print(f"  sudo apt install -y {' '.join(apt)}", soft_wrap=True, highlight=False)
    other = [(n, toolinstall.methods_for(t, specs)) for n, t in missing.items() if not toolinstall.spec_for(t, specs).get("apt")]
    for name, methods in other:
        console.print(f"  {name} : " + (methods[0]["command"] if methods else "pas de méthode connue"), highlight=False)
    if anything:
        console.print("[dim]Ou depuis l'interface : bouton « Installer » sur la carte de l'outil.[/]")


def main(argv: list[str] | None = None) -> None:
    if os.name == "nt":   # Windows : sortie redirigée en cp1252, les accents et les tableaux y plantent
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(prog="chocoscan", description="Boîte à outils de pentest avec interface web.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd")

    gui = sub.add_parser("gui", help="Lance l'interface web (par défaut)")
    gui.add_argument("--host", default="127.0.0.1")
    gui.add_argument("--port", type=int, default=8000)
    gui.add_argument("--no-browser", action="store_true")
    gui.set_defaults(func=cmd_gui)

    tools = sub.add_parser("tools", help="Liste les outils et vérifie lesquels sont installés")
    tools.set_defaults(func=cmd_tools)

    from chocoscan import webtools
    webtools.add_parsers(sub)              # chocoscan js / chocoscan burp (lancés comme des jobs)
    from chocoscan import manualtests
    manualtests.add_parsers(sub)           # chocoscan ab / chocoscan leads (aides au test manuel)
    from chocoscan import wifitools
    wifitools.add_parsers(sub)             # chocoscan wifi-pmkid (hcxdumptool limité à un BSSID)
    from chocoscan import cloudtools
    cloudtools.add_parsers(sub)            # chocoscan cloud-recon / cloud-whoami / cloud-pacu
    from chocoscan import osinttools
    osinttools.add_parsers(sub)            # chocoscan osint-mail (MX / SPF / DMARC)

    args = p.parse_args(argv)
    if not args.cmd:
        args = p.parse_args(["gui", *(argv if argv is not None else sys.argv[1:])])
    args.func(args)
