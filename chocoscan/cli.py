"""Point d'entrée : `chocoscan gui`, `chocoscan tools`."""

from __future__ import annotations

import argparse
import secrets
import sys
import webbrowser

from rich.console import Console
from rich.table import Table

from chocoscan import __version__
from chocoscan.registry import load_registry

console = Console()


def cmd_gui(args) -> None:
    import uvicorn

    from chocoscan.server import create_app

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        console.print("[bold red]⚠ Le serveur lance des commandes sur ta machine.[/] "
                      f"L'exposer sur {args.host} le rend accessible depuis le réseau "
                      "(protégé uniquement par le jeton).")
    token = secrets.token_urlsafe(24)
    url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '::') else args.host}:{args.port}/#t={token}"
    console.print(f"[bold #5b8bd6]ChocoScan {__version__}[/] → [link={url}]{url}[/link]")
    if not args.no_browser:
        webbrowser.open(url)
    uvicorn.run(create_app(token), host=args.host, port=args.port, log_level="warning")


def cmd_tools(args) -> None:
    reg = load_registry()
    table = Table(title="Outils disponibles")
    for col in ("Phase", "Outil", "Binaire", "Installé"):
        table.add_column(col)
    for t in reg.tools.values():
        table.add_row(reg.phases[t.phase], t.name, t.needs,
                      "[green]oui[/]" if t.installed else "[red]non[/]")
    console.print(table)

    from chocoscan import toolinstall
    specs = toolinstall.load_specs()
    missing = {t.needs: t for t in reg.tools.values() if not t.installed}
    apt = sorted({toolinstall.spec_for(t, specs).get("apt") for t in missing.values()} - {None})
    if apt:
        console.print("\n[bold]Installer ce qui manque[/] (Kali / Debian) :")
        console.print(f"  sudo apt install -y {' '.join(apt)}", soft_wrap=True, highlight=False)
    other = [(n, toolinstall.methods_for(t, specs)) for n, t in missing.items() if not toolinstall.spec_for(t, specs).get("apt")]
    for name, methods in other:
        console.print(f"  {name} : " + (methods[0]["command"] if methods else "pas de méthode connue"), highlight=False)
    if missing:
        console.print("[dim]Ou depuis l'interface : bouton « Installer » sur la carte de l'outil.[/]")


def main(argv: list[str] | None = None) -> None:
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

    args = p.parse_args(argv)
    if not args.cmd:
        args = p.parse_args(["gui", *(argv if argv is not None else sys.argv[1:])])
    args.func(args)
