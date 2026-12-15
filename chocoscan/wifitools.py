"""
Outil intégré « chocoscan wifi-pmkid » : capture le PMKID/handshake d'UN point d'accès
avec hcxdumptool, en le limitant à ce BSSID par un filtre BPF.

Pourquoi un intermédiaire : hcxdumptool écoute tout un canal. Pour rester dans le
périmètre autorisé, on compile un filtre BPF « wlan addr3 <BSSID> » (le point d'accès
visé seulement) et on le passe à hcxdumptool. Lancé comme un job, donc jamais de shell.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

from chocoscan.wifi import IFACE_RE, band, norm_mac


def add_parsers(sub) -> None:
    p = sub.add_parser("wifi-pmkid", help="Capture PMKID/handshake d'un seul AP (hcxdumptool, filtré sur le BSSID)")
    p.add_argument("--iface", required=True)
    p.add_argument("--bssid", required=True)
    p.add_argument("--channel", required=True)
    p.add_argument("-o", "--out", required=True)
    p.add_argument("--passive", action="store_true", help="ne transmet rien (--silent)")
    p.set_defaults(func=cmd_pmkid)


def cmd_pmkid(args) -> None:
    bssid = norm_mac(args.bssid)
    if not IFACE_RE.match(args.iface):
        sys.exit("Interface Wi-Fi invalide")
    if len(bssid) != 17 or any(c not in "0123456789ABCDEF:" for c in bssid):
        sys.exit("BSSID invalide")
    if not args.channel.isdigit():
        sys.exit("Canal invalide")
    mac = bssid.replace(":", "")

    hcx = _which("hcxdumptool")
    if not hcx:
        sys.exit("hcxdumptool n'est pas installé")
    with tempfile.TemporaryDirectory() as tmp:
        bpf = Path(tmp) / "scope.bpf"
        # hcxdumptool compile lui-même le filtre : un seul AP (adresse 3 = BSSID)
        comp = subprocess.run([hcx, f"--bpfc=wlan addr3 {mac}"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if comp.returncode != 0 or not comp.stdout.strip():
            sys.exit(f"Filtre BPF refusé : {comp.stderr.strip() or comp.stdout.strip()}")
        bpf.write_text(comp.stdout, encoding="utf-8")
        argv = [hcx, "-i", args.iface, "-w", f"{args.out}.pcapng", "-c", band(args.channel),
                f"--bpf={bpf}", "--rds=1"]
        if args.passive:
            argv.append("--silent")
        print(f"$ {' '.join(argv)}  (limité à {bssid})", flush=True)
        try:
            subprocess.run(argv)
        except KeyboardInterrupt:
            pass


def _which(name: str) -> str | None:
    import shutil

    from chocoscan.registry import extra_path
    return shutil.which(name, path=extra_path())
