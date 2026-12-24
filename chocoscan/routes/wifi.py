"""Wi-Fi."""
from __future__ import annotations

import re
from pathlib import Path

from fastapi import FastAPI, HTTPException

from chocoscan import wifi
from chocoscan.routes.context import Context


def register(app: FastAPI, ctx: Context) -> None:
    api, ws_or_404 = ctx.api, ctx.ws_or_404

    # ── Wi-Fi ─────────────────────────────────────────────────────────────────
    @app.get("/api/workspaces/{name}/wifi", dependencies=[api])
    def wifi_view(name: str):
        """Réseaux connus + ceux du scan en cours (CSV d'airodump-ng relu à chaque appel)."""
        ws = ws_or_404(name)
        st = ws.load()
        live = []
        csv_file = wifi.latest_csv(ws.jobs_dir) if ws.jobs_dir.exists() else None
        if csv_file is not None:
            try:
                live = wifi.parse_airodump_csv(csv_file.read_text(errors="replace", encoding="utf-8"))
            except OSError:
                live = []
        if live:                       # scan en cours : le tableau (et le scope par ESSID) suit en direct
            st = ws.update(lambda s: wifi.merge_networks(s, live))
        networks = [dict(n) for n in st.wifi_networks]
        for n in networks:
            n["in_scope"] = wifi.bssid_allowed(st, n["bssid"]) or (n.get("essid", "") in st.wifi_scope and bool(n.get("essid")))
        return {"networks": networks[:wifi.MAX_NETWORKS], "scope": st.wifi_scope, "target": st.wifi_target,
                "captures": [{"path": c, "name": Path(c).name, "exists": Path(c).exists()} for c in st.wifi_captures]}

    @app.get("/api/wifi/subnet", dependencies=[api])
    def wifi_subnet(iface: str = "wlan0"):
        """Réseau de la carte une fois connectée (ex : 192.168.1.0/24), pour en faire une cible."""
        if not wifi.IFACE_RE.match(iface):
            raise HTTPException(400, "Interface invalide")
        import ipaddress
        import subprocess
        try:
            out = subprocess.run(["ip", "-o", "-4", "addr", "show", "dev", iface],
                                 capture_output=True, text=True, timeout=5, encoding="utf-8", errors="replace").stdout
        except (OSError, subprocess.TimeoutExpired):
            out = ""
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", out)
        if not m:
            raise HTTPException(404, f"{iface} n'a pas d'adresse IPv4 : connecte-toi d'abord au réseau")
        net = ipaddress.ip_interface(m.group(1)).network
        if net.prefixlen < 22:                       # trop grand pour un premier scan : on garde le /24
            net = ipaddress.ip_interface(f"{m.group(1).split('/')[0]}/24").network
        return {"iface": iface, "address": m.group(1), "subnet": str(net)}
