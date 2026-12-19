"""
Extensions de fuzzing selon la techno du site.

Sur IIS, chercher des .php ne trouve rien et rate les .aspx ; sur Tomcat ce sont les
.jsp / .do / .action. Les outils de fuzzing (ffuf-dirs, gobuster-dir, feroxbuster) ont
un groupe d'options « ext » : on coche celle qui colle à ce que nmap, WhatWeb ou webver
ont vu sur le même hôte et port. Les arguments restent ceux du YAML (rien de calculé
ne va dans la commande) : on ne fait que choisir une case.
"""

from __future__ import annotations

import re

from chocoscan.webapps import host_port

GROUP = "ext"
# profil -> id de l'option dans tools.yaml
OPTION = {"aspx": "ext_aspx", "java": "ext_java", "php": "ext"}
LABEL = {"aspx": "IIS / ASP.NET", "java": "Java (Tomcat, JBoss…)", "php": "PHP"}

# Motifs sur le nom d'appli (WebApp.name) ou le produit nmap, par ordre de priorité
SIGNS: list[tuple[str, re.Pattern]] = [
    ("aspx", re.compile(r"\bIIS\b|asp\.net|sharepoint|exchange|outlook web", re.I)),
    ("java", re.compile(r"tomcat|coyote|jetty|jboss|wildfly|weblogic|glassfish|websphere|resin", re.I)),
    ("php", re.compile(r"\bphp|wordpress|drupal|joomla|moodle|nextcloud|roundcube|craft cms|"
                       r"apache httpd|apache$|lighttpd", re.I)),
]


def profile(state, url: str) -> tuple[str, str]:
    """(profil, d'où il vient) pour l'URL : aspx | java | php, ou ("", "") si rien n'est connu."""
    if not url:
        return "", ""
    host, port = host_port(url)
    seen: list[tuple[str, str]] = []           # (texte à tester, source lisible)
    # box.htb, son IP et les noms d'hôte (rdp-ntlm-info, ssl-cert, vhosts…) liés à la même IP
    same = {x.lower() for x in (getattr(state, "domain", ""), getattr(state, "target", "")) if x}
    hostnames = getattr(state, "hostnames", []) or []
    host_ips = {h.ip.lower() for h in hostnames if h.name.lower() == host}
    if host in same:
        same |= {h.name.lower() for h in hostnames if h.ip.lower() in same}
        same |= {h.ip.lower() for h in hostnames if h.name.lower() in same}
    same_for_host = {host} | host_ips | {h.name.lower() for h in hostnames if h.ip.lower() in host_ips or h.ip.lower() == host}
    if host in same or (host_ips & same):
        same_for_host |= same

    def matches_host(other: str) -> bool:
        o = (other or "").lower()
        return not o or o in same_for_host

    for a in getattr(state, "webapps", []):
        if a.port == port and matches_host(a.host):
            seen.append((a.name, f"{a.name} ({a.source or 'web'})"))
    for s in getattr(state, "services", []):
        if s.port == port and s.product and matches_host(s.host):
            seen.append((s.product, f"{s.product} (nmap port {s.port})"))
    for prof, rx in SIGNS:
        for text, source in seen:
            if rx.search(text):
                return prof, source
    return "", ""


def suggest(tool, state, url: str) -> dict | None:
    """Option d'extensions à cocher pour cet outil et cette URL, avec la raison, ou None."""
    ids = {o["id"] for o in tool.options if o.get("group") == GROUP}
    if not ids:
        return None
    prof, source = profile(state, url)
    opt = OPTION.get(prof)
    if opt not in ids:
        return None
    return {"option": opt, "group": GROUP, "profile": prof,
            "reason": f"Techno détectée : {source} → extensions {LABEL[prof]}"}


def auto_options(tool, state, url: str, chosen: list[str] | None) -> list[str] | None:
    """
    Options d'un lancement sans choix explicite (playbook, API sans « options ») :
    les défauts de l'outil, plus l'extension qui colle à la techno. Un choix explicite ne bouge pas.
    """
    if chosen is not None:
        return chosen
    s = suggest(tool, state, url)
    if not s:
        return None
    base = [o["id"] for o in tool.options if o["default"] and o.get("group") != GROUP]
    return base + [s["option"]]
