"""
Tableau de bord d'une cible : ce qui a été trouvé, l'avancement de chaque
phase, et les prochaines actions conseillées (règles simples, pas de magie).
"""

from __future__ import annotations

import time

from chocoscan import hostsfile
from chocoscan.cves import CONFIRMED, PROBABLE, VERIFY
from chocoscan.parsers.nmap import is_http, service_url
from chocoscan.workspace import FUZZ_SOURCES, SUSPICIOUS_DESC, linux_only, serves_domain

CATEGORIES = [
    # (id, libellé, noms de service, ports)
    ("web", "Web", ("http", "https", "ssl/http", "http-proxy", "http-alt"), {80, 443, 8000, 8080, 8443, 8888}),
    ("ad", "SMB / AD", ("microsoft-ds", "netbios-ssn", "ldap", "kerberos-sec", "msrpc", "kpasswd5",
                       "globalcatldap", "wsman"), {88, 135, 139, 389, 445, 464, 636, 3268, 3269, 5985, 5986}),
    ("remote", "Accès distant", ("ssh", "telnet", "ms-wbt-server", "vnc", "rdp"), {22, 23, 3389, 5900}),
    ("db", "Bases de données", ("mysql", "postgresql", "ms-sql-s", "oracle", "mongodb", "redis"),
     {1433, 1521, 3306, 5432, 6379, 27017}),
    ("mail", "Mail", ("smtp", "pop3", "imap", "submission", "imaps", "pop3s"), {25, 110, 143, 465, 587, 993, 995}),
    ("files", "Fichiers", ("ftp", "nfs", "rpcbind", "tftp", "mountd", "rsync"), {21, 69, 111, 873, 2049}),
]
ENUM_PORTS = {139, 445, 389, 636, 3268, 2049, 161}


def category(svc) -> str:
    name = (svc.name or "").lower()
    for cid, _, names, ports in CATEGORIES:
        if name in names or (cid == "web" and name.startswith("http")):
            return cid
    for cid, _, names, ports in CATEGORIES:
        if svc.port in ports:
            return cid
    return "other"

# Kerberos, LDAP, LDAPS, catalogue global : signes d'un contrôleur de domaine
AD_PORTS = {88, 389, 636, 3268, 3269}


def job_phase(job: dict, registry) -> str | None:
    tool = registry.tools.get(job.get("tool", ""))
    if tool:
        return tool.phase
    if str(job.get("tool", "")).startswith("check-"):
        return "exploits"
    return None


def build(state, jobs: list[dict], runs: list[dict], registry, news: dict | None = None,
          js_count: int = 0, machines: int = 0) -> dict:
    """`machines` : celles d'un réseau scanné qui n'ont pas encore leur cible."""
    cves = [f for f in state.findings if f.source == "cve"]
    reliable = [f for f in cves if f.confidence in (CONFIRMED, PROBABLE)]

    # ── Hôtes et ports ────────────────────────────────────────────────────────
    hosts: dict[str, dict] = {}
    by_port: dict[tuple, list] = {}
    for f in cves:
        by_port.setdefault((f.host, f.port), []).append(f)
    alive = set(state.urls)
    for s in state.services:
        h = hosts.setdefault(s.host, {"host": s.host, "ports": []})
        here = by_port.get((s.host, s.port), [])
        port_cves = [{"cve": f.cve, "confidence": f.confidence, "url": f.url, "kev": f.kev}
                     for f in here if f.confidence in (CONFIRMED, PROBABLE)]
        to_verify = len([f for f in here if f.confidence == VERIFY])
        h["ports"].append({
            "port": s.port, "protocol": s.protocol, "name": s.name, "product": s.product,
            "version": s.version, "category": category(s), "cves": port_cves, "cves_verify": to_verify,
            "urls": [u for u in (service_url(s, state.domain if serves_domain(state, s.host) else s.host),
                                   service_url(s, s.host))
                     if u in alive][:1] if is_http(s) else [],
        })

    # ── Avancement des phases ─────────────────────────────────────────────────
    linux = linux_only(state)
    phases = []
    for pid, label in registry.phases.items():
        pj = [j for j in jobs if job_phase(j, registry) == pid]
        if pid == "ad" and state.mode == "bounty" and not pj:
            continue                       # pas d'Active Directory en bug bounty
        if pid == "ad" and linux:
            continue                       # ni sur une cible Linux, même si l'énumération SMB a tourné
        if pid == "wifi" and not pj and (state.mode == "bounty" or not state.wifi_scope):
            continue                       # le Wi-Fi n'apparaît qu'une fois utilisé
        if pid == "cloud" and not pj and not state.cloud_scope:
            continue                       # le cloud aussi
        if pid == "osint" and not pj and not state.osint_scope:
            continue                       # et l'OSINT
        running = [j for j in pj if j["status"] == "running"]
        done = [j for j in pj if j["status"] == "done"]
        if running:
            status = "en cours"
        elif done:
            status = "fait"
        elif pid == "enum" and state.services and not ({s.port for s in state.services} & ENUM_PORTS):
            status = "rien à énumérer"
        elif pid == "ad" and state.services and not ({s.port for s in state.services} & AD_PORTS):
            status = "pas de domaine"
        else:
            status = "à faire"
        names = sorted({"Vérification de CVE" if str(j["tool"]).startswith("check-") else j["tool_name"]
                        for j in done})
        phases.append({"id": pid, "label": label, "status": status, "tools": names, "jobs": len(pj)})

    # ── Prochaines actions conseillées ────────────────────────────────────────
    actions = []
    ran = {j["tool"] for j in jobs if j["status"] in ("done", "running")}
    ports = {s.port for s in state.services}
    busy = any(r.get("status") == "running" for r in runs)

    if machines:
        actions.append({"label": "Créer une cible par machine",
                        "why": f"{machines} machines du réseau n'ont pas encore leur cible" if machines > 1
                        else "1 machine du réseau n'a pas encore sa cible",
                        "kind": "machines", "target": ""})
    if state.hostnames:
        etc = hostsfile.check(state)
        dom = etc["domain"]
        if dom and dom != state.domain:
            src = next(h.source for h in state.hostnames if h.name == dom)
            actions.append({"label": f"Utiliser le domaine {dom}",
                            "why": f"trouvé par {src}" + (f" (actuel : {state.domain})" if state.domain else ""),
                            "kind": "domain", "target": dom})
        if etc["missing"]:
            actions.append({"label": f"Ajouter {etc['missing']} nom(s) à /etc/hosts",
                            "why": ", ".join(etc["lines"])[:90], "kind": "hosts", "target": ""})

    bounty = state.mode == "bounty"
    if bounty:
        actions += bounty_actions(state, ran, jobs, js_count)
    elif not state.services:
        if "nmap-quick" not in ran and "nmap-full" not in ran:
            actions.append({"label": "Lancer la Recon complète", "why": "aucun service connu pour l'instant",
                            "kind": "playbook", "target": "recon-complete"})
        elif "nmap-full" not in ran:
            actions.append({"label": "Scanner tous les ports", "why": "rien dans le top 1000 : le service est peut-être sur un port haut",
                            "kind": "tool", "target": "nmap-full"})
    else:
        if state.urls and not ran & {"ffuf-dirs", "gobuster-dir", "feroxbuster"}:
            actions.append({"label": "Fuzzer les répertoires web", "why": f"{len(state.urls)} URL(s) jamais fuzzée(s)",
                            "kind": "tool", "target": "ffuf-dirs"})
        if state.domain and state.urls and "ffuf-vhosts" not in ran:
            actions.append({"label": "Chercher des vhosts", "why": f"domaine {state.domain} défini",
                            "kind": "tool", "target": "ffuf-vhosts"})
        if ports & ENUM_PORTS and not any(p["id"] == "enum" and p["status"] != "à faire" for p in phases):
            actions.append({"label": "Lancer l'énumération SMB" + ("" if linux else " / AD"),
                            "why": "ports SMB, LDAP, NFS ou SNMP ouverts",
                            "kind": "playbook", "target": "enum-smb-ad"})
        if ports & {88, 389, 3268} and not linux and not ran & {"kerbrute-users", "bloodhound", "asrep-roast"}:
            why = "Kerberos/LDAP ouverts : contrôleur de domaine"
            if not state.domain:
                why += " (définis d'abord le domaine)"
            actions.append({"label": "Lancer le playbook Active Directory", "why": why,
                            "kind": "playbook", "target": "active-directory"})
        if "nmap-full" not in ran:
            actions.append({"label": "Scanner tous les ports", "why": "nmap rapide ne voit que le top 1000",
                            "kind": "tool", "target": "nmap-full"})
    lookup = state.cve_lookup or {}
    versioned = [s for s in state.services if s.version]
    webapps = getattr(state, "webapps", None) or []
    if (versioned or webapps) and not lookup:
        n_src = len(versioned) + len(webapps)
        actions.append({"label": "Rechercher les CVE sur le NVD", "why": f"{n_src} service(s)/appli(s) identifié(s)",
                        "kind": "cves", "target": ""})
    elif lookup.get("status") in ("offline", "partial"):
        actions.append({"label": "Relancer la recherche de CVE", "why": lookup.get("message", "")[:90],
                        "kind": "cves", "target": ""})
    to_check = [f for f in cves if f.checkable and f.confidence in (PROBABLE, VERIFY)]
    if to_check:
        actions.append({"label": f"Vérifier {len(to_check)} CVE", "why": "confirmer avant d'exploiter",
                        "kind": "verify", "target": ""})
    confirmed = [f for f in cves if f.confidence == CONFIRMED]
    if confirmed and "listener" not in ran:
        actions.append({"label": "Préparer un listener et un reverse shell",
                        "why": f"{confirmed[0].cve} confirmée", "kind": "tab", "target": "access"})

    from chocoscan.workspace import all_users
    n_users = len(all_users(state))
    if n_users and 88 in ports and state.domain and "asrep-roast" not in ran:
        actions.append({"label": f"AS-REP roasting sur {n_users} utilisateur(s)",
                        "why": "comptes sans pré-authentification Kerberos ?", "kind": "tool", "target": "asrep-roast"})
    sus = [u for u in state.users if u.desc and SUSPICIOUS_DESC.search(u.desc)]
    if sus:
        actions.insert(0, {"label": f"Mot de passe dans la description de {sus[0].name} ?", "why": sus[0].desc[:80],
                           "kind": "tab", "target": "creds"})
    untested = [c for c in state.creds if c.valid is None]
    if untested:
        actions.append({"label": f"Tester {len(untested)} identifiant(s)",
                        "why": "réutilisation sur " + ("SSH, FTP, SMB…" if linux else "SMB, WinRM, LDAP, MSSQL, RDP, SSH…"),
                        "kind": "playbook" if state.services else "tab",
                        "target": "reuse-creds" if state.services else "creds"})

    nuclei = [f for f in state.findings if f.source == "nuclei"]
    return {
        "target": state.target, "domain": state.domain, "mode": state.mode, "linux": linux,
        "bounty": {
            "subdomains": len(state.subdomains),
            "live": len(state.urls),
            "leads": len([f for f in state.findings if f.source in ("urls", "arjun")]),
            "nuclei": len(nuclei),
            "nuclei_high": len([f for f in nuclei if f.severity in ("critical", "high")]),
            "exclude": state.exclude, "header": state.header,
            "takeover": len([f for f in state.findings if f.source == "takeover"]),
            "takeover_high": len([f for f in state.findings if f.source == "takeover" and f.severity == "high"]),
            "js_secrets": len([f for f in state.findings if f.source == "js" and f.severity == "high"]),
            "js": len([f for f in state.findings if f.source == "js"]),
            "js_files": js_count,
            "captures": len(state.captures),
            "news": (news or {}).get("counts", {}),
            "seen_ts": state.seen_ts,
            "last_recon": last_run(jobs, RECON_TOOLS),
            "rate_limit": state.rate_limit,
            "recon_every_days": state.recon_every_days,
            "idor": len([f for f in state.findings if f.source == "ab" and f.severity in ("high", "medium")]),
            "verified": len([f for f in state.findings if f.source == "verif"]),
            "ab_ready": bool((state.accounts or {}).get("a_headers") and (state.accounts or {}).get("b_headers")),
            "submissions": len(state.submissions),
        } if bounty else None,
        "counts": {
            "hosts": len(hosts), "ports": len(state.services), "urls": len(state.urls),
            "cves": len(reliable), "confirmed": len(confirmed),
            "web": len([f for f in state.findings if f.source in FUZZ_SOURCES]),
            "jobs": len(jobs),
            "creds": len(state.creds),
            "users": n_users,
            "creds_valid": len([c for c in state.creds if c.valid]),
        },
        "categories": [{"id": c[0], "label": "SMB" if linux and c[0] == "ad" else c[1]} for c in CATEGORIES] + [{"id": "other", "label": "Autres"}],
        "hosts": list(hosts.values()),
        "phases": phases,
        "actions": actions[:6],
        "busy": busy,
    }


RECON_TOOLS = {"subfinder", "httpx", "gau", "katana"}
RECON_STALE_DAYS = 7


def last_run(jobs: list[dict], tools: set) -> float:
    """Date du dernier job terminé parmi ces outils (0 si jamais)."""
    return max((j.get("started") or 0 for j in jobs if j.get("tool") in tools and j.get("status") == "done"),
               default=0.0)


def bounty_actions(state, ran: set, jobs: list[dict] = (), js_count: int = 0) -> list[dict]:
    """Prochaines actions en bug bounty : subdomains -> hôtes vivants -> URLs -> tests."""
    out = []
    takeover = [f for f in state.findings if f.source == "takeover" and f.severity == "high"]
    if takeover:
        out.append({"label": f"Vérifier {len(takeover)} prise(s) de contrôle probable(s)",
                    "why": takeover[0].title[:90], "kind": "tab", "target": "recon"})
    secrets = [f for f in state.findings if f.source == "js" and f.severity == "high"]
    if secrets:
        out.append({"label": f"Vérifier {len(secrets)} secret(s) trouvé(s) dans le JavaScript",
                    "why": "clé valide ? quels droits ? (sans l'utiliser au-delà du nécessaire)",
                    "kind": "tab", "target": "enum"})
    if not state.header:
        out.append({"label": "Régler l'en-tête du programme", "why": "beaucoup de programmes demandent X-Bug-Bounty ou un User-Agent",
                    "kind": "tab", "target": "workspace"})
    if "subfinder" not in ran and not state.subdomains:
        out.append({"label": "Lancer la Recon bug bounty", "why": "sous-domaines, hôtes vivants, URLs archivées, crawl",
                    "kind": "playbook", "target": "recon-bugbounty"})
        return out
    if state.subdomains and "httpx" not in ran:
        out.append({"label": f"Sonder {len(state.subdomains)} sous-domaine(s) avec httpx", "why": "garder ceux qui répondent en HTTP(S)",
                    "kind": "tool", "target": "httpx"})
    if state.urls and not ran & {"katana", "gau"}:
        out.append({"label": "Collecter les URLs (gau, katana)", "why": f"{len(state.urls)} site(s) vivant(s) jamais parcouru(s)",
                    "kind": "tool", "target": "katana"})
    # Les scanners (et les bots IA) trouvent vite le facile : le test manuel passe avant
    leads = [f for f in state.findings if f.source == "urls"]
    idor = [f for f in state.findings if f.source == "ab" and f.severity in ("high", "medium")]
    if idor:
        out.append({"label": f"Vérifier {len(idor)} IDOR possible(s) à la main", "why": idor[0].title[:90],
                    "kind": "tab", "target": "enum"})
    confirmed = [f for f in state.findings if f.source == "verif"]
    if confirmed:
        out.append({"label": f"Reprendre {len(confirmed)} piste(s) confirmée(s)", "why": confirmed[0].title[:90],
                    "kind": "tab", "target": "enum"})
    if leads and "lead-check" not in ran:
        out.append({"label": f"Trier {len(leads)} piste(s) : redirections et reflets", "why": "une ou deux requêtes par paramètre, sans charge offensive",
                    "kind": "tool", "target": "lead-check"})
    acc = state.accounts or {}
    if state.urls and not (acc.get("a_headers") and acc.get("b_headers")):
        out.append({"label": "Préparer le comparateur deux comptes (IDOR)", "why": "le contrôle d'accès est ce que les scanners et les bots trouvent le moins",
                    "kind": "tab", "target": "enum"})
    elif state.ab_requests and "ab-compare" not in ran:
        out.append({"label": f"Comparer A et B sur {len(state.ab_requests)} requête(s)", "why": "B ou un visiteur voit-il les données de A ?",
                    "kind": "tool", "target": "ab-compare"})
    if state.subdomains and "dnsx" not in ran:
        out.append({"label": "Chercher des prises de contrôle de sous-domaines", "why": f"CNAME de {len(state.subdomains)} sous-domaine(s) vers des services abandonnés ?",
                    "kind": "playbook", "target": "takeover-bugbounty"})
    if js_count and "js-analyse" not in ran:
        out.append({"label": f"Analyser {js_count} fichier(s) JavaScript", "why": "routes d'API cachées, clés, source maps",
                    "kind": "tool", "target": "js-analyse"})
    if state.urls and not state.captures and "httpx-captures" not in ran:
        out.append({"label": f"Capturer {len(state.urls)} site(s) en image", "why": "repérer d'un coup d'œil les pages de login, panneaux d'admin, erreurs",
                    "kind": "tool", "target": "httpx-captures"})
    if state.urls and "nuclei" not in ran:
        out.append({"label": "Lancer nuclei (base, lent)", "why": "si le programme l'autorise ; ce qu'il trouve est souvent déjà signalé",
                    "kind": "tool", "target": "nuclei"})
    if leads and "arjun" not in ran:
        out.append({"label": "Chercher des paramètres cachés (Arjun)", "why": "sur une page précise, pas sur la racine",
                    "kind": "tool", "target": "arjun"})
    last = last_run(list(jobs), RECON_TOOLS)
    if last and time.time() - last > max(RECON_STALE_DAYS, state.recon_every_days + 1) * 86400:
        days = int((time.time() - last) // 86400)
        out.insert(0, {"label": "Relancer la recon", "why": f"dernière recon il y a {days} jours : de nouveaux sous-domaines sont peut-être apparus",
                       "kind": "playbook", "target": "recon-bugbounty"})
    return out
