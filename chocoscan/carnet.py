"""
Carnet : ce qui a marché sur tes anciennes boxes, ressorti quand la cible en cours leur ressemble.

Chaque box CTF a sa page, tirée de sa fiche, de son journal et de ses shells : l'accès, le passage root,
les CVE confirmées, les mots de passe cassés, et ta phrase « À retenir ». Jamais les flags, et jamais les
cibles réelles ou de bug bounty : ce qu'on y trouve ne doit pas réapparaître sur une autre mission.
Tout se calcule sur ta machine, à partir de fichiers déjà là.
"""

from __future__ import annotations

import math
import re
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from chocoscan import filecache, mission, overview, shells
from chocoscan.report import _clean_command
from chocoscan.workspace import State, Workspace, address_swapper

MAX_LESSON = 2000
MAX_LOG = 3_000_000          # fin de console lue par shell
MIN_SCORE = 1.5              # en dessous, la ressemblance ne dit rien (deux boxes avec un SMB)

# ── Ce que la box fait tourner ────────────────────────────────────────────────

# Presque toutes les boxes en ont : les partager ne veut rien dire
_PLAIN_PRODUCTS = {"openssh", "nginx", "apache httpd", "microsoft iis httpd", "microsoft httpapi httpd",
                   "microsoft windows rpc", "microsoft windows rpc over http", "microsoft windows netbios-ssn",
                   "dropbear sshd", "lighttpd", "golang net/http server", "openbsd or solaris rpcbind"}
_PLAIN_APPS = {"php", "nginx", "apache httpd", "microsoft iis", "asp.net", "lighttpd"}
# (clé, libellé, poids, noms de service de nmap, ports si nmap n'a pas de nom)
_FAMILIES = [
    ("smb", "SMB", 1.0, {"microsoft-ds", "netbios-ssn", "smb"}, {139, 445}),
    ("ldap", "LDAP", 1.0, {"ldap", "ldapssl", "globalcatldap", "globalcatldapssl"}, {389, 636, 3268, 3269}),
    ("dns", "DNS", 1.0, {"domain"}, {53}),
    ("rdp", "RDP", 1.0, {"ms-wbt-server", "rdp"}, {3389}),
    ("winrm", "WinRM", 1.0, {"wsman", "winrm"}, {5985, 5986}),
    ("mysql", "MySQL", 1.0, {"mysql"}, {3306}),
    ("ftp", "FTP", 1.5, {"ftp"}, {21}),
    ("mail", "Mail", 1.5, {"smtp", "submission", "pop3", "pop3s", "imap", "imaps"}, {25, 110, 143, 465, 587, 993, 995}),
    ("snmp", "SNMP", 2.0, {"snmp"}, {161}),
    ("nfs", "NFS", 2.0, {"nfs", "nfs_acl", "mountd"}, {2049}),
    ("rsync", "rsync", 2.0, {"rsync"}, {873}),
    ("postgresql", "PostgreSQL", 2.0, {"postgresql"}, {5432}),
    ("mssql", "MSSQL", 2.0, {"ms-sql-s", "mssql"}, {1433}),
    ("mongodb", "MongoDB", 2.0, {"mongodb", "mongod"}, {27017}),
    ("redis", "Redis", 2.0, {"redis"}, {6379}),
    ("elasticsearch", "Elasticsearch", 2.0, {"elasticsearch"}, {9200}),
    ("vnc", "VNC", 2.0, {"vnc"}, {5900, 5901}),
    ("telnet", "Telnet", 2.0, {"telnet"}, {23}),
    ("docker", "API Docker", 2.0, {"docker"}, {2375, 2376}),
    ("kubernetes", "Kubernetes", 2.0, {"kubernetes"}, {6443, 10250}),
]
_NO_NAME = {"", "unknown", "tcpwrapped"}
# (clé, libellé, poids, source du résultat, motif du titre ou de l'URL, mots des commandes qui s'en servent)
_LEADS = [
    ("git", "Dépôt .git exposé", 2.0, None, re.compile(r"/\.git(?:/|$)|\bgit config\b", re.I), (".git", "git-dumper")),
    ("graphql", "GraphQL", 2.0, None, re.compile(r"\bgraphql\b", re.I), ("graphql",)),
    ("adcs", "Certificats AD (ADCS)", 2.5, "adcs", None, ("certipy", "adcs")),
    ("ssrf", "SSRF", 2.0, "ssrf", None, ("ssrf",)),
]
_VAGUE = {"apache", "microsoft", "windows", "httpd", "http", "server", "service", "daemon", "framework", "rest", "api", "for"}


def _tech(out: dict, key: str, label: str, weight: float, *tokens: str) -> None:
    item = out.setdefault(key, {"label": label, "weight": weight, "tokens": []})
    item["tokens"] = sorted({*item["tokens"], *(t.lower() for t in tokens if t and len(t) > 1)})


def techs(st: State) -> dict[str, dict]:
    """Ce qui permet de rapprocher deux boxes : clé -> libellé, poids, et mots qui y renvoient dans une commande."""
    out: dict[str, dict] = {}
    ports = {s.port for s in st.services}
    ad = 88 in ports and bool({389, 445, 636} & ports)
    if ad:
        _tech(out, "ad", "Active Directory", 1.5)
    apps = [a for a in st.webapps if a.name.strip() and a.name.strip().lower() not in _PLAIN_APPS]
    app_ports = {a.port for a in apps}                     # le serveur web y porte un autre nom que l'appli (MiniServ, Webmin)
    for s in st.services:
        name = (s.name or "").lower().removeprefix("ssl/")
        product = re.sub(r"\s+(?:v?\d[\w.]*)$", "", (s.product or "").strip().lower())
        family = next((f for f in _FAMILIES if name in f[3]), None) or (
            next((f for f in _FAMILIES if s.port in f[4]), None) if name in _NO_NAME else None)
        plain = not product or product in _PLAIN_PRODUCTS or product.startswith("microsoft windows")
        label = "" if plain else f"{s.product} {s.version}".strip()
        where = (f":{s.port}", f"-p {s.port}")
        if family and not (ad and family[0] in ("ldap", "dns")):       # toujours là sur un contrôleur de domaine
            _tech(out, f"svc:{family[0]}", label or family[1], family[2], family[0], *where)
        elif not family and not plain:
            _tech(out, f"svc:{product}", "" if s.port in app_ports else label, 2.0,
                  *(w for w in product.split() if w not in _VAGUE), *where)
        if not plain and (m := re.match(r"\d+\.\d+", s.version or "")):
            _tech(out, f"svc:{product}@{m.group(0)}", "", 1.0)
    for a in apps:
        name = a.name.strip().lower()
        _tech(out, f"app:{name}", f"{a.name} {a.version}".strip(), 3.0, name, f":{a.port}" if a.port not in (80, 443) else "")
        if m := re.match(r"\d+\.\d+", a.version or ""):                # même version : la même faille, sans doute
            _tech(out, f"app:{name}@{m.group(0)}", "", 2.0)
    for f in st.findings:
        if f.source == "cve" and f.confidence in ("confirmé", "probable") and f.cve:
            _tech(out, f"cve:{f.cve}", f.cve, 4.0, f.cve)
            continue
        for key, label, weight, source, word, tokens in _LEADS:
            if f.source == source or (word and word.search(f"{f.title} {f.url}")):
                _tech(out, f"web:{key}", label, weight, *tokens)
    for f in (st.privesc or {}).get("findings") or []:
        title = str(f.get("title") or "").strip()
        if title and f.get("kind"):
            _tech(out, f"priv:{f['kind']}:{title.lower()}", title, 3.0, Path(str(f.get("evidence") or "")).name)
    return out


# ── La page d'une box ─────────────────────────────────────────────────────────

_WORKED = {"foothold", "privesc", "vuln", "cracked", "cred", "user"}
# Outils dont le lancement peut faire arriver un reverse shell
_LAUNCHERS = ("script-", "exploit-run", "msf-launch", "commix", "sqlmap", "tomcat-deploy")
_AUTO_NOTE = re.compile(r"^(?:Pilote automatique|Scope :|Nouvelle adresse|PoC |\d+ sous-domaine)")


def _read_log(path: Path) -> str:
    try:
        with path.open("rb") as f:
            f.seek(max(0, f.seek(0, 2) - MAX_LOG))
            return f.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


def _page(name: str, st: State, jobs: list[dict], jobs_dir: Path, shell_logs: list[tuple[dict, Path]]) -> dict:
    from chocoscan.jobs import strip_ansi
    by_id = {j["id"]: j for j in jobs}
    lines = {e.job: e.command for e in st.journal if e.kind == "job" and e.job}        # jobs effacés depuis

    def command(job_id: str) -> str:
        j = by_id.get(job_id)
        cmd = j["command"] if j else lines.get(job_id, "")
        return _clean_command(cmd, job_id, j["tool"] if j else "", jobs_dir)[:2000] if cmd else ""

    steps = []
    flags = [f for f in (e.detail.strip() for e in st.journal if e.kind == "flag") if len(f) >= 8]

    def hidden(text: str) -> str:                                       # un flag épinglé avec d'autres lignes
        for flag in flags:
            text = text.replace(flag, "[flag]")
        return text

    def add(kind: str, text: str, cmd: str = "", ts: float = 0.0, phase: str = "", detail: str = "") -> None:
        steps.append({"kind": kind, "text": hidden(text)[:300], "command": hidden(cmd).strip(), "ts": ts, "phase": phase,
                      "detail": hidden(detail)[:600]})

    for e in st.journal:
        if e.kind in ("pin", "note"):
            if not _AUTO_NOTE.match(e.text):
                add(e.kind, e.text, ts=e.ts, phase=e.phase, detail=e.detail)
        elif e.kind in ("foothold", "privesc"):
            job = by_id.get(e.job)
            cmd = e.detail.strip()                                      # ce que tu as écrit dans le journal
            if not cmd and job and job["tool"] == "listener":           # la commande d'écoute n'apprend rien
                before = [j for j in jobs if str(j["tool"]).startswith(_LAUNCHERS) and e.ts - 3600 <= j["started"] <= e.ts]
                cmd = command(max(before, key=lambda j: j["started"])["id"]) if before else ""
            elif not cmd:
                cmd = _clean_command(e.command, e.job, job["tool"] if job else "", jobs_dir)[:2000] if e.command else ""
            add(e.kind, e.text, cmd, e.ts, e.phase)
        elif e.kind in _WORKED:
            add(e.kind, e.text, command(e.job) if e.job else "", e.ts, e.phase)
    known = {s["command"] for s in steps if s["kind"] == "privesc"}
    for job, log in shell_logs:
        cmd = shells.escalation(_read_log(log), strip_ansi)
        if cmd and cmd not in known:
            known.add(cmd)
            add("root", "Passé root dans le shell", cmd, job.get("ended") or time.time(), "post")
    once: dict[tuple, dict] = {}                 # le même shell reçu dix fois : le dernier dont on a la commande
    for s in sorted(steps, key=lambda s: s["ts"]):
        key = (s["kind"], s["text"], s["detail"])
        if s["command"] or key not in once:
            once[key] = s
    steps = sorted(once.values(), key=lambda s: s["ts"])
    moved = [e.detail.removeprefix("Avant : ") for e in st.journal if e.kind == "note" and e.text.startswith("Nouvelle adresse")]
    return {"box": name, "target": st.target, "moved": moved, "domain": st.domain, "lhost": st.lhost, "lesson": st.lesson,
            "ts": overview.last_activity(st, jobs), "stage": overview.stage_of(st), "techs": techs(st), "steps": steps}


def pages(jobs_of: Callable[[Workspace], list[dict]], skip: str = "") -> list[dict]:
    """La page de chaque box CTF où quelque chose a marché, relue seulement quand la box a changé."""
    out = []
    for name, st in mission.load_all().items():
        if st.mode != "ctf" or name == skip:
            continue
        ws = Workspace(name)
        jobs = jobs_of(ws)
        logs = [(j, ws.jobs_dir / f"{j['id']}.log") for j in jobs if shells.is_shell_job(j)]
        page = filecache.cached(("carnet", str(ws.dir)), [ws.state_file, *(p for _, p in logs)],
                                lambda: _page(name, st, jobs, ws.jobs_dir, logs), depends=[j["id"] for j in jobs])
        if page["lesson"] or any(s["kind"] in _WORKED or s["kind"] == "root" for s in page["steps"]):
            out.append(page)
    return out


# ── Rapprocher ────────────────────────────────────────────────────────────────

# Adresses données aux joueurs par le VPN de Hack The Box : dans une vieille commande, c'est ton ancien LHOST
_HTB_CLIENT = re.compile(r"(?<![\d.])10\.10\.1[4-7]\.\d{1,3}(?![\d.])")


def adapt(command: str, page: dict, st: State, lhost: str) -> str:
    """La commande de l'ancienne box, pour la cible en cours : adresse, domaine et ton IP."""
    for old in (page["target"], *page["moved"]):       # la box a pu changer d'adresse en cours de route
        if old and old != st.target:
            command = address_swapper(old, st.target)(command)
    if page["domain"] and page["domain"] != st.domain:
        # Pas encore de domaine ici : l'adresse remplace le site principal, pas les vhosts
        before, new = ("", st.domain) if st.domain else (".", st.target)
        command = re.sub(rf"(?<![\w{before}-]){re.escape(page['domain'])}(?![\w-]|\.\w)", lambda _m: new, command, flags=re.I)
    if lhost:
        if page["lhost"] and page["lhost"] != page["target"]:
            command = address_swapper(page["lhost"], lhost)(command)
        command = _HTB_CLIENT.sub(lambda m: m.group(0) if m.group(0) == st.target else lhost, command)
    return command


def _shared(page: dict, mine: dict[str, dict], seen: Counter) -> list[tuple[float, str]]:
    return sorted(((page["techs"][k]["weight"] / math.sqrt(seen[k]), k) for k in page["techs"] if k in mine), reverse=True)


def similar(name: str, st: State, known: list[dict], lhost: str = "", limit: int = 3) -> list[dict]:
    """Les anciennes boxes qui ressemblent le plus à celle-ci, avec ce qui y a marché, adapté à cette cible.
    Une techno vue sur beaucoup de boxes compte moins qu'une techno rare."""
    mine = techs(st)
    others = [p for p in known if p["box"] != name]
    seen = Counter(k for p in others for k in p["techs"])
    ranked = []
    for p in others:
        common = _shared(p, mine, seen)
        score = sum(w for w, _ in common)
        if score >= MIN_SCORE:
            ranked.append((score, p["ts"], p, common))
    ranked.sort(key=lambda r: r[:2], reverse=True)
    return [_card(p, common, mine, st, lhost) for _, _, p, common in ranked[:limit]]


def _card(page: dict, common: list[tuple[float, str]], mine: dict[str, dict], st: State, lhost: str) -> dict:
    tokens = {t for _, k in common for t in page["techs"][k]["tokens"]}
    named = re.compile("|".join(re.escape(t) + (r"(?!\d)" if t[-1].isdigit() else "") for t in sorted(tokens))) if tokens else None
    ad = any(k == "ad" for _, k in common)
    steps = []
    for s in page["steps"]:
        about = f"{s['text']} {s['command']}".lower()
        here = bool(named and named.search(about)) or (ad and s["phase"] == "ad")
        cmd = adapt(s["command"], page, st, lhost) if s["command"] else ""
        steps.append({**s, "here": here, "command": cmd, "original": s["command"] if cmd != s["command"] else ""})
    # Trois lignes suffisent d'abord : un passage root, un accès et une autre trouvaille, ceux qui touchent
    # à la techno commune devant. Dix résultats nuclei ne doivent pas cacher l'accès.
    ranked = sorted(steps, key=lambda s: (not s["here"], not s["command"], -s["ts"]))
    best = [next((s for s in ranked if s["kind"] in kinds), None)
            for kinds in (("root", "privesc"), ("foothold",), ("vuln", "cracked", "cred", "user"))]
    best = sorted((s for s in best if s), key=lambda s: not s["here"])
    for s in steps:
        s["top"] = next((i for i, b in enumerate(best, 1) if s is b), 0)
    labels = []
    for _, k in common:
        there, now = page["techs"][k]["label"], mine[k]["label"]
        if there and now and there != now:      # autre version ici : ce qui marchait là-bas ne marchera peut-être pas
            labels.append(f"{there} (ici : {now})")
        elif there or now:
            labels.append(there or now)
    return {"box": page["box"], "ts": page["ts"], "stage": page["stage"], "lesson": page["lesson"],
            "common": labels[:4], "privesc": any(k.startswith("priv:") for _, k in common), "steps": steps}


def view(name: str, st: State, known: list[dict], lhost: str) -> dict:
    """Ce que montre l'interface pour la cible en cours. En bug bounty, des commandes de box n'ont rien à faire là."""
    return {"similar": similar(name, st, known, lhost) if st.mode != "bounty" else [],
            "ask": st.mode == "ctf" and not st.lesson and overview.stage_of(st) == "root"}
