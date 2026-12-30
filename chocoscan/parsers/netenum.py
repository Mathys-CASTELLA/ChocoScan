"""
SNMP (snmpwalk), NFS (showmount), MongoDB, rsync, écoute SSRF, et les API de conteneurs exposées
(Docker, kubelet, Kubernetes, etcd) : ce qu'il y a à retenir d'une longue sortie.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from chocoscan.hashes import new_cred
from chocoscan.parsers import ParseResult, output
from chocoscan.workspace import DomUser, Finding

MAX_ROWS = 200_000

_LINE = re.compile(r"^((?:iso|\.?1)(?:\.\d+)+|[A-Za-z0-9-]+::\S+) = (?:([A-Za-z0-9-]+): )?(.*)$")
# Noms affichés quand les MIB sont installées -> OID
_NAMES = {
    "SNMPv2-MIB::sysDescr": "1.3.6.1.2.1.1.1", "SNMPv2-MIB::sysContact": "1.3.6.1.2.1.1.4",
    "SNMPv2-MIB::sysName": "1.3.6.1.2.1.1.5", "SNMPv2-MIB::sysLocation": "1.3.6.1.2.1.1.6",
    "HOST-RESOURCES-MIB::hrSWRunName": "1.3.6.1.2.1.25.4.2.1.2",
    "HOST-RESOURCES-MIB::hrSWRunPath": "1.3.6.1.2.1.25.4.2.1.4",
    "HOST-RESOURCES-MIB::hrSWRunParameters": "1.3.6.1.2.1.25.4.2.1.5",
    "TCP-MIB::tcpConnState": "1.3.6.1.2.1.6.13.1.1", "IP-MIB::ipAdEntAddr": "1.3.6.1.2.1.4.20.1.1",
    "SNMPv2-SMI::enterprises": "1.3.6.1.4.1", "SNMPv2-SMI::mib-2": "1.3.6.1.2.1",
}
_SYSTEM = {"1.3.6.1.2.1.1.1.0": "Système", "1.3.6.1.2.1.1.4.0": "Contact", "1.3.6.1.2.1.1.5.0": "Nom",
           "1.3.6.1.2.1.1.6.0": "Lieu"}
_RUN_NAME, _RUN_PATH, _RUN_ARGS = (f"1.3.6.1.2.1.25.4.2.1.{n}." for n in (2, 4, 5))
_TCP = "1.3.6.1.2.1.6.13.1.1."
_ADDR = "1.3.6.1.2.1.4.20.1.1."
_WIN_USERS = "1.3.6.1.4.1.77.1.2.25.1.1."
_EXTEND = "1.3.6.1.4.1.8072.1.3.2."

# Un secret passé en argument : la forme dit où il commence
_USER_PASS = re.compile(r"(?:^|\s)(?:-u|--user(?:name)?)[ =]+([\w.@\\-]+)\s(?:.*?\s)?"
                        r"(?:-p|--pass(?:word|wd)?)[ =]+['\"]?([^\s'\"]+)")
_PASS = re.compile(r"(?:--pass(?:word|wd)?[ =]+|sshpass\s+-p\s*)['\"]?([^\s'\"]+)")
_URL = re.compile(r"\b\w+://([^\s/:@'\"]+):([^\s/@'\"]+)@")
_HINT = re.compile(r"(?i)pass(?:w(?:or)?d)?\b|secret|token|api[_-]?key|sshpass|\s-u\s+\S+\s.*-p\s|://[^\s/]+:[^\s/]+@")


def walk(console: str) -> dict[str, str]:
    """OID -> valeur ; une chaîne peut continuer sur plusieurs lignes."""
    rows: dict[str, str] = {}
    last = None
    for line in console.splitlines():
        m = _LINE.match(line)
        if not m:
            if last and len(rows[last]) < 4000:
                rows[last] += "\n" + line
            continue
        oid = m.group(1)
        if "::" in oid:
            name, _, rest = oid.partition(".")
            oid = _NAMES.get(name, name) + (f".{rest}" if rest else "")
        else:
            oid = re.sub(r"^(?:iso|\.1)\b", "1", oid)
        if len(rows) >= MAX_ROWS:
            break
        rows[oid], last = m.group(3), oid
    return {k: v.strip().strip('"') for k, v in rows.items()}


def _secrets(line: str) -> list[tuple[str, str]]:
    out = [(u, p) for u, p in _USER_PASS.findall(line) if not p.isdigit()]
    out += _URL.findall(line)
    out += [("", p) for p in _PASS.findall(line) if p not in {s for _, s in out} and not p.startswith("-")]
    return [(u, p) for u, p in out if not re.fullmatch(r"[$%{<*].*", p)]     # variable ou valeur masquée


def parse_snmp(base: Path, console: str, state) -> ParseResult:
    rows = walk(console)
    host = state.target
    res = ParseResult()

    def note(title: str, detail: str, severity: str = "info"):
        res.findings.append(Finding(source="snmp", title=title[:200], detail=detail[:4000], host=host, port=161,
                                    severity=severity))

    system = [f"{label} : {rows[oid]}" for oid, label in _SYSTEM.items() if rows.get(oid)]
    if system:
        note("Informations système", "\n".join(system))

    seen, creds = set(), set()
    for oid, args in rows.items():
        if not oid.startswith(_RUN_ARGS) or not args:
            continue
        pid = oid.rsplit(".", 1)[-1]
        program = rows.get(_RUN_PATH + pid) or rows.get(_RUN_NAME + pid, "")
        line = f"{program} {args}".strip()
        if not _HINT.search(line) or line in seen or len(seen) >= 50:
            continue
        seen.add(line)
        note(f"Mot de passe possible dans un processus : {program.rsplit('/', 1)[-1] or pid}", line, "high")
        for user, secret in _secrets(line):
            if (user, secret) not in creds:
                creds.add((user, secret))
                res.creds.append(new_cred(user=user, secret=secret, kind="mot de passe",
                                          source="SNMP (arguments d'un processus)"))

    users = [v for k, v in rows.items() if k.startswith(_WIN_USERS) and v]
    res.users = [DomUser(name=u, source="snmp") for u in users[:5000]]
    if users:
        note(f"{len(users)} compte(s) Windows", ", ".join(users[:200]), "low")

    listen: dict[int, set[str]] = {}
    for oid, value in rows.items():
        if oid.startswith(_TCP) and (value.startswith("listen") or value == "2"):
            parts = oid[len(_TCP):].split(".")
            if len(parts) >= 10 and parts[4].isdecimal():
                listen.setdefault(int(parts[4]), set()).add(".".join(parts[:4]))
    local = sorted(p for p, addrs in listen.items() if all(a.startswith("127.") for a in addrs))
    if listen:
        note("Ports TCP en écoute : " + ", ".join(map(str, sorted(listen))),
             f"Seulement en local (à atteindre par un tunnel) : {', '.join(map(str, local))}" if local else "",
             "low" if local else "info")

    others = sorted({v for k, v in rows.items()
                     if k.startswith(_ADDR) and v and v != host and not v.startswith(("127.", "169.254."))})
    if others:
        note("Autres adresses de la machine : " + ", ".join(others[:20]), "Un réseau interne à explorer ?", "low")

    extend = [v for k, v in rows.items() if k.startswith(_EXTEND) and re.search(r"[A-Za-z/]{3}", v)]
    if extend:
        note("Commandes ajoutées à SNMP (extend)", "\n".join(dict.fromkeys(extend))[:4000], "medium")
    return res


def parse_showmount(base: Path, console: str, state) -> ParseResult:
    findings, listing = [], False
    for line in console.splitlines():
        if line.startswith("Export list for"):
            listing = True
            continue
        parts = line.rsplit(maxsplit=1) if listing and line.startswith("/") else []
        if len(parts) == 2:
            path, who = parts                           # le chemin peut contenir des espaces, pas la liste des clients
            everyone = who in ("*", "(everyone)")
            findings.append(Finding(source="nfs", title=f"Partage NFS : {path}", target=path, host=state.target,
                                    port=2049, severity="high" if everyone else "medium",
                                    detail="Ouvert à tous" if everyone else f"Limité à : {who}"))
    return ParseResult(findings=findings[:200])


PARSERS = {"snmp": parse_snmp, "showmount": parse_showmount}


# ── MongoDB sans authentification ───────────────────────────────────────────

_MONGO_DB = re.compile(r"^[ \t]*(?:\{\s*)?name:\s*'([^']+)',\s*sizeOnDisk:\s*([\d.]+)(?:,\s*empty:\s*(true|false))?",
                       re.M)
_MONGO_DENIED = re.compile(r"(?i)requires authentication|command listDatabases requires authentication"
                           r"|MongoServerError|connect ECONNREFUSED|getaddrinfo ENOTFOUND")


def parse_mongo(base: Path, console: str, state) -> ParseResult:
    dbs = [(name, size, empty == "true") for name, size, empty in _MONGO_DB.findall(console)]
    if dbs:
        names = ", ".join(f"{n}{' (vide)' if e else ''}" for n, _, e in dbs)
        return ParseResult(findings=[Finding(source="mongo", title=f"MongoDB sans identifiant : {len(dbs)} base(s)",
                                             detail=names, host=state.target, port=27017, severity="high")])
    if _MONGO_DENIED.search(console):
        return ParseResult()
    return ParseResult()


# ── rsync : modules exposés ──────────────────────────────────────────────────

_RSYNC_MODULE = re.compile(r"^(\S+)\s*(.*)$", re.M)
_RSYNC_DENIED = re.compile(r"(?i)connection unexpectedly closed|connection refused|@ERROR")


def parse_rsync(base: Path, console: str, state) -> ParseResult:
    console = output(console)
    lines = [l for l in console.splitlines() if l.strip() and not l.startswith(("sending ", "receiving "))]
    if not lines or _RSYNC_DENIED.search(console):
        return ParseResult()
    findings = []
    for line in lines[:200]:
        m = _RSYNC_MODULE.match(line)
        if m and not m.group(1).startswith(("total", "rsync")):
            findings.append(Finding(source="rsync", title=f"Module rsync : {m.group(1)}", target=m.group(1),
                                    detail=m.group(2).strip(), host=state.target, port=873, severity="medium"))
    return ParseResult(findings=findings)


PARSERS["mongo"] = parse_mongo
PARSERS["rsync"] = parse_rsync


# ── Écoute SSRF / injections aveugles (chocoscan ssrf-listen) ───────────────

_HIT = re.compile(r"^HIT (\{.*\})\s*$", re.M)
MAX_HITS = 500


def parse_ssrf(base: Path, console: str, state) -> ParseResult:
    findings = []
    for m in _HIT.finditer(console):
        try:
            hit = json.loads(m.group(1))
        except ValueError:
            continue
        when = time.strftime("%H:%M:%S", time.localtime(hit.get("ts", 0)))
        host = (hit.get("headers") or {}).get("Host", "")
        title = f"{when} {hit.get('method', '?')} {hit.get('path', '/')} depuis {hit.get('src', '?')}"
        detail_lines = [f"Host : {host}"] if host else []
        detail_lines += [f"{k}: {v}" for k, v in (hit.get("headers") or {}).items() if k.lower() != "host"]
        if hit.get("body"):
            detail_lines.append(f"Corps : {hit['body'][:2000]}")
        findings.append(Finding(source="ssrf", title=title[:300], detail="\n".join(detail_lines)[:4000],
                                host=hit.get("src", ""), severity="high"))
        if len(findings) >= MAX_HITS:
            break
    return ParseResult(findings=findings)


PARSERS["ssrf"] = parse_ssrf


# ── API Docker exposée (docker -H) ──────────────────────────────────────────

_DOCKER_DENIED = re.compile(r"(?i)cannot connect to the docker daemon|error during connect")


def parse_docker(base: Path, console: str, state) -> ParseResult:
    if _DOCKER_DENIED.search(console):
        return ParseResult()
    lines = console.splitlines()
    containers, images = [], []
    for i, line in enumerate(lines):
        if line.startswith("CONTAINER ID") and "NAMES" in line:
            at = line.index("NAMES")
            containers = [l[at:].strip() for l in lines[i + 1:] if l.strip()]
        elif line.startswith("REPOSITORY") and "TAG" in line:
            at = line.index("TAG")
            images = [l[:at].strip() for l in lines[i + 1:] if l.strip()]
    if not (containers or images or re.search(r"^Server:", console, re.M)):
        return ParseResult()
    bits = []
    if containers:
        bits.append(f"{len(containers)} conteneur(s) : {', '.join(containers[:20])}")
    if images:
        bits.append(f"{len(images)} image(s) : {', '.join(images[:20])}")
    return ParseResult(findings=[Finding(source="docker", severity="high", host=state.target,
                       title="API Docker exposée sans authentification",
                       detail=" · ".join(bits)[:2000] if bits else "Voir la sortie pour le détail.")])


PARSERS["docker"] = parse_docker


# ── Kubelet exposé (kubeletctl) ──────────────────────────────────────────────

# Tableaux go-pretty (box-drawing) : colonnes séparées par « │ », largeur variable selon le contenu
_KCTL_RCE_ROW = re.compile(r"^\s*│(.+)│\s*$")
_KCTL_POD_ROW = re.compile(r"^\s*│\s*(\d+)\s*│(.+)│\s*$")


def parse_kubelet(base: Path, console: str, state) -> ParseResult:
    # Colonnes : #, Node IP, Pods, Namespace, Containers, RCE (certaines sont vides : une même ligne
    # répétée garde le nom du pod/namespace de sa première ligne seulement)
    rce, pod, ns = [], "", ""
    for line in console.splitlines():
        m = _KCTL_RCE_ROW.match(line)
        if not m:
            continue
        cells = [c.strip() for c in m.group(1).split("│")]
        if len(cells) != 6 or not cells[0].isdigit():
            continue
        pod, ns = cells[2] or pod, cells[3] or ns
        container, verdict = cells[4], cells[5]
        if verdict == "+" and container:
            rce.append((ns, pod, container))
    if rce:
        findings = [Finding(source="kubelet", severity="high", host=state.target, target=f"{ns}/{pod}/{c}",
                            title=f"Exécution possible dans {c} (pod {pod}, namespace {ns})",
                            detail="kubeletctl scan rce : commandes exécutables sans authentification.")
                   for ns, pod, c in rce[:50]]
        return ParseResult(findings=findings)
    pods = []
    for line in console.splitlines():
        m = _KCTL_POD_ROW.match(line)
        if not m:
            continue
        cells = [c.strip() for c in m.group(2).split("│")]
        if len(cells) == 3 and cells[0]:
            pods.append((cells[0], cells[1]))                 # pod, namespace
    if pods:
        return ParseResult(findings=[Finding(source="kubelet", severity="medium", host=state.target,
                           target=f"{ns}/{pod}",
                           title=f"Pod visible sans authentification : {pod} ({ns or 'default'})")
                           for pod, ns in pods[:50]])
    return ParseResult()


PARSERS["kubelet"] = parse_kubelet


# ── API Kubernetes (kubectl) ─────────────────────────────────────────────────

_K8S_CANI_ROW = re.compile(r"^(\S+)\s+(\[.*?\])\s+(\[.*?\])\s+(\[.*?\])\s*$", re.M)
_K8S_DANGEROUS = {"*.*": ("*",), "pods": ("create", "*"), "secrets": ("get", "list", "*")}


def parse_k8s(base: Path, console: str, state) -> ParseResult:
    console = output(console)
    rows = [m for m in _K8S_CANI_ROW.findall(console) if m[0] != "Resources"]
    if rows:
        dangerous = [(res, verbs) for res, _, _, verbs in rows
                    if set(_K8S_DANGEROUS.get(res, ())) & set(verbs.strip("[]").split())]
        if not dangerous:
            return ParseResult()
        bits = "; ".join(f"{res} : {verbs}" for res, verbs in dangerous[:10])
        return ParseResult(findings=[Finding(source="k8s", severity="high", host=state.target,
                           title="Droits dangereux sur l'API Kubernetes", detail=bits[:2000], target="cani")])
    if re.search(r"^NAMESPACE\s+NAME\s+TYPE\s+DATA\s+AGE\b", console, re.M):
        names = [f"{p[0]}/{p[1]}" for l in console.splitlines() if not l.startswith("NAMESPACE")
                for p in [l.split()] if len(p) >= 2]
        if names:
            return ParseResult(findings=[Finding(source="k8s", severity="high", host=state.target,
                               title=f"Secrets Kubernetes listés sans authentification : {len(names)}",
                               detail=", ".join(names[:20])[:2000], target="secrets")])
        return ParseResult()
    if re.search(r"^NAMESPACE\s+NAME\s+READY\s+STATUS\b", console, re.M):
        names = [p[1] for l in console.splitlines() if not l.startswith("NAMESPACE")
                for p in [l.split()] if len(p) >= 2]
        if names:
            return ParseResult(findings=[Finding(source="k8s", severity="medium", host=state.target,
                               title=f"Pods visibles sans authentification : {len(names)}",
                               detail=", ".join(names[:20])[:2000], target="pods")])
    return ParseResult()


PARSERS["k8s"] = parse_k8s


# ── etcd exposé (etcdctl) ─────────────────────────────────────────────────────

_ETCD_KEY = re.compile(r"^(/\S+)\s*$", re.M)


def parse_etcd(base: Path, console: str, state) -> ParseResult:
    keys = _ETCD_KEY.findall(console)
    if not keys:
        return ParseResult()
    secrets = [k for k in keys if "/registry/secrets/" in k]
    title = f"etcd exposé sans authentification : {len(keys)} clé(s)"
    detail = ", ".join(secrets[:20]) if secrets else ", ".join(keys[:20])
    return ParseResult(findings=[Finding(source="etcd", severity="high", host=state.target, title=title,
                       detail=detail[:2000], target=secrets[0] if secrets else "")])


PARSERS["etcd"] = parse_etcd


# ── Registre Docker exposé (API v2, /v2/_catalog) ────────────────────────────

def parse_registry(base: Path, console: str, state) -> ParseResult:
    try:
        data = json.loads(output(console))
    except (ValueError, TypeError):
        return ParseResult()
    repos = data.get("repositories") if isinstance(data, dict) else None
    if not isinstance(repos, list) or not repos:
        return ParseResult()
    repos = [str(r) for r in repos if r]
    title = f"Registre Docker exposé sans authentification : {len(repos)} dépôt(s)"
    return ParseResult(findings=[Finding(source="registry", severity="high", host=state.target,
                       title=title, detail=", ".join(repos[:20])[:2000], target=repos[0])])


PARSERS["registry"] = parse_registry
