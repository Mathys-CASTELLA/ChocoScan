"""
Importer un résultat obtenu hors de ChocoScan : fichier d'un outil (nmap -oX, ffuf -o…) ou sortie copiée d'un terminal.

L'outil est reconnu à son contenu, puis lu par le parseur que ChocoScan utilise pour ses propres jobs. Une sortie
copiée peut en contenir plusieurs. Rien n'est exécuté, et ce qui vise une machine hors du scope est laissé de côté.
"""

from __future__ import annotations

import json
import re
import shlex
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, fields
from pathlib import Path
from urllib.parse import urlsplit

from chocoscan.registry import Tool

MAX_IMPORT = 10 * 1024 * 1024
TOOL_ID = "import"


@dataclass(frozen=True)
class Kind:
    id: str
    label: str
    phase: str
    match: Callable[[str], object]
    parser: str = ""                                # parseur de ChocoScan (l'id, par défaut)
    suffix: str = ""                                # l'outil écrit un fichier : ce que le parseur ira relire
    convert: Callable[[str], str] | None = None     # sortie de terminal -> le fichier que l'outil aurait écrit
    binary: str = ""                                # commande à retrouver dans le texte (l'id, par défaut)


def _has(pattern: str, flags: int = re.M) -> Callable[[str], object]:
    return re.compile(pattern, flags).search


def _json_with(*keys: str) -> Callable[[str], object]:
    """Un objet JSON (ou un par ligne) qui porte ces clés."""
    def match(text: str) -> bool:
        text = text.strip()
        if not text.startswith("{"):
            return False
        for piece in (text, text.partition("\n")[0]):
            try:
                data = json.loads(piece)
            except (ValueError, RecursionError):
                continue
            return isinstance(data, dict) and all(k in data for k in keys)
        return False
    return match


# ── nmap : tableau du terminal, -oN et -oG ────────────────────────────────────

_REPORT = re.compile(r"^Nmap scan report for (?:(\S+) \(([\da-fA-F.:]+)\)|(\S+))")
_PORT = re.compile(r"^(\d{1,5})/(tcp|udp|sctp)\s+(open|closed|filtered|open\|filtered|unfiltered)\s+(\S+)\s*(.*)$")
_REASON = re.compile(r"^(?:syn-ack|udp-response|script-set|conn-refused|reset|no-response)(?: ttl \d+)?\s*")
_SCRIPT = re.compile(r"^\|[ _]?([a-z][\w-]+):(?: (.*))?$")
_GREP_HOST = re.compile(r"^Host: (\S+) \((\S*)\)\s+Ports: (.*?)(?:\t|$)", re.M)


def _product(text: str) -> tuple[str, str, str]:
    """« OpenSSH 8.2p1 Ubuntu 4 (protocol 2.0) » -> produit, version, détails, comme dans le XML."""
    text, extra = text.strip(), ""
    if text.endswith(")") and " (" in f" {text}":
        cut = f" {text}".index(" (")
        text, extra = text[:max(cut - 1, 0)].strip(), text[cut + 1:-1]
    m = re.match(r"(.*?)(?:^|\s+)(v?\d.*)$", text)
    return (m.group(1), m.group(2), extra) if m and m.group(1) else (text, "", extra)


def nmap_xml(text: str, target: str = "") -> str:
    """Le tableau affiché par nmap, réécrit dans le XML que lit le parseur."""
    root = ET.Element("nmaprun")
    host = ports = port = script = None

    def new_host(ip: str, name: str = "") -> None:
        nonlocal host, ports, port, script
        host, port, script = ET.SubElement(root, "host"), None, None
        ET.SubElement(host, "address", addr=ip, addrtype="ipv6" if ":" in ip else "ipv4")
        if name:
            ET.SubElement(ET.SubElement(host, "hostnames"), "hostname", name=name)
        ports = ET.SubElement(host, "ports")

    def new_port(number: str, proto: str, state: str, name: str, version: str) -> None:
        nonlocal port, script
        script = None
        port = ET.SubElement(ports, "port", protocol=proto, portid=number)
        ET.SubElement(port, "state", state=state)
        product, ver, extra = _product(version)
        tunnel = {"tunnel": "ssl"} if name.startswith("ssl/") else {}
        ET.SubElement(port, "service", name=name.removeprefix("ssl/").rstrip("?"), product=product, version=ver,
                      extrainfo=extra, **tunnel)

    for ip, name, listed in _GREP_HOST.findall(text):
        new_host(ip, name)
        for entry in listed.split(", "):
            cells = entry.strip().split("/")
            if len(cells) >= 7 and cells[0].isdigit():
                new_port(cells[0], cells[2], cells[1], cells[4].replace("|", "/"), cells[6].replace("|", "/"))
    for line in text.splitlines():
        line = line.rstrip()
        if m := _REPORT.match(line):
            new_host(m.group(2) or m.group(3), m.group(1) or "")
        elif m := _PORT.match(line):
            if host is None:                        # tableau copié sans son en-tête : la cible de la fiche
                new_host(target)
            new_port(*m.groups()[:4], _REASON.sub("", m.group(5)))
        elif line.startswith("Host script results:") and host is not None:
            port = ET.SubElement(host, "hostscript")
            script = None
        elif line.startswith("|") and port is not None:
            m = _SCRIPT.match(line)
            if m and not line.startswith("|  "):
                script = ET.SubElement(port, "script", id=m.group(1), output=m.group(2) or "")
            elif script is not None:
                script.set("output", f"{script.get('output')}\n{line[2:]}")
    return ET.tostring(root, encoding="unicode")


# ── ffuf : lignes du terminal ─────────────────────────────────────────────────

_FFUF = re.compile(r"^(\S.*?)\s+\[Status: (\d{3}), Size: (\d+), Words: (\d+), Lines: \d+(?:, Duration: [^\]]*)?\]", re.M)
_FFUF_URL = re.compile(r"^ :: URL\s+: (\S+)", re.M)
_FFUF_HEADER = re.compile(r"^ :: Header\s+: (Host: \S*FUZZ\S*)", re.M)


def ffuf_json(text: str, target: str = "") -> str:
    url = _FFUF_URL.search(text)
    argv = _argv(text, "ffuf")
    base = url.group(1) if url else _after(argv, "-u") or f"http://{target}/FUZZ"
    header = _FFUF_HEADER.search(text)
    vhost = header.group(1) if header else next((a for a in argv if re.match(r"(?i)host:.*FUZZ", a)), "")
    rows = []
    for word, status, size, words in _FFUF.findall(text):
        rows.append({"input": {"FUZZ": word}, "status": int(status), "length": int(size), "words": int(words),
                     "url": base.replace("FUZZ", word),
                     "host": vhost.partition(":")[2].strip().replace("FUZZ", word) if vhost else ""})
    return json.dumps({"commandline": vhost, "results": rows})


# ── Reconnaître ───────────────────────────────────────────────────────────────

_KRB = r"^\s*\$krb5(?:asrep|tgs)\$"
KINDS = (
    Kind("nmap-xml", "nmap (XML)", "recon", _has(r"<nmaprun\b"), "nmap", ".xml", binary="nmap"),
    Kind("ffuf-json", "ffuf (JSON)", "recon", _json_with("commandline", "results"), "ffuf", ".json", binary="ffuf"),
    Kind("wpscan", "WPScan (JSON)", "recon", _json_with("target_url", "interesting_findings"), suffix=".json"),
    Kind("nuclei", "nuclei (JSON)", "exploits", _json_with("template-id", "info"), suffix=".json"),
    Kind("httpx", "httpx (JSON)", "recon", _json_with("url", "status_code"), suffix=".json"),
    Kind("nmap", "nmap", "recon", _has(r"^\d{1,5}/(?:tcp|udp)\s+open\s+\S|^Host: \S+ \(\S*\)\s+Ports: "),
         suffix=".xml", convert=nmap_xml),
    Kind("ffuf", "ffuf", "recon", _FFUF.search, suffix=".json", convert=ffuf_json),
    Kind("gobuster", "gobuster", "recon", _has(r"^\S.*?\s+\(Status: \d{3}\)")),
    Kind("feroxbuster", "feroxbuster", "recon", _has(r"^\d{3}\s+[A-Z]+\s+\S+l\s+\S+w\s+\S+c\s+https?://")),
    Kind("nikto", "Nikto", "recon", _has(r"^- Nikto v|^\+ Target IP:")),
    Kind("whatweb", "WhatWeb", "recon", _has(r"^https?://\S+ \[\d{3}[^\]]*\]")),
    Kind("dns", "dig", "enum", _has(r"^\S+\.\s+\d+\s+IN\s+[A-Z]+\s+\S"), binary="dig"),
    Kind("snmp", "snmpwalk", "enum", _has(r"^(?:iso|\.?1)(?:\.\d+)+ = [A-Za-z0-9-]+: |^[A-Z][A-Za-z0-9-]+-MIB::\S+ = "),
         binary="snmpwalk"),
    Kind("showmount", "showmount", "enum", _has(r"^Export list for ")),
    Kind("users", "comptes (NetExec, rpcclient, kerbrute, enum4linux-ng)", "ad",
         _has(r"VALID USERNAME:|^user:\[[^\]]+\]\s+rid:\[|\(SidTypeUser\)|-Username-|^['\"]?\d+['\"]?:[^\S\n]*\n\s+username:"), binary="nxc"),
    Kind("logins", "NetExec", "access",
         _has(r"^[^\S\n]*(?:SMB|WINRM|LDAPS?|MSSQL|RDP|SSH|FTP|WMI)[^\S\n]+\S+[^\S\n]+\d+[^\S\n]+.*?\[[+-]\] [^:\n\[]*:"), binary="nxc"),
    Kind("hashes", "hashes Kerberos (impacket)", "ad", _has(_KRB), binary="impacket-GetUserSPNs"),
    Kind("secretsdump", "secretsdump", "ad", _has(r"^(?:[^\\\s:]+\\)?[^:\s]+:\d+:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::"),
         binary="impacket-secretsdump"),
    Kind("responder", "hashes NetNTLMv2 (Responder)", "ad",
         _has(r"(?<![^\s:])[^\s:]+::[^\s:]*:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+")),
    Kind("hydra", "hydra", "access", _has(r"^\[\d+\]\[[\w-]+\]\s+host:")),
)
_PROMPT = r"^[^\n]{0,120}?[$#❯]\s*(?:sudo\s+)?"


def _shorten(text: str) -> str:
    """Lignes coupées à 20 000 caractères : aucun outil n'en affiche de plus longues, et elles figeraient la lecture."""
    return "\n".join(line[:20_000] for line in text.split("\n"))


def detect(text: str) -> list[Kind]:
    """Les outils reconnus. Un fichier (XML, JSON) n'en porte qu'un ; un terminal peut en montrer plusieurs."""
    whole = next((k for k in KINDS if k.suffix and not k.convert and k.match(text)), None)
    if whole:
        return [whole]
    text = _shorten(text)
    return [k for k in KINDS if (k.convert or not k.suffix) and k.match(text)]


def _argv(text: str, binary: str) -> list[str]:
    """La commande de cet outil, si le texte la montre après une invite (« └─$ nmap -sV … »)."""
    m = re.search(rf"{_PROMPT}((?:\S*/)?{re.escape(binary)}\s[^\n]*)$", text, re.M)
    try:
        return shlex.split(m.group(1)) if m else []
    except ValueError:
        return []


def _after(argv: list[str], *flags: str) -> str:
    return next((argv[i + 1] for i, a in enumerate(argv[:-1]) if a in flags), "")


def _console(kind: Kind, text: str, state) -> str:
    """Le texte précédé de sa commande, comme le log d'un job : certains parseurs y lisent l'URL visée."""
    argv = _argv(text, kind.binary or kind.id)
    if kind.id in ("gobuster", "nikto") and not _after(argv, "-u", "--url", "-h", "-host"):
        url = re.search(r"^\[\+\] Url:\s+(\S+)", text, re.M)
        ip, port = (re.search(rf"^\+ Target {what}:\s+(\S+)", text, re.M) for what in ("IP", "Port"))
        base = url.group(1) if url else f"http://{ip.group(1)}:{port.group(1)}" if ip and port else \
            (state.urls or [f"http://{state.target}"])[0]
        argv = [kind.id, "-h" if kind.id == "nikto" else "-u", base.removesuffix(":80")]
    return f"$ {shlex.join(argv)}\n{text}" if argv else text


# ── Lire ──────────────────────────────────────────────────────────────────────

def _in_scope(state, text: str) -> Callable[[str], bool]:
    """Machines acceptées : celles du scope, et l'IP d'une machine nommée dans le scope."""
    from chocoscan.workspace import host_in_scope

    known = {s.host for s in state.services} | {h.ip for h in state.hostnames if h.ip}
    for m in re.finditer(r"^Nmap scan report for (\S+) \(([\da-fA-F.:]+)\)", text, re.M):
        if host_in_scope(m.group(1), state.scope, state.exclude):
            known.add(m.group(2))
    known = {h for h in known if not (state.exclude and host_in_scope(h, state.exclude))}
    return lambda host: not host or not state.scope or host in known or host_in_scope(host, state.scope, state.exclude)


def _host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def read(text: str, base: Path, state):
    """`(ParseResult, outils reconnus, machines laissées de côté)`. `base` : préfixe des fichiers relus par les parseurs."""
    from chocoscan import docsecrets
    from chocoscan.hashes import new_cred
    from chocoscan.parsers import ParseResult, get_parser
    from chocoscan.parsers.ffuf import domain_ip
    from chocoscan.workspace import HostName

    res, kinds = ParseResult(), detect(text)
    if re.search(r"<!(?:ENTITY|DOCTYPE)[^>]*\[", text[:4096]):         # nmap n'en écrit jamais
        kinds = []
    if not any(k.suffix and not k.convert for k in kinds):
        text = _shorten(text)
    for kind in kinds:
        if kind.suffix:
            data = kind.convert(text, state.target) if kind.convert else text
            Path(f"{base}{kind.suffix}").write_text(data, encoding="utf-8")
        got = get_parser(kind.parser or kind.id)(base, _console(kind, text, state), state)
        for f in fields(ParseResult):
            old, new = getattr(res, f.name), getattr(got, f.name)
            old.update(new) if isinstance(old, dict) else old.extend(new)
    if not kinds:                                   # texte quelconque : mots de passe et noms d'hôte qu'il contient
        res.creds = [new_cred(user=u, secret=s, kind=k, source="résultat importé")
                     for u, s, k in docsecrets.scan_text(text)]
        ip = domain_ip(state)
        res.hostnames = [HostName(h, ip, "résultat importé", "host")
                         for h in sorted(docsecrets.hostnames(text, state.domain))[:50]]

    ok, skipped = _in_scope(state, text), set()

    def keep(items, *hosts: Callable):
        out = []
        for item in items:
            outside = {h for get in hosts if (h := get(item)) and not ok(h)}
            skipped.update(outside)
            if not outside:
                out.append(item)
        return out
    res.services = keep(res.services, lambda s: s.host)
    res.urls = keep(res.urls, _host)
    res.findings = keep(res.findings, lambda f: f.host, lambda f: _host(f.url))
    res.hostnames = keep(res.hostnames, lambda h: h.ip)
    res.logins = keep(res.logins, lambda x: x.host)
    return res, kinds, sorted(skipped)


def summary(res) -> list[str]:
    """Une ligne par sorte de résultat, pour relire avant de ranger."""
    def line(items, one: str, many: str, show: Callable) -> str:
        shown = list(dict.fromkeys(str(show(x)) for x in items))
        return f"{len(items)} {many if len(items) > 1 else one} : " + ", ".join(shown[:12]) + ("…" if len(shown) > 12 else "")
    rows = ((res.services, "service", "services", lambda s: f"{s.port}/{s.protocol} {s.name}".strip()),
            (res.urls, "site", "sites", str),
            (res.findings, "résultat", "résultats", lambda f: f.title[:90]),
            (res.webapps, "application", "applications", lambda a: f"{a.name} {a.version}"),
            (res.users, "utilisateur", "utilisateurs", lambda u: u.name),
            (res.creds, "identifiant", "identifiants", lambda c: f"{c.user or '?'} ({c.kind})"),
            (res.logins, "essai de connexion", "essais de connexion",
             lambda x: f"{x.user} {'accepté' if x.success else 'refusé'} ({x.proto})"),
            (res.hostnames, "nom d'hôte", "noms d'hôte", lambda h: h.name))
    return [line(*row) for row in rows if row[0]]


def preview(text: str, state) -> dict:
    with tempfile.TemporaryDirectory(prefix="choco-import-") as tmp:
        res, kinds, skipped = read(text, Path(tmp) / "import", state)
    return {"kinds": [k.label for k in kinds], "found": summary(res), "skipped": skipped[:10]}


def parse(base: Path, console: str, state):
    """Parseur du job « import » : le log est le texte importé."""
    from chocoscan.parsers import output
    return read(output(console), base, state)[0]


def tool_for(kinds: list[Kind]) -> Tool:
    label = " + ".join(k.label for k in kinds[:3]) if kinds else "texte"
    return Tool(id=TOOL_ID, name=f"Importé : {label}", phase=kinds[0].phase if kinds else "recon", cmd="", parser=TOOL_ID)


def command(text: str, kinds: list[Kind], filename: str = "") -> list[str]:
    """La vraie commande quand le texte la montre, pour le journal et le rapport."""
    for kind in kinds:
        if argv := _argv(text, kind.binary or kind.id):
            return argv
    m = re.search(r"<nmaprun\b[^>]*\bargs=\"([^\"]{1,2000})\"|^# Nmap [^\n]{1,200}? as: (nmap [^\n]+)$", text, re.M)
    try:
        if kinds and kinds[0].id == "ffuf-json":
            return shlex.split(str(json.loads(text)["commandline"])) or ["import", filename or "texte collé"]
        return shlex.split(m.group(1) or m.group(2)) if m else ["import", filename or "texte collé"]
    except ValueError:
        return ["import", filename or "texte collé"]
