"""
Pense-bêtes : checklists en Markdown, cochées cible par cible.

Format (simple à écrire à la main) :

    # Titre du document
    Texte d'intro libre.

    ## 2. Découverte et ports
    ### SMB (139/445) {ports: 139,445}
    - [ ] Session nulle, partages :: nxc smb $IP -u '' -p '' --shares {auto: nxc-smb}

- `## ` et `### ` = sections ; une sous-section hérite des étiquettes de sa section
- `- [ ] Titre :: commande ou note` = une case (le `::` est optionnel)
- `- [ ] Titre >> explication :: commande` = une case avec un texte explicatif
- un paragraphe sous un titre de section = texte d'introduction de la section
- `{ports: 139,445}` = section pertinente seulement si un de ces ports est ouvert
- `{web}` = section pertinente seulement s'il y a un service web
- `{windows}` = section inutile sur une cible reconnue comme Linux
- `{auto: outil1,outil2}` = case considérée comme faite si ChocoScan a lancé l'outil

Documents fournis : chocoscan/docs/*.md. Les tiens : ~/.chocoscan/docs/*.md
(même nom = remplace celui fourni).
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from chocoscan.workspace import home_dir, linux_only

BUILTIN_DIR = Path(__file__).with_name("docs")
DOC_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
TAG_RE = re.compile(r"\s*\{(ports|web|windows|auto)(?::\s*([^}]*))?\}")
ITEM_RE = re.compile(r"^\s*[-*]\s+\[( |x|X)\]\s+(.*)$")


# Service -> cases qui en parlent : (port habituel, mot du libellé, noms donnés par nmap). Le port
# habituel retrouve la section d'un service déplacé (SSH sur 2222) ; sans mot, toute la section compte.
SERVICES = (
    (21, "", {"ftp", "ftps", "ftp-data"}), (22, "", {"ssh"}), (25, "", {"smtp", "smtps", "submission"}),
    (110, "", {"pop3", "pop3s"}), (143, "", {"imap", "imaps"}), (23, "Telnet", {"telnet", "telnets"}),
    (53, "", {"domain"}), (69, "TFTP", {"tftp"}), (111, "", {"rpcbind"}), (137, "NetBIOS", {"netbios-ns"}),
    (161, "", {"snmp"}), (389, "", {"ldap", "ldapssl", "globalcatldap", "globalcatldapssl"}),
    (445, "", {"microsoft-ds", "netbios-ssn"}), (623, "IPMI", {"asf-rmcp"}), (873, "rsync", {"rsync"}),
    (1433, "MSSQL", {"ms-sql-s", "ms-sql2000"}), (1521, "Oracle", {"oracle", "oracle-tns"}), (2049, "", {"nfs", "nfs_acl"}),
    (2375, "Docker", {"docker"}), (3306, "MySQL", {"mysql"}), (3389, "RDP", {"ms-wbt-server"}),
    (5000, "Registry", set()), (5432, "PostgreSQL", {"postgresql"}), (5900, "VNC", {"vnc"}), (5985, "WinRM", {"wsman"}),
    (6379, "Redis", {"redis"}), (6443, "Kubernetes", {"kubernetes"}), (9200, "Elasticsearch", {"elasticsearch"}),
    (11211, "Memcached", {"memcached", "memcache"}), (27017, "MongoDB", {"mongodb", "mongod"}),
)
HTTP_APIS = {2375, 2376, 5985, 5986, 6443, 9200, 10250}     # du HTTP, mais pas un site à explorer
SAME_AS = {2376: 2375, 5986: 5985, 10250: 6443}
UNKNOWN = "Port inconnu"


def user_docs_dir() -> Path:
    return home_dir() / "docs"


def _tags(text: str) -> tuple[str, dict]:
    tags: dict = {}
    for m in TAG_RE.finditer(text):
        key, val = m.group(1), (m.group(2) or "").strip()
        if key == "ports":
            tags["ports"] = [int(p) for p in re.findall(r"\d+", val)]
        elif key in ("web", "windows"):
            tags[key] = True
        else:
            tags["auto"] = [t.strip() for t in val.split(",") if t.strip()]
    return TAG_RE.sub("", text).strip(), tags


def _item_id(section: str, label: str, seen: set) -> str:
    base = hashlib.sha1(f"{section}|{label}".encode()).hexdigest()[:10]
    iid, n = base, 1
    while iid in seen:                       # deux cases identiques dans la même section
        n += 1
        iid = f"{base}-{n}"
    seen.add(iid)
    return iid


def parse(md: str) -> dict:
    title, intro, sections = "", [], []
    parent_tags: dict = {}
    parent_title = ""
    seen: set = set()
    current = None
    for line in md.splitlines():
        if line.lstrip().startswith("<!--") or not line.strip():
            continue
        if line.startswith("# ") and not title:
            title = line[2:].strip()
            continue
        if line.startswith("## ") or line.startswith("### "):
            level = 2 if line.startswith("## ") else 3
            text, tags = _tags(line[level + 1:])
            if level == 2:
                parent_tags, parent_title = tags, text
                inherited = tags
            else:
                inherited = {**parent_tags, **tags}
            current = {"id": hashlib.sha1(f"{parent_title}|{text}".encode()).hexdigest()[:8],
                       "title": text, "level": level, "parent": parent_title if level == 3 else "",
                       "ports": inherited.get("ports", []), "web": inherited.get("web", False),
                       "windows": inherited.get("windows", False), "text": "", "items": []}
            sections.append(current)
            continue
        m = ITEM_RE.match(line)
        if m:
            text, tags = _tags(m.group(2))
            label, _, body = text.partition("::")
            label, _, note = label.partition(">>")
            if current is None:
                current = {"id": "general", "title": "Général", "level": 2, "parent": "",
                           "ports": [], "web": False, "windows": False, "text": "", "items": []}
                sections.append(current)
            current["items"].append({
                "id": _item_id(f"{current['parent']}|{current['title']}", label.strip(), seen),
                "label": label.strip(), "note": note.strip(), "body": body.strip(),
                "auto": tags.get("auto", []),
            })
            continue
        if current is None:
            intro.append(line.strip())
        elif not current["items"]:
            current["text"] = (current["text"] + " " + line.strip()).strip()   # intro de la section
        elif current["items"]:
            current["items"][-1]["body"] += " " + line.strip()     # suite d'une case sur plusieurs lignes
    return {"title": title or "Sans titre", "intro": " ".join(intro), "sections": sections,
            "count": sum(len(s["items"]) for s in sections)}


def list_docs() -> dict[str, Path]:
    docs = {p.stem: p for p in sorted(BUILTIN_DIR.glob("*.md"))}
    udir = user_docs_dir()
    if udir.exists():
        docs.update({p.stem: p for p in sorted(udir.glob("*.md"))})
    return docs


def load(doc_id: str) -> dict:
    if not DOC_ID_RE.match(doc_id):
        raise KeyError(doc_id)
    path = list_docs().get(doc_id)
    if path is None:
        raise KeyError(doc_id)
    doc = parse(path.read_text(encoding="utf-8"))
    doc["id"] = doc_id
    doc["custom"] = path.parent != BUILTIN_DIR
    return doc


def _usual(svc) -> tuple[int, str]:
    """(port habituel, mot du libellé) d'un service, d'après son nom, sinon d'après son port."""
    name = svc.name.lower().removeprefix("ssl/").rstrip("?")
    port = SAME_AS.get(svc.port, svc.port)
    row = next((r for r in SERVICES if name in r[2]), None) or next((r for r in SERVICES if r[0] == port), None)
    return (row[0], row[1]) if row else (svc.port, "")


def guide(doc: dict, svc) -> dict | None:
    """Où un doc parle d'un service : `{section, items, usual}` (les cases qui le nomment, et son port
    habituel, celui des commandes). Un service dont rien ne parle renvoie à la case « Port inconnu »."""
    from chocoscan.parsers.nmap import is_http

    sections = [s for s in doc["sections"] if s["items"]]
    usual, word = _usual(svc)

    def found(sec: dict, items: list[str]) -> dict:
        return {"section": sec["id"], "items": items, "usual": svc.port if svc.port in sec["ports"] else usual}

    def named(word: str, among: list[dict]) -> dict | None:
        for sec in among:
            items = [it["id"] for it in sec["items"] if word.lower() in it["label"].lower()]
            if items:
                return found(sec, items)
        return None

    if is_http(svc) and svc.port not in HTTP_APIS and "registry" not in svc.product.lower():
        usual = svc.port
        sec = next((s for s in sections if s["web"]), None)
        return found(sec, []) if sec else None
    about = [s for s in sections if {svc.port, usual} & set(s["ports"])]
    if word and (hit := named(word, about) or named(word, sections)):
        return hit
    if about:
        return found(about[0], [])
    usual = svc.port
    return named(UNKNOWN, sections)


def for_workspace(doc: dict, state, done_tools: set[str]) -> dict:
    """Ajoute à un doc : cases cochées, cases faites par ChocoScan, sections pertinentes."""
    from chocoscan.parsers.nmap import is_http

    ports = {p for s in state.services for p in (s.port, _usual(s)[0])}
    has_web = any(is_http(s) for s in state.services) or bool(state.urls)
    linux = linux_only(state)
    checked = set(state.checklist.get(doc["id"], []))
    for sec in doc["sections"]:
        # Section sans étiquette : toujours pertinente. Avec {ports} et/ou {web} :
        # pertinente si un des ports est ouvert ou (pour {web}) s'il y a du web.
        if sec["ports"] or sec["web"]:
            relevant = bool(ports & set(sec["ports"])) or (sec["web"] and has_web)
        else:
            relevant = True
        if sec["windows"] and linux:
            relevant = False
        sec["relevant"] = relevant if state.services else True   # rien de scanné : tout afficher
        for it in sec["items"]:
            it["checked"] = it["id"] in checked
            it["auto_done"] = [t for t in it["auto"] if t in done_tools]
    doc["services"] = [{"host": s.host, "port": s.port, "protocol": s.protocol, "name": s.name, **found}
                       for s in state.services if (found := guide(doc, s))]
    total = [it for s in doc["sections"] for it in s["items"]]
    doc["done"] = sum(1 for it in total if it["checked"] or it["auto_done"])
    return doc
