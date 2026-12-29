"""
Mission : plusieurs cibles d'un même engagement (un domaine AD, un réseau atteint par pivot).

Chaque cible garde son propre workspace. Une mission n'est qu'un nom commun (`State.mission`)
et, pour une machine atteinte en passant par une autre, le nom de cette autre (`State.via`).
Tout le reste est calculé à la demande, donc rien n'est stocké en double :

- `vault()` : le coffre, tous les identifiants de la mission, avec où ils ont été trouvés et
  où ils sont valides. `import_creds()` en copie dans une cible, à tester (jamais « valide »).
- `chain()` : la carte du chemin d'attaque. Qui mène à qui, par un pivot ou par un identifiant
  trouvé sur une machine et valide sur une autre.
"""

from __future__ import annotations

import uuid

from chocoscan import filecache
from chocoscan import overview
from chocoscan.journal import add_entry
from chocoscan.workspace import Cred, State, Workspace, natural

MAX_NAME = 60
ORIGIN = "mission · "            # début de `source` d'un identifiant copié depuis le coffre


def clean_name(name: str) -> str:
    name = " ".join(str(name or "").split())
    if len(name) > MAX_NAME or not name.isprintable():
        raise ValueError(f"Nom de mission : {MAX_NAME} caractères au plus")
    return name


def load_all() -> dict[str, State]:
    """Toutes les cibles lisibles (une cible abîmée ne cache pas les autres), relues seulement quand elles
    changent. En lecture seule : pour modifier une cible, passer par Workspace.update."""
    out = {}
    for name in Workspace.list_all():
        ws = Workspace(name)
        try:
            out[name] = filecache.cached(("fiche", str(ws.state_file)), [ws.state_file], ws.load)
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            continue
    return out


def way_in(ws: Workspace) -> list[Workspace]:
    """Machines par lesquelles on passe pour atteindre cette cible (`State.via`), la plus proche d'abord."""
    out, seen, cur = [], {ws.name}, ws
    while True:
        try:
            via = filecache.cached(("fiche", str(cur.state_file)), [cur.state_file], cur.load).via
            cur = Workspace(via, root=ws.dir.parent)
        except (OSError, ValueError, TypeError, KeyError, AttributeError):       # plus de machine de passage
            return out
        if via in seen or not cur.exists():
            return out
        seen.add(via)
        out.append(cur)


def members(states: dict[str, State], mission: str) -> dict[str, State]:
    return {n: st for n, st in states.items() if mission and st.mission == mission}


def join(ws: Workspace, mission: str | None = None, via: str | None = None) -> State:
    """Range la cible dans une mission et/ou note par quelle machine on l'atteint.

    `None` = ne pas toucher, "" = retirer. Passer par une machine met dans la même mission ;
    si elle n'en a pas encore, une mission à son nom est créée pour les deux.
    """
    states = load_all()
    st = states.get(ws.name) or ws.load()
    mission = st.mission if mission is None else clean_name(mission)
    chosen = via is not None
    via = st.via if via is None else str(via or "")
    if via and chosen:
        if via not in states:
            raise ValueError(f"Cible inconnue : {via}")
        seen, cur = {ws.name}, via
        while cur:                                # A par B, B par A : la carte n'aurait plus de départ
            if cur in seen:
                raise ValueError(f"{via} est déjà atteinte en passant par {ws.name}")
            seen.add(cur)
            cur = states[cur].via if cur in states else ""
        parent = states[via]
        if not parent.mission:
            created = mission or via
            Workspace(via).update(lambda s: setattr(s, "mission", created))
            mission = created
        else:
            mission = parent.mission
    elif via and (via not in states or states[via].mission != mission):
        via = ""                                  # la cible change de mission sans sa machine de passage

    def apply(s):
        s.mission, s.via = mission, via
    return ws.update(apply)


# ── Coffre ────────────────────────────────────────────────────────────────────

def _key(c: Cred) -> tuple:
    return c.user.strip().lower(), c.secret.strip(), c.kind


def vault(states: dict[str, State], here: str = "") -> list[dict]:
    """Identifiants de ces cibles, sans doublon ; `here` = cible ouverte."""
    found: dict[tuple, dict] = {}
    for name, st in states.items():
        for c in st.creds:
            item = found.setdefault(_key(c), {
                "user": c.user, "secret": c.secret, "kind": c.kind, "where": [], "here": False})
            item["where"].append({"ws": name, "id": c.id, "service": c.service, "source": c.source,
                                  "valid": c.valid, "copied": c.source.startswith(ORIGIN)})
            item["here"] = item["here"] or name == here
    out = list(found.values())
    for item in out:
        item["where"].sort(key=lambda w: (w["copied"], w["ws"]))         # l'endroit de la trouvaille d'abord
        item["valid_on"] = sorted({w["ws"] for w in item["where"] if w["valid"]})
    out.sort(key=lambda i: (i["here"], -len(i["valid_on"]), i["user"].lower()))
    return out


def import_creds(ws: Workspace, refs: list[tuple[str, str]]) -> int:
    """Copie dans cette cible des identifiants d'autres cibles de sa mission ; renvoie le nombre ajouté."""
    states = load_all()
    mission = ws.load().mission
    if not mission:
        raise ValueError("Cette cible n'est dans aucune mission")
    group = members(states, mission)
    picked = []
    for name, cred_id in refs:
        cred = next((c for c in group[name].creds if c.id == cred_id), None) if name in group else None
        if cred is None:
            raise ValueError("Identifiant introuvable dans cette mission")
        picked.append((name, cred))
    added = []

    def apply(st):
        known = {_key(c) for c in st.creds}
        for name, c in picked:
            if _key(c) in known:
                continue
            known.add(_key(c))
            source = c.source if c.source.startswith(ORIGIN) else f"{ORIGIN}{name}" + (f" ({c.source})" if c.source else "")
            st.creds.append(Cred(id=uuid.uuid4().hex[:8], user=c.user, secret=c.secret, kind=c.kind, source=source))
            added.append(c.user or "?")
        if added:
            add_entry(st, "cred", f"{len(added)} identifiant(s) repris de la mission {mission} : "
                      + ", ".join(added[:8]) + ("…" if len(added) > 8 else ""), phase="access")
    ws.update(apply)
    return len(added)


# ── Chemin d'attaque ──────────────────────────────────────────────────────────

def chain(states: dict[str, State]) -> dict:
    """Carte d'une mission : `nodes` (avec `depth` et `parent` pour le dessin) et `edges`."""
    edges = [{"from": st.via, "to": n, "kind": "pivot", "label": "pivot"}
             for n, st in states.items() if st.via in states and st.via != n]
    for item in vault(states):
        origin = item["where"][0]
        for name in item["valid_on"]:
            if origin["copied"] or name == origin["ws"]:
                continue                          # trouvé ailleurs que dans la mission, ou valide sur place
            edges.append({"from": origin["ws"], "to": name, "kind": "cred",
                          "label": item["user"] or item["kind"]})

    parent = {}
    for e in sorted(edges, key=lambda e: e["kind"] != "pivot"):          # le pivot prime sur l'identifiant
        cur, loop = e["from"], False
        while cur:
            loop = loop or cur == e["to"]
            cur = parent.get(cur, "") if not loop else ""
        if e["to"] not in parent and not loop:
            parent[e["to"]] = e["from"]

    def depth(n: str) -> int:
        return 1 + depth(parent[n]) if n in parent else 0
    nodes = [{"name": n, "target": st.target, "domain": st.domain,
              "stage": overview.stage(st, overview._flags(st)), "parent": parent.get(n, ""), "depth": depth(n)}
             for n, st in states.items()]
    nodes.sort(key=lambda x: (x["depth"], natural(x["name"])))
    return {"nodes": nodes, "edges": edges}


def attack_path(states: dict[str, State], name: str, net_map: dict | None = None) -> dict:
    """Le chemin de la mission d'une cible, plus les hôtes vus sur son réseau qui ne sont pas encore des cibles."""
    st = states[name]
    group = members(states, st.mission) if st.mission else {name: st}

    # Hôtes repérés par « Rechercher un pivot » : ceux que ta machine ne voit pas et qui ne sont pas déjà des cibles
    net_map = net_map or {}
    known = {s.target for s in group.values()}
    known |= {ip for i in net_map.get("interfaces", []) for ip in i.get("ips", [])}
    seen = [{"ip": t["ip"], "why": t.get("why", "")} for t in net_map.get("targets", [])
            if not t.get("reachable") and t["ip"] not in known]
    return {"name": name, **chain(group), "seen": seen}


def all_chains(states: dict[str, State]) -> list[dict]:
    """Une carte par mission d'au moins deux cibles, pour la vue d'ensemble."""
    names = sorted({st.mission for st in states.values() if st.mission})
    groups = ((n, members(states, n)) for n in names)
    return [{"mission": n, **chain(g)} for n, g in groups if len(g) > 1]
