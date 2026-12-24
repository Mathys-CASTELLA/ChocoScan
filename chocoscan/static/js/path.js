// « Chemin d'attaque » en petit, au-dessus des jobs : le dessin de la Vue d'ensemble réduit, plus les hôtes vus
// sur le réseau de la cible ouverte. Un clic l'affiche ou le masque, quel que soit l'onglet.
"use strict";

const PATH = { data: null };
const PATH_SEEN = 5;

const liveShells = () => SH.list.filter((s) => s.alive && (s.connected || s.tool !== "listener"));

function pathView(d) {
  const shell = liveShells().length > 0;
  const current = d.nodes.find((n) => n.name === d.name);
  const seen = (title, target, extra) => ({ name: `?${title}`, title, target, stage: "vu", parent: d.name,
    depth: current.depth + 1, ...extra });
  const hosts = d.seen.slice(0, PATH_SEEN).map((t) => seen(t.ip, "+ Cible", { ip: t.ip, why: t.why }));
  if (d.seen.length > PATH_SEEN) hosts.push(seen(`+ ${d.seen.length - PATH_SEEN} autre(s)`, "onglet Pivot", { more: true }));

  const hasShell = (n) => shell && n.name === d.name;
  const map = chainMap({ nodes: [...d.nodes, ...hosts],
    edges: [...d.edges, ...hosts.map((n) => ({ from: d.name, to: n.name, kind: "seen" }))] }, {
    mini: true,
    me: (NET.info && NET.info.lhost) || "ta machine",
    sub: (n) => (hasShell(n) ? `🐚 ${n.target}` : n.target),
    tip: (n) => (n.stage === "vu" ? n.why || n.target
      : `${n.target} · ${(STAGE[n.stage] || [n.stage])[0]}${hasShell(n) ? " · shell ouvert" : ""}`),
    open: (n) => {
      if (n.more) return goTab("pivot");
      if (n.ip) return newWorkspaceDialog({ name: `interne-${n.ip.replace(/\./g, "-")}`, target: n.ip, scope: n.ip,
        mission: S.state.mission || "", via: S.ws });
      return n.name === S.ws ? goTab("dashboard") : loadWorkspaces(n.name);
    },
  });

  const alone = !hosts.length && !d.nodes.some((n) => n.parent === d.name);
  return [map, alone ? h("p", { class: "muted small" }, "Rien de connu derrière pour l'instant. ",
    h("a", { href: "#", onclick: (e) => { e.preventDefault(); goTab("pivot"); } }, "Rechercher un pivot")) : null]
    .filter(Boolean);
}

function pathBody() {
  const ws = S.ws, body = h("div", { class: "path-body" });
  const show = () => body.replaceChildren(...pathView(PATH.data));
  if (PATH.data && PATH.data.name === ws) show();                 // pas de clignotement entre deux mises à jour
  else body.append(h("p", { class: "muted small" }, "Chargement…"));
  api(`/api/workspaces/${ws}/path`)
    .then((d) => { if (S.ws === ws) { PATH.data = d; show(); } })
    .catch((e) => body.replaceChildren(h("p", { class: "error" }, e.message)));
  return body;
}

function drawPath() {
  const box = $("#path");
  if (!S.state) return box.replaceChildren();
  const scroll = box.querySelector(".path-body")?.scrollTop || 0;
  box.replaceChildren(foldPanel("chemin", "🗺 Chemin d'attaque", "toi, la machine, son réseau", pathBody));
  const body = box.querySelector(".path-body");
  if (body) body.scrollTop = scroll;
}

// Un shell qui arrive ou qui tombe ne redessine pas l'onglet : l'encart suit tout seul
const setupPath = () => onShells($("#path"), drawPath);
