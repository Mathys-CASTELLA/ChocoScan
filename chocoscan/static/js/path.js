// « Chemin d'attaque » en petit, au-dessus des jobs : le dessin de la Vue d'ensemble réduit, plus les hôtes vus
// sur le réseau de la cible ouverte. Un clic l'affiche ou le masque, quel que soit l'onglet.
"use strict";

const PATH = { data: null, json: "", timer: null };
const PATH_SEEN = 5;

// Ce que la case dit sous le nom : tunnel 🔀, puis le compte du shell ouvert (👑 si root) ou l'adresse
const pathSub = (n) => `${n.tunnel ? "🔀 " : ""}${n.shell ? `${n.shell.root ? "👑" : "🐚"} ${n.shell.user || n.target}` : n.target}`;

function pathTip(n) {
  if (n.stage === "vu") return n.why || n.target;
  const shell = n.shell ? ` · shell ouvert${n.shell.user ? ` (${n.shell.user})` : ""}` : "";
  return `${n.target} · ${(STAGE[n.stage] || [n.stage])[0]}${shell}${n.tunnel ? " · tunnel actif" : ""}`;
}

function pathView(d) {
  // Un shell ouvert vaut au moins « accès », un shell root « root », même avant qu'un flag soit noté
  const nodes = d.nodes.map((n) => (n.shell ? { ...n, stage: n.shell.root || n.stage === "root" ? "root" : "accès" } : n));
  const current = nodes.find((n) => n.name === d.name);
  const seen = (title, target, extra) => ({ name: `?${title}`, title, target, stage: "vu", parent: d.name,
    depth: current.depth + 1, ...extra });
  const hosts = d.seen.slice(0, PATH_SEEN).map((t) => seen(t.ip, "+ Cible", { ip: t.ip, why: t.why }));
  if (d.seen.length > PATH_SEEN) hosts.push(seen(`+ ${d.seen.length - PATH_SEEN} autre(s)`, "onglet Pivot", { more: true }));

  const tunnels = new Set(nodes.filter((n) => n.tunnel).map((n) => n.name));
  const edges = [...d.edges, ...hosts.map((n) => ({ from: d.name, to: n.name, kind: "seen" }))];
  const map = chainMap({ nodes: [...nodes, ...hosts], edges: edges.map((e) => ({ ...e, live: tunnels.has(e.from) })) }, {
    mini: true,
    me: (NET.info && NET.info.lhost) || "ta machine",
    sub: pathSub,
    tip: pathTip,
    open: (n) => {
      if (n.more) return goTab("pivot");
      if (n.ip) return newWorkspaceDialog({ name: `interne-${n.ip.replace(/\./g, "-")}`, target: n.ip, scope: n.ip,
        mission: S.state.mission || "", via: S.ws });
      return n.name === S.ws ? goTab("dashboard") : loadWorkspaces(n.name);
    },
  });

  const alone = !hosts.length && !nodes.some((n) => n.parent === d.name);
  return [map, alone ? h("p", { class: "muted small" }, "Rien de connu derrière pour l'instant. ",
    h("a", { href: "#", onclick: (e) => { e.preventDefault(); goTab("pivot"); } }, "Rechercher un pivot")) : null]
    .filter(Boolean);
}

// Relit le chemin, et ne redessine que s'il a changé
async function updatePath(body = $("#path .path-body")) {
  const ws = S.ws;
  if (!body || !ws) return;
  let d;
  try { d = await api(`/api/workspaces/${ws}/path`); } catch (e) {
    PATH.json = "";
    return body.replaceChildren(h("p", { class: "error" }, e.message));
  }
  if (S.ws !== ws) return;
  const json = JSON.stringify([d, NET.info && NET.info.lhost]);
  if (json === PATH.json && body.querySelector(".chain")) return;
  PATH.json = json; PATH.data = d;
  body.replaceChildren(...pathView(d));
}

// Le serveur annonce quelque chose (sortie d'un shell, job, journal) : au plus une relecture toutes les 1,5 s
function touchPath() {
  if (PATH.timer) return;
  PATH.timer = setTimeout(() => { PATH.timer = null; if ($("#path details")?.open) updatePath(); }, 1500);
}

function pathBody() {
  const body = h("div", { class: "path-body" });
  if (PATH.data && PATH.data.name === S.ws) body.replaceChildren(...pathView(PATH.data));
  else body.append(h("p", { class: "muted small" }, "Chargement…"));
  updatePath(body);
  return body;
}

function drawPath() {
  const box = $("#path");
  if (!S.state) return box.replaceChildren();
  if (box.firstChild && box.dataset.ws === S.ws) return void updatePath();   // déjà là : seul le dessin change
  box.dataset.ws = S.ws; PATH.json = ""; PATH.data = null;
  box.replaceChildren(foldPanel("chemin", "🗺 Chemin d'attaque", "toi, la machine, son réseau", pathBody));
}

function setupPath() {
  onShells($("#path"), drawPath);
  // Filet : un tunnel qui tombe ou une IP qui change n'annoncent rien
  setInterval(() => { if (!document.hidden) touchPath(); }, 10000);
}
