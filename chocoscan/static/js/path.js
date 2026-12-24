// « Chemin d'attaque » en petit, au-dessus des jobs : toi, la machine, puis son réseau. Un clic l'affiche ou le masque.
"use strict";

const PATH = { data: null };
const PATH_SEEN = 6;
const PATH_LINK = { "nouvelle": "pas encore scannée", "énumération": "en cours d'énumération", "accès": "accès obtenu", "root": "root obtenu" };

const liveShells = () => SH.list.filter((s) => s.alive && (s.connected || s.tool !== "listener"));
const gained = (stage) => stage === "accès" || stage === "root";

function pathNode(icon, title, sub, { current = false, open = null, extra = null, hint = "" } = {}) {
  const name = open ? h("button", { class: "ghost small grow path-name", title: hint || "Ouvrir cette cible", onclick: open }, title)
    : h("strong", { class: "grow path-name" }, title);
  return h("div", { class: `path-node${current ? " current" : ""}`, title: hint }, h("span", {}, icon), name,
    h("span", { class: "muted small" }, sub), extra);
}

// Le trait entre deux machines dit comment on passe de l'une à l'autre (plein : accès obtenu)
const pathLink = (label, done) => h("div", { class: `path-link${done ? "" : " todo"}` }, label);

const pathMachine = (n, opts = {}) => pathNode(n.stage === "root" ? "👑" : "🖥", n.name, n.target,
  { open: () => loadWorkspaces(n.name), ...opts });

function pathRows(d) {
  const rows = [pathNode("💻", "Toi", (NET.info && NET.info.lhost) || "")];
  for (const n of d.before) rows.push(pathLink(PATH_LINK[n.stage], gained(n.stage)), pathMachine(n));

  const m = d.machine, shells = liveShells();
  const badge = shells.length ? h("span", { class: "badge ok" }, "🐚 shell") : null;
  rows.push(pathLink(shells.length ? "shell ouvert" : PATH_LINK[m.stage], shells.length > 0 || gained(m.stage)),
    pathMachine(m, { current: true, extra: badge, hint: "La cible ouverte : voir sa carte complète",
      open: () => goTab("dashboard") }));

  const behind = d.behind.map((n) => h("div", {}, pathLink(n.why || "son réseau", gained(n.stage)), pathMachine(n)));
  const seen = d.seen.slice(0, PATH_SEEN).map((t) => pathNode("❔", t.ip, "", { hint: t.why, extra:
    h("button", { class: "ghost small", title: `${t.why} : en faire une cible ChocoScan`,
      onclick: () => newWorkspaceDialog({ name: `interne-${t.ip.replace(/\./g, "-")}`, target: t.ip, scope: t.ip,
        mission: S.state.mission || "", via: S.ws }) }, "+ Cible") }));
  const seenLink = seen.length ? pathLink("vus sur son réseau, pas encore attaqués", false) : null;
  if (behind.length || seen.length) rows.push(h("div", { class: "path-behind" }, ...behind, seenLink, ...seen,
    d.seen.length > PATH_SEEN ? h("button", { class: "ghost small", onclick: () => goTab("pivot") },
      `+ ${d.seen.length - PATH_SEEN} autre(s) dans l'onglet Pivot`) : null));
  else rows.push(h("p", { class: "muted small" }, "Rien de connu derrière pour l'instant. ",
    h("a", { href: "#", onclick: (e) => { e.preventDefault(); goTab("pivot"); } }, "Rechercher un pivot")));
  return rows;
}

function pathBody() {
  const ws = S.ws, body = h("div", { class: "path-body" });
  const show = () => body.replaceChildren(...pathRows(PATH.data));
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
