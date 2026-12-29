// Mission : coffre d'identifiants commun et chemin d'attaque.
"use strict";

// ── Mission : coffre d'identifiants commun et chemin d'attaque ────────────────
// Une mission relie plusieurs cibles. Le serveur calcule tout (mission.py) ; ici on
// dessine la carte et on copie les identifiants du coffre dans la cible ouverte.
function svgEl(tag, attrs = {}, ...children) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v); else el.setAttribute(k, v);
  }
  el.append(...children.filter((c) => c != null));
  return el;
}

// opt.mini : la version réduite de l'encart de droite (les libellés des traits passent en info-bulle)
function chainMap(m, opt = {}) {
  const mini = !!opt.mini, arrow = mini ? "path-arrow" : "chain-arrow";
  const [W, H, COL, ROW, PAD, TEXT, CUT] = mini ? [118, 36, 158, 46, 6, 8, 15] : [160, 48, 290, 74, 14, 12, 18];
  const cut = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
  const kids = {};
  m.nodes.forEach((n) => (kids[n.parent] = kids[n.parent] || []).push(n));
  const pos = {};
  let row = 0;
  // En profondeur d'abord : chaque machine à droite de celle qui y mène
  const place = (n) => {
    const first = row;
    (kids[n.name] || []).forEach(place);
    if (row === first) row += 1;
    pos[n.name] = { x: PAD + (n.depth + 1) * COL, y: PAD + ((first + row - 1) / 2) * ROW };
  };
  (kids[""] || []).forEach(place);
  const me = { x: PAD, y: PAD + ((row - 1) / 2) * ROW };
  const depthOf = Object.fromEntries(m.nodes.map((n) => [n.name, n.depth]));
  const sideways = m.edges.some((e) => depthOf[e.from] === depthOf[e.to]);
  const deepest = Math.max(...m.nodes.map((n) => n.depth));
  const width = 2 * PAD + (deepest + 1) * COL + W + (sideways ? 170 : 0), height = 2 * PAD + (row - 1) * ROW + H + (mini ? 0 : 26);

  // Un seul trait par couple de machines, avec tous ses motifs
  const pairs = {};
  for (const e of m.edges) {
    const p = pairs[`${e.from}>${e.to}`] = pairs[`${e.from}>${e.to}`] || { from: e.from, to: e.to, pivot: false, seen: false, live: false, creds: [] };
    p.live = p.live || !!e.live;                  // un tunnel tourne : le trait passe au vert
    if (e.kind === "pivot") p.pivot = true; else if (e.kind === "seen") p.seen = true; else p.creds.push(e.label);
  }
  const line = (a, b, cls, label) => {
    const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x, y2 = b.y + H / 2;
    const ahead = x2 > x1, side = a.x === b.x;            // même colonne : on contourne par la droite
    const low = Math.max(a.y, b.y) + H + 20;
    const d = side ? `M${x1},${y1} C${x1 + 60},${y1} ${x1 + 60},${y2} ${x1 + 6},${y2}` : ahead ? `M${x1},${y1} C${x1 + 50},${y1} ${x2 - 50},${y2} ${x2 - 6},${y2}`
      : `M${a.x + W / 2},${a.y + H} C${a.x + W / 2},${low} ${b.x + W / 2},${low} ${b.x + W / 2},${b.y + H + 6}`;
    const at = side ? [x1 + 50, (y1 + y2) / 2 + 4] : ahead ? [(x1 + x2) / 2, (y1 + y2) / 2 - 6] : [(a.x + b.x + W) / 2, low - 2];
    return svgEl("g", { class: `chain-edge ${cls}` }, svgEl("path", { d, "marker-end": `url(#${arrow})` }),
      label && mini ? svgEl("title", {}, label) : label ? svgEl("text", { x: at[0], y: at[1], "text-anchor": side ? "start" : "middle" }, svgEl("title", {}, label), cut(label, 19)) : null);
  };
  const box = (p, cls, title, sub, open, tip = sub) => svgEl("g", { class: `chain-node ${cls}`, transform: `translate(${p.x},${p.y})`,
    ...(open ? { role: "button", tabindex: 0, onclick: open, onkeydown: (e) => { if (e.key === "Enter") open(); } } : {}) },
    svgEl("title", {}, `${title}\n${tip}`), svgEl("rect", { width: W, height: H, rx: 8 }),
    svgEl("text", { x: TEXT, y: mini ? 15 : 20, class: "name" }, cut(title, CUT)),
    svgEl("text", { x: TEXT, y: mini ? 29 : 37, class: "sub" }, cut(sub, mini ? 19 : 24)));
  const about = (n) => `${n.target} · ${(STAGE[n.stage] || [n.stage])[0]}`;
  const openCard = async (n) => { $("#dlg-overview").close(); S.phase = "dashboard"; await loadWorkspaces(n.name); };

  return h("div", { class: `chain${mini ? " mini" : ""}` },
    svgEl("svg", { width, height, viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": `Chemin d'attaque de ${m.nodes.length} cibles` },
      svgEl("defs", {}, svgEl("marker", { id: arrow, viewBox: "0 0 8 8", refX: 6, refY: 4, markerWidth: 7, markerHeight: 7, orient: "auto" },
        svgEl("path", { d: "M0,0 L8,4 L0,8 z" }))),
      ...m.nodes.filter((n) => !n.parent).map((n) => line(me, pos[n.name], `direct${n.shell ? " live" : ""}`, "")),
      ...Object.values(pairs).map((p) => line(pos[p.from], pos[p.to], `${p.pivot ? "pivot" : p.seen ? "seen" : "cred"}${p.live ? " live" : ""}`,
        [p.live ? "tunnel actif" : null, p.pivot ? "pivot" : null, p.seen ? "vu sur son réseau" : null, p.creds.length ? `🔑 ${p.creds.join(", ")}` : null]
          .filter(Boolean).join(" · "))),
      box(me, "me", "Toi", opt.me || "ta machine"),
      ...m.nodes.map((n) => box(pos[n.name],
        `${(STAGE[n.stage] || ["", "st-new"])[1]}${n.stage === "vu" ? " seen" : ""}${n.name === S.ws ? " current" : ""}`,
        n.title || n.name, opt.sub ? opt.sub(n) : about(n), () => (opt.open || openCard)(n), opt.tip ? opt.tip(n) : about(n)))));
}

function missionPanel() {
  const ws = S.ws;
  const box = h("div", {}, h("p", { class: "muted" }, "Chargement…"));
  const draw = async () => {
    let m;
    try { m = await api(`/api/workspaces/${ws}/mission`); }
    catch (e) { box.replaceChildren(h("p", { class: "error" }, e.message)); return; }
    const name = h("input", { value: m.mission, placeholder: "Choco Corp", list: "missions", maxlength: 60 });
    const via = h("select", {}, h("option", { value: "" }, "directement"),
      m.targets.map((t) => h("option", { value: t, selected: t === m.via }, t)));
    const save = async () => {
      // N'envoyer que ce qui a changé : passer par une cible fait entrer dans SA mission
      const body = {};
      if (name.value.trim() !== m.mission) body.mission = name.value.trim();
      if (via.value !== m.via) body.via = via.value;
      try {
        await api(`/api/workspaces/${ws}/mission`, { method: "PUT", body });
        toast("Mission enregistrée");
        if (S.ws === ws) await refreshState();
      } catch (e) { toast(e.message, true); }
    };
    box.replaceChildren(...[
      h("div", { class: "row left" }, h("label", { class: "grow" }, "Nom", name,
        h("datalist", { id: "missions" }, m.missions.map((x) => h("option", { value: x })))),
        h("label", {}, "Atteinte en passant par", via), h("button", { onclick: save }, "Enregistrer")),
      h("p", { class: "muted small" }, "Les cibles d'une même mission partagent un coffre d'identifiants (onglet Identifiants) "
        + "et une carte du chemin d'attaque. « + Cible » dans l'onglet Pivot remplit tout seul la machine de passage."),
      m.nodes.length > 1 ? chainMap(m) : null].filter(Boolean));
  };
  draw();
  return h("div", { class: "panel" }, h("h3", {}, "🔗 Mission"), box);
}

// Une cible par machine : celles d'un réseau scanné, et les hôtes vus depuis la cible ouverte (machines.py)
async function machinesDialog() {
  const ws = S.ws, dlg = $("#dlg-exploit"), body = $("#xpl-body");
  let items;
  try { items = (await api(`/api/workspaces/${ws}/machines`)).items; } catch (e) { toast(e.message, true); return; }
  if (S.ws !== ws) return;
  const left = items.filter((m) => !m.target), picked = new Set(left.map((m) => m.ip));
  const many = (n) => `${n} cible${n > 1 ? "s" : ""}`;
  const go = h("button", { onclick: async () => {
    go.disabled = true;
    try {
      const r = await api(`/api/workspaces/${ws}/machines`, { method: "POST", body: { ips: [...picked] } });
      toast(`${many(r.created.length)} créée${r.created.length > 1 ? "s" : ""}`);
      if (S.ws !== ws) return;
      const list = await api("/api/workspaces");
      $("#ws-select").replaceChildren(...list.map((n) => h("option", { value: n, selected: n === ws }, n)));
      await refreshState();
      if (dlg.open) await machinesDialog();
    } catch (e) { toast(e.message, true); go.disabled = false; }
  } });
  const count = () => { go.textContent = picked.size ? `Créer ${many(picked.size)}` : "Rien de coché"; go.disabled = !picked.size; };
  const open = (name) => { dlg.close(); S.phase = "dashboard"; return loadWorkspaces(name); };
  const row = (m) => h("tr", {},
    h("td", {}, m.target ? "✓" : h("input", { type: "checkbox", checked: true, "aria-label": `Créer une cible pour ${m.ip}`,
      onchange: (e) => { e.target.checked ? picked.add(m.ip) : picked.delete(m.ip); count(); } })),
    h("td", {}, h("code", {}, m.ip)),
    h("td", { class: "small" }, m.why),
    h("td", { class: "small" }, m.name),
    h("td", {}, m.target ? h("button", { class: "ghost small", onclick: () => open(m.target) }, "Ouvrir") : null));
  count();
  $("#xpl-title").textContent = "Une cible par machine";
  body.replaceChildren(...[
    h("p", { class: "hint small" }, "Chaque machine cochée devient une cible avec ses propres ports, URLs, résultats et noms d'hôte. "
      + "Elles partagent la même mission, donc le même coffre d'identifiants. La cible ouverte garde tout."),
    items.length ? h("div", { class: "res-wrap" }, h("table", { class: "creds" },
      h("tr", {}, ["", "Machine", "Trouvé", "Cible", ""].map((x) => h("th", {}, x))), items.map(row)))
      : h("p", { class: "muted" }, "Aucune autre machine trouvée pour l'instant."),
    left.length ? h("div", { class: "row left" }, go) : null].filter(Boolean));
  if (!dlg.open) dlg.showModal();
}

function vaultPanel() {
  const ws = S.ws;
  const box = h("div", {}, h("p", { class: "muted" }, "Chargement…"));
  const show = new Set();
  const take = async (items) => {
    try {
      const r = await api(`/api/workspaces/${ws}/mission/creds`, { method: "POST",
        body: { refs: items.map((i) => [i.where[0].ws, i.where[0].id]) } });
      toast(`${r.added} identifiant(s) copié(s), à tester sur cette cible`);
      if (S.ws === ws) await refreshState();
    } catch (e) { toast(e.message, true); }
  };
  api(`/api/workspaces/${ws}/mission`).then((m) => {
    const missing = m.vault.filter((i) => !i.here);
    const draw = () => box.replaceChildren(...[
      m.vault.length ? h("div", { class: "res-wrap" }, h("table", { class: "creds" },
        h("tr", {}, ["Utilisateur", "Secret", "Type", "Trouvé sur", "Valide sur", ""].map((x) => h("th", {}, x))),
        m.vault.map((i, n) => h("tr", {},
          h("td", {}, h("code", {}, i.user || "—")),
          h("td", { class: "secret" }, h("code", { title: "Afficher / masquer",
            onclick: () => { show.has(n) ? show.delete(n) : show.add(n); draw(); } }, !i.secret ? "—" : show.has(n) ? i.secret : "•".repeat(8))),
          h("td", {}, h("span", { class: "badge" }, i.kind)),
          h("td", { class: "small", title: i.where[0].source }, i.where[0].ws),
          h("td", {}, i.valid_on.length ? i.valid_on.flatMap((x) => [h("span", { class: "badge ok" }, x), " "]) : h("span", { class: "muted small" }, "pas encore testé")),
          h("td", {}, i.here ? h("span", { class: "muted small" }, "déjà ici")
            : h("button", { class: "small", onclick: () => take([i]) }, "Utiliser ici"))))))
        : h("p", { class: "muted" }, "Aucun identifiant dans la mission pour l'instant."),
      missing.length > 1 ? h("div", { class: "row left" }, h("button", { class: "ghost small", onclick: () => take(missing) }, `Tout copier ici (${missing.length})`)) : null,
      h("p", { class: "muted small" }, "Une copie arrive « pas testé ». Marque-la « valide » quand elle marche : le lien apparaît sur la carte de la mission."),
    ].filter(Boolean));
    draw();
  }).catch((e) => box.replaceChildren(h("p", { class: "error" }, e.message)));
  return h("div", { class: "panel" }, h("h3", {}, `🔗 Coffre de la mission « ${S.state.mission} »`), box);
}
