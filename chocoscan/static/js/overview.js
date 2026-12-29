// Vue d'ensemble de toutes les cibles.
"use strict";

// ── Vue d'ensemble : toutes les cibles sur une carte ──────────────────────────
const OV = { data: null, mode: "", q: "" };
const STAGE = { "nouvelle": ["Nouvelle", "st-new"], "énumération": ["Énumération", "st-enum"],
  "accès": ["Accès", "st-access"], "root": ["Root", "st-root"] };
const ago = (ts) => {
  if (!ts) return "aucune activité";
  const s = Date.now() / 1000 - ts;
  return s < 90 ? "à l'instant" : s < 3600 ? `il y a ${Math.round(s / 60)} min`
    : s < 86400 ? `il y a ${Math.round(s / 3600)} h` : `il y a ${Math.round(s / 86400)} j`;
};

async function overviewDialog() {
  const dlg = $("#dlg-overview");
  $("#ov-body").replaceChildren(h("p", { class: "muted" }, "Chargement…"));
  if (!dlg.open) dlg.showModal();
  try { OV.data = await api("/api/overview"); drawOverview(); }
  catch (e) { $("#ov-body").replaceChildren(h("p", { class: "error" }, e.message)); }
}

function ovCard(i) {
  if (i.error) return h("div", { class: "ov-card broken" }, h("strong", {}, i.name), h("span", { class: "muted small" }, i.error));
  const [slabel, scls] = STAGE[i.stage] || [i.stage, "st-new"];
  const c = i.counts;
  const stats = [c.ports ? `${c.ports} port(s)` : null, i.bounty ? `${i.bounty.subdomains} sous-domaine(s)` : null,
    c.findings ? `${c.findings} résultat(s)` : null,
    c.creds ? `${c.creds} identifiant(s)${c.creds_valid ? ` dont ${c.creds_valid} valide(s)` : ""}` : null].filter(Boolean).join(" · ");
  const badges = [
    i.flags.user ? h("span", { class: "badge ok" }, "🏁 user") : null,
    i.flags.root ? h("span", { class: "badge ok" }, "🏁 root") : null,
    i.flags.total > Boolean(i.flags.user) + Boolean(i.flags.root) ? h("span", { class: "badge ok" }, `🏁 ${i.flags.total} flag(s)`) : null,
    c.high ? h("span", { class: "badge noisy" }, `${c.high} critique(s)`) : null,
    i.bounty && i.bounty.idor ? h("span", { class: "badge noisy" }, `${i.bounty.idor} IDOR`) : null,
    i.bounty && i.bounty.sent ? h("span", { class: "badge" }, `${i.bounty.sent} rapport(s)${i.bounty.paid ? ` · ${i.bounty.paid} €` : ""}`) : null,
    i.running ? h("span", { class: "badge run" }, `● ${i.running} job(s) en cours`) : null,
    i.ai.on ? h("span", { class: "badge mine", title: i.ai.objective || "Mode IA activé" },
      "🤖" + (i.ai.objective ? ` ${i.ai.objective}` : " IA") + (i.ai.steps ? ` · étape ${i.ai.steps}` : "")) : null,
  ].filter(Boolean);
  return h("button", { class: "ov-card" + (i.name === S.ws ? " current" : ""), title: "Ouvrir cette cible",
      onclick: async () => { $("#dlg-overview").close(); S.phase = "dashboard"; await loadWorkspaces(i.name); } },
    ...[h("div", { class: "ov-top" }, h("strong", {}, i.name), h("span", { class: `ov-stage ${scls}` }, slabel)),
      h("div", { class: "muted small ov-target" }, i.target + (i.domain && i.domain !== i.target ? ` · ${i.domain}` : "")),
      h("div", { class: "ov-phases", title: i.phases.map((p) => `${p.label} : ${p.status}`).join("\n") },
        i.phases.map((p) => h("span", { class: `ov-ph ${STATUS_CLASS[p.status] || "todo"}` }))),
      h("div", { class: "small" }, stats || h("span", { class: "muted" }, "Rien de lancé pour l'instant")),
      badges.length ? h("div", { class: "ov-badges" }, badges) : null,
      i.next ? h("div", { class: "small ov-next" }, `→ ${i.next}`) : null,
      h("div", { class: "muted small" }, ago(i.last))].filter(Boolean));
}

function ovSections() {
  const q = OV.q.toLowerCase();
  const items = OV.data.items.filter((i) => (!OV.mode || i.mode === OV.mode || (i.error && !OV.mode))
    && (!q || `${i.name} ${i.target || ""} ${i.domain || ""} ${i.network || ""}`.toLowerCase().includes(q)));
  if (!items.length) return [h("p", { class: "muted" }, OV.data.items.length ? "Aucune cible ne correspond." : "Aucune cible pour l'instant : crée-en une avec « + Nouvelle cible ».")];
  const out = [];
  for (const m of ["ctf", "reel", "bounty"]) {
    const mine = items.filter((i) => i.mode === m);
    if (!mine.length) continue;
    const groups = {};
    mine.forEach((i) => (groups[i.network] = groups[i.network] || []).push(i));
    const order = Object.entries(groups).sort((a, b) => Math.max(...b[1].map((i) => i.last)) - Math.max(...a[1].map((i) => i.last)));
    out.push(h("section", { class: "ov-mode" }, h("h3", {}, `${MODE_BTN[m]} `, h("span", { class: "muted small" }, `${mine.length} cible(s)`)),
      ...order.map(([net, list]) => h("div", { class: "ov-net" },
        h("h4", {}, m === "bounty" ? "🌐 " : "🖧 ", net, h("span", { class: "muted small" }, ` · ${list.length}`)),
        h("div", { class: "ov-grid" }, list.sort((a, b) => b.last - a.last).map(ovCard))))));
  }
  const broken = items.filter((i) => i.error);
  if (broken.length) out.push(h("section", { class: "ov-mode" }, h("h3", {}, "⚠ Illisibles"), h("div", { class: "ov-grid" }, broken.map(ovCard))));
  return out;
}

function drawOverview() {
  const t = OV.data.totals;
  const tile = (n, label, cls = "") => h("div", { class: `tile ${cls}` }, h("b", {}, n), h("span", {}, label));
  const bar = h("div", { class: "ov-stagebar", title: "Avancement de toutes tes cibles" },
    Object.entries(STAGE).filter(([s]) => t.by_stage[s]).map(([s, [label, cls]]) =>
      h("span", { class: cls, style: `flex:${t.by_stage[s]}` }, `${label} ${t.by_stage[s]}`)));
  const sections = h("div", {}, ...ovSections());
  const search = h("input", { placeholder: "Chercher une cible, une IP, un domaine…", value: OV.q,
    oninput: (e) => { OV.q = e.target.value; sections.replaceChildren(...ovSections()); } });
  const chip = (m, label, n) => h("button", { class: "chip" + (OV.mode === m ? " on" : ""), onclick: () => { OV.mode = m; drawOverview(); } },
    `${label}${n != null ? ` (${n})` : ""}`);
  $("#ov-body").replaceChildren(...[
    h("div", { class: "tiles" }, ...[tile(t.targets, "cibles"), tile(t.running, "jobs en cours"),
      tile(`${t.user_flags} / ${t.root_flags}`, "boxes user / root", t.root_flags ? "win" : ""),
      tile(t.high, "résultats critiques", t.high ? "hot" : ""),
      t.by_mode.bounty ? tile(t.pending, "rapports en attente") : null,
      t.by_mode.bounty ? tile(`${t.paid} €`, "primes reçues", t.paid ? "win" : "") : null].filter(Boolean)),
    t.targets ? bar : null,
    ...(OV.data.missions || []).map((m) => h("div", { class: "panel ov-chain" }, h("h3", {}, `🔗 ${m.mission} : chemin d'attaque`), chainMap(m))),
    h("div", { class: "ov-bar" }, chip("", "Tout", t.targets), chip("ctf", MODE_BTN.ctf, t.by_mode.ctf),
      chip("reel", MODE_BTN.reel, t.by_mode.reel), chip("bounty", MODE_BTN.bounty, t.by_mode.bounty), search),
    sections].filter(Boolean));
}
