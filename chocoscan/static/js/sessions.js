// Sessions sauvegardées.
"use strict";

// ── Sessions sauvegardées ─────────────────────────────────────────────────────
// Le workspace s'enregistre en continu ; une sauvegarde est un point de reprise daté
// (avant un essai risqué, en fin de soirée, pour passer la cible sur un autre PC).
const SESS = { all: false, armed: null };

function armOnce(key, msg) {
  // Double-clic de sécurité sans boîte de dialogue (comme pour les identifiants)
  if (SESS.armed === key) { SESS.armed = null; return true; }
  SESS.armed = key; toast(msg);
  setTimeout(() => { if (SESS.armed === key) SESS.armed = null; }, 3000);
  return false;
}

async function sessionsDialog() {
  const dlg = $("#dlg-sessions");
  if (!dlg.open) dlg.showModal();
  await drawSessions();
}

async function quickSave(label = "") {
  try {
    const r = await api(`/api/workspaces/${S.ws}/sauvegardes`, { method: "POST", body: { label } });
    toast(`Session sauvegardée : ${r.label || new Date(r.ts * 1000).toLocaleString()}`);
    return r;
  } catch (e) { toast(e.message, true); }
}

async function downloadZip(path, filename) {
  try {
    const res = await fetch(path, { headers: { "X-Token": TOKEN } });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || res.statusText);
    triggerBlobDownload(await res.blob(), filename);
  } catch (e) { toast(e.message, true); }
}

async function drawSessions() {
  const body = $("#sess-body");
  const hasWs = !!S.ws && !$("#app").hidden;
  const all = SESS.all || !hasWs;
  let items;
  try { items = await api(all ? "/api/sauvegardes" : `/api/workspaces/${S.ws}/sauvegardes`); }
  catch (e) { body.replaceChildren(h("p", { class: "error" }, e.message)); return; }

  const label = h("input", { placeholder: "Nom (facultatif) : avant le privesc, fin de soirée…", maxlength: 120, class: "grow" });
  const saveForm = hasWs ? h("form", { class: "row left", onsubmit: async (e) => {
      e.preventDefault(); if (await quickSave(label.value.trim())) drawSessions(); } },
    label, h("button", { type: "submit" }, `💾 Sauvegarder « ${S.ws} » maintenant`)) : null;

  const scopeSel = hasWs ? h("div", { class: "seg" },
    h("button", { class: "small" + (all ? " ghost" : ""), onclick: () => { SESS.all = false; drawSessions(); } }, "Cette cible"),
    h("button", { class: "small" + (all ? "" : " ghost"), onclick: () => { SESS.all = true; drawSessions(); } }, "Toutes les cibles")) : null;

  const file = h("input", { type: "file", accept: ".zip,application/zip" });
  const impName = h("input", { placeholder: "Nom de la cible (facultatif)", pattern: "[A-Za-z0-9_.\\-]+" });
  const importForm = h("form", { class: "row left", onsubmit: async (e) => {
      e.preventDefault();
      const f = file.files[0];
      if (!f) return toast("Choisis le .zip d'une sauvegarde", true);
      try {
        const r = await api(`/api/sauvegardes/import?name=${encodeURIComponent(impName.value.trim())}`,
          { method: "POST", body: f, headers: { "Content-Type": "application/zip" } });
        toast(`Session importée dans la cible ${r.name}`);
        $("#dlg-sessions").close(); S.phase = "dashboard"; await loadWorkspaces(r.name);
      } catch (err) { toast(err.message, true); }
    } }, file, impName, h("button", { type: "submit", class: "ghost" }, "📥 Importer"));

  body.replaceChildren(...[
    h("p", { class: "muted small" }, "Ta cible s'enregistre déjà toute seule. Une sauvegarde garde en plus un point de reprise complet ",
      "(scope, services, résultats, identifiants, notes, journal, jobs et leurs sorties) : pour revenir en arrière, dupliquer la cible ou la reprendre sur un autre PC. ",
      "Pour un simple compte rendu, l'export Markdown suffit."),
    saveForm,
    h("div", { class: "row left" }, h("h4", { style: "margin:.8rem 0 0" }, `Historique (${items.length})`), scopeSel),
    items.length ? h("ul", { class: "sess-list" }, items.map((it) => sessItem(it, all)))
      : h("p", { class: "muted" }, all ? "Aucune sauvegarde pour l'instant." : "Aucune sauvegarde de cette cible pour l'instant."),
    h("h4", { style: "margin:1rem 0 .3rem" }, "Reprendre une sauvegarde d'un autre PC"),
    importForm,
  ].filter(Boolean));
}

function sessItem(it, all) {
  const c = it.counts || {};
  const stats = [c.services ? `${c.services} service(s)` : null, c.findings ? `${c.findings} résultat(s)` : null,
    c.creds ? `${c.creds} identifiant(s)` : null, c.users ? `${c.users} utilisateur(s)` : null,
    c.jobs ? `${c.jobs} job(s)` : null, c.flags ? `🏁 ${c.flags} flag(s)` : null].filter(Boolean).join(" · ") || "cible vide";
  const base = `/api/workspaces/${encodeURIComponent(it.workspace)}/sauvegardes/${it.id}`;
  const into = h("input", { placeholder: "nouvelle cible", pattern: "[A-Za-z0-9_.\\-]+", value: `${it.workspace}-copie` });
  const restore = async (target) => {
    try {
      const r = await api(`${base}/restaurer`, { method: "POST", body: { into: target } });
      toast(target ? `Copie créée : ${r.name}` : `Session restaurée${r.backup ? " (l'état d'avant est dans l'historique)" : ""}`);
      $("#dlg-sessions").close(); S.phase = "dashboard"; await loadWorkspaces(r.name);
    } catch (e) { toast(e.message, true); }
  };
  return h("li", { class: "sess-item" + (it.auto ? " auto" : "") },
    h("div", { class: "sess-main" },
      h("div", {}, h("strong", {}, it.label || "Sans nom"), it.auto ? h("span", { class: "badge", style: "margin-left:.4rem" }, "auto") : null,
        all ? h("span", { class: "badge mine", style: "margin-left:.4rem" }, it.workspace) : null),
      h("span", { class: "muted small" }, `${new Date(it.ts * 1000).toLocaleString()} · ${it.target}${it.domain ? ` (${it.domain})` : ""} · ${fmtSize(it.size || 0)}`),
      h("span", { class: "muted small" }, stats)),
    h("div", { class: "sess-actions" },
      h("button", { class: "small", title: `Remplace la cible ${it.workspace} par cette sauvegarde (son état actuel est sauvegardé avant)`,
        onclick: () => armOnce(`r${it.id}`, `Clique encore sur « Restaurer » : ${it.workspace} reviendra à cette sauvegarde (l'état actuel est gardé dans l'historique)`) && restore("") }, "↺ Restaurer"),
      into,
      h("button", { class: "ghost small", title: "Crée une nouvelle cible à partir de cette sauvegarde, sans toucher à l'originale",
        onclick: () => into.value.trim() ? restore(into.value.trim()) : toast("Donne un nom à la nouvelle cible", true) }, "⧉ Copier"),
      h("button", { class: "ghost small", title: "Télécharger le .zip (pour reprendre sur un autre PC)",
        onclick: () => downloadZip(`${base}.zip`, `chocoscan-${it.workspace}-${it.id}.zip`) }, "⬇ .zip"),
      h("button", { class: "ghost small", title: "Supprimer cette sauvegarde",
        onclick: async () => {
          if (!armOnce(`d${it.id}`, "Clique encore sur 🗑 pour supprimer cette sauvegarde")) return;
          try { await api(base, { method: "DELETE" }); drawSessions(); } catch (e) { toast(e.message, true); }
        } }, "🗑")));
}
