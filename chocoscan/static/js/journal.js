// Journal de bord et writeup.
"use strict";

// ── Journal de bord & writeup ─────────────────────────────────────────────────
const J_KINDS = {
  start: ["🚩", "Début"], job: ["▶", "Commande"], port: ["🔌", "Ports"], cred: ["🔑", "Identifiant"],
  cracked: ["🔓", "Mot de passe cassé"], user: ["👤", "Utilisateur"], vuln: ["⚠", "Vulnérabilité"],
  pin: ["📌", "Extrait"], note: ["📝", "Note"], foothold: ["🚪", "Accès obtenu"], privesc: ["👑", "Élévation"],
  flag: ["🏁", "Flag"],
};
const J_MANUAL = ["note", "foothold", "privesc", "vuln", "flag"];
const J_FILTERS = {
  "": ["Tout", null], mine: ["Mes entrées", ["note", "pin", "foothold", "privesc", "vuln", "flag"]],
  jobs: ["Commandes", ["job"]], found: ["Trouvailles", ["port", "cred", "cracked", "user", "vuln"]],
};
const J_PLACEHOLDER = {
  note: ["Ce que tu as compris, une piste…", "Détails, commande, extrait… (facultatif)"],
  foothold: ["Shell www-data via upload PHP", "Commande ou payload utilisé (facultatif)"],
  privesc: ["root via sudo vim", "Commande utilisée (facultatif)"],
  vuln: ["Upload sans contrôle d'extension", "Preuve, requête, extrait… (facultatif)"],
  flag: ["user.txt", "Valeur du flag"],
};
const J = { kind: "note", text: "", detail: "", phase: "", filter: "", style: "htb", flags: false,
  open: new Set(), edit: null, preview: null, showFlag: new Set() };

const jWhen = (ts) => {
  const d = new Date(ts * 1000), today = new Date().toDateString() === d.toDateString();
  const hm = d.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
  return today ? hm : `${d.toLocaleDateString("fr-FR", { day: "2-digit", month: "2-digit" })} ${hm}`;
};

/** Lignes choisies dans la console : la sélection, sinon les lignes filtrées. */
function pickedLines() {
  const sel = window.getSelection();
  let text = "";
  if (sel && !sel.isCollapsed && $("#console").contains(sel.anchorNode)) text = sel.toString();
  else {
    const { out, total } = visibleLines();
    if (out.length < total) text = out.slice(0, 300).map(([l]) => l.plain).join("\n");
  }
  return text.replace(/\s+$/, "").slice(0, 50000);
}

function proofFromConsole() {
  if (!S.job) return toast("Sélectionne d'abord un job", true);
  const text = pickedLines();
  if (!text.trim()) return toast("Sélectionne dans la console les lignes qui prouvent le résultat", true);
  linkProof({ job: S.job, text });
}

async function pinConsole() {
  if (!S.job) return toast("Sélectionne d'abord un job", true);
  const text = pickedLines();
  if (!text.trim()) return toast("Sélectionne des lignes dans la console (ou filtre-la), puis épingle", true);
  try {
    await api(`/api/workspaces/${S.ws}/journal`, { method: "POST", body: { kind: "pin", job: S.job, detail: text } });
    toast("📌 Épinglé dans le journal"); await refreshState();
  } catch (e) { toast(e.message, true); }
}

async function addJournal() {
  if (!J.text.trim() && !J.detail.trim()) return toast("Écris au moins un titre", true);
  try {
    await api(`/api/workspaces/${S.ws}/journal`, { method: "POST",
      body: { kind: J.kind, text: J.text.trim(), detail: J.detail, phase: J.phase } });
    J.text = ""; J.detail = ""; toast("Ajouté au journal"); await refreshState();
  } catch (e) { toast(e.message, true); }
}

async function loadWriteup(style) {
  return api(`/api/workspaces/${S.ws}/writeup.md?style=${style}&flags=${J.flags}`);
}

function journalBlock() {
  const entries = [...(S.state.journal || [])].sort((a, b) => b.ts - a.ts);
  const phases = S.reg.phases;

  // ── Ajouter une entrée
  const kindSel = h("select", { onchange: (e) => { J.kind = e.target.value; render(); } },
    J_MANUAL.map((k) => h("option", { value: k, selected: k === J.kind }, `${J_KINDS[k][0]} ${J_KINDS[k][1]}`)));
  const phaseSel = h("select", { title: "Section du writeup", onchange: (e) => { J.phase = e.target.value; } },
    h("option", { value: "" }, J.kind === "foothold" ? "Phase : Accès initial" : J.kind === "privesc" ? "Phase : Post-exploitation" : "Phase : aucune"),
    Object.entries(phases).map(([id, label]) => h("option", { value: id, selected: id === J.phase }, label)));
  const [ph1, ph2] = J_PLACEHOLDER[J.kind];
  const text = h("input", { class: "grow j-text", "data-kept": true, value: J.text, placeholder: ph1, maxlength: 500, autocomplete: "off",
    oninput: (e) => { J.text = e.target.value; }, onkeydown: (e) => { if (e.key === "Enter") addJournal(); } });
  const detail = h("textarea", { "data-kept": true, rows: J.kind === "flag" ? 1 : 3, placeholder: ph2, spellcheck: "false",
    oninput: (e) => { J.detail = e.target.value; } });
  detail.value = J.detail;
  const quick = (kind, label, txt) => h("button", { class: "chip", onclick: () => {
    J.kind = kind; J.text = txt; render(); const t = $("#extra .j-text"); if (t) { t.focus(); t.select(); } } }, label);
  const addPanel = h("div", { class: "panel" }, h("h3", {}, "Ajouter au journal"),
    h("div", { class: "row left wrap" }, quick("foothold", "🚪 J'ai un shell", ""), quick("privesc", "👑 Je suis root / admin", ""),
      quick("flag", "🏁 user.txt", "user.txt"), quick("flag", "🏁 root.txt", "root.txt"), quick("vuln", "⚠ Vulnérabilité", "")),
    h("div", { class: "row left" }, kindSel, text, phaseSel),
    detail,
    h("div", { class: "row left" }, h("button", { onclick: addJournal }, "Ajouter"),
      h("span", { class: "muted small" }, "Astuce : sélectionne des lignes dans la console et clique sur « 📌 Épingler » pour garder une preuve.")));

  // ── Export
  const styleSeg = h("div", { class: "seg" }, [["htb", "Writeup HTB"], ["pentest", "Rapport de pentest"]].map(([id, label]) =>
    h("button", { class: `seg-btn${J.style === id ? " active ctf" : ""}`, onclick: () => { J.style = id; if (J.preview) J.preview = null; render(); } }, label)));
  const exportPanel = h("div", { class: "panel" }, h("h3", {}, "Exporter"),
    h("div", { class: "row left wrap" }, styleSeg,
      h("label", { class: "chk" }, h("input", { type: "checkbox", checked: J.flags, onchange: (e) => { J.flags = e.target.checked; J.preview = null; render(); } }), "Inclure les flags en clair"),
      h("div", { class: "grow" }),
      h("button", { class: "ghost", onclick: async () => {
        try { J.preview = J.preview ? null : await loadWriteup(J.style); render(); } catch (e) { toast(e.message, true); } } }, J.preview ? "Fermer l'aperçu" : "Aperçu"),
      h("button", { class: "ghost", onclick: async () => { try { copy(await loadWriteup(J.style)); } catch (e) { toast(e.message, true); } } }, "Copier"),
      h("button", { onclick: () => download(`/api/workspaces/${S.ws}/writeup.md?style=${J.style}&flags=${J.flags}`,
        `${S.ws}-${J.style === "htb" ? "writeup" : "rapport"}.md`) }, "Télécharger .md")),
    h("p", { class: "muted small" }, J.style === "htb"
      ? "Résumé, puis une section par phase avec les commandes exactes, les extraits épinglés et tes notes, les flags et la chronologie."
      : "Périmètre, synthèse, constats (CVE confirmées, mots de passe faibles, descriptions piégées, vulnérabilités notées) avec recommandations, déroulé technique et annexes."),
    J.preview ? h("pre", { class: "preview j-preview" }, J.preview) : null);

  // ── Chronologie
  const want = J_FILTERS[J.filter][1];
  const shown = entries.filter((e) => !want || want.includes(e.kind));
  const filters = h("div", { class: "row left wrap" }, Object.entries(J_FILTERS).map(([id, [label]]) =>
    h("button", { class: `chip${J.filter === id ? " on" : ""}`, onclick: () => { J.filter = id; render(); } }, label)),
    h("div", { class: "grow" }), h("span", { class: "muted small" }, `${shown.length} entrée(s)`));

  const del = async (e) => {
    if (!confirmInline({ id: e.id, user: "cette entrée" })) return;
    await api(`/api/workspaces/${S.ws}/journal/${e.id}`, { method: "DELETE" }); await refreshState();
  };
  const saveEdit = async (e, t, d) => {
    try { await api(`/api/workspaces/${S.ws}/journal/${e.id}`, { method: "PATCH", body: { text: t, detail: d } }); J.edit = null; await refreshState(); }
    catch (err) { toast(err.message, true); }
  };
  const item = (e) => {
    const [icon, label] = J_KINDS[e.kind] || ["•", e.kind];
    if (J.edit === e.id) {
      const t = h("input", { value: e.text, class: "grow" });
      const d = h("textarea", { rows: 4 }); d.value = e.detail;
      return h("li", { class: `j-item k-${e.kind}` }, h("span", { class: "j-time" }, jWhen(e.ts)),
        h("div", { class: "grow" }, h("div", { class: "row left" }, t), d,
          h("div", { class: "row left" }, h("button", { class: "small", onclick: () => saveEdit(e, t.value, d.value) }, "Enregistrer"),
            h("button", { class: "small ghost", onclick: () => { J.edit = null; render(); } }, "Annuler"))));
    }
    const long = e.detail && e.detail.split("\n").length > 8;
    const open = J.open.has(e.id);
    let detail = null;
    if (e.kind === "flag" && e.detail) {
      const vis = J.showFlag.has(e.id);
      detail = h("code", { class: "j-flag", title: "Afficher / masquer", onclick: () => { vis ? J.showFlag.delete(e.id) : J.showFlag.add(e.id); render(); } },
        vis ? e.detail : "•".repeat(12));
    } else if (e.kind === "job" || (e.kind === "foothold" && e.command && !e.detail)) {
      detail = h("div", {}, e.detail ? h("div", { class: "muted small" }, e.detail) : null,
        e.command ? h("div", { class: "n-body" }, h("code", {}, e.command), h("button", { class: "ghost small", onclick: () => copy(e.command) }, "Copier")) : null);
    } else if (e.detail) {
      const txt = long && !open ? e.detail.split("\n").slice(0, 8).join("\n") + "\n…" : e.detail;
      detail = h("div", {}, h("pre", { class: "j-detail" }, txt),
        long ? h("button", { class: "ghost small", onclick: () => { open ? J.open.delete(e.id) : J.open.add(e.id); render(); } }, open ? "Réduire" : "Tout voir") : null);
    }
    const job = e.job ? S.jobs.find((j) => j.id === e.job) : null;
    return h("li", { class: `j-item k-${e.kind}${e.status === "failed" ? " failed" : ""}` },
      h("span", { class: "j-time", title: new Date(e.ts * 1000).toLocaleString("fr-FR") }, jWhen(e.ts)),
      h("span", { class: "j-icon", title: label }, icon),
      h("div", { class: "grow" },
        h("div", { class: "j-title" }, h("strong", {}, e.text),
          e.status === "failed" ? h("span", { class: "badge warn" }, "échec") : null,
          e.status === "cancelled" ? h("span", { class: "badge" }, "arrêté") : null,
          e.phase ? h("span", { class: "badge" }, phases[e.phase] || e.phase) : null,
          job ? h("a", { href: "#", class: "small", onclick: (ev) => { ev.preventDefault(); selectJob(job.id); } }, "console") : null),
        detail),
      e.kind === "start" ? null : h("span", { class: "j-actions" },
        h("button", { class: "ghost small", title: "Modifier", onclick: () => { J.edit = e.id; render(); } }, "✎"),
        h("button", { class: "ghost small", title: "Supprimer (double clic)", onclick: () => del(e) }, "✕")));
  };

  const st = S.state;
  const has = (k) => entries.some((e) => e.kind === k);
  const span = entries.length > 1 ? Math.round((entries[0].ts - entries[entries.length - 1].ts) / 60) : 0;
  const summary = h("div", { class: "row left wrap small" },
    h("span", { class: `chip${has("foothold") ? " on" : ""}` }, "🚪 Accès"), h("span", { class: `chip${has("privesc") ? " on" : ""}` }, "👑 Root / admin"),
    h("span", { class: "chip" }, `🏁 ${entries.filter((e) => e.kind === "flag").length} flag(s)`),
    h("span", { class: "muted" }, `${entries.filter((e) => e.kind === "job").length} commande(s) · ${span >= 60 ? `${Math.floor(span / 60)} h ${String(span % 60).padStart(2, "0")}` : `${span} min`} depuis le début · ${st.target}`));

  return h("div", {}, addPanel, st.mode === "ctf" ? lessonPanel() : null, exportPanel,
    h("div", { class: "panel" }, h("h3", {}, "Journal de bord"), summary, filters,
      shown.length ? h("ul", { class: "journal" }, shown.slice(0, 400).map(item))
        : h("p", { class: "muted" }, "Rien ici pour l'instant : lance un outil, épingle une ligne de console ou ajoute une note.")));
}
