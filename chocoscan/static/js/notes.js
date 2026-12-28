// Pense-bête.
"use strict";

// ── Pense-bête ────────────────────────────────────────────────────────────────
const N = { doc: localStorage.getItem("chocodoc") || "checklist-machine", data: null, relevant: true, q: "", fill: true, open: new Set(), hideDone: false, focus: null };

// Bouton « Commandes » d'un service : le pense-bête, ouvert sur les cases qui en parlent.
function guideButton(s, host = s.host) {
  return h("button", { class: "ghost small", title: "Ouvrir la checklist sur les commandes à essayer pour ce service",
    onclick: () => {
      N.doc = "checklist-machine"; N.q = ""; N.data = null;
      N.focus = { ws: S.ws, host, port: s.port, protocol: s.protocol, fresh: true };
      goTab("notes");
    } }, "📋 Commandes");
}

// Le service ouvert depuis ce bouton, avec sa section et ses cases ; null hors de ce cas.
function focusedService() {
  const f = N.focus;
  if (!f || f.ws !== S.ws || N.doc !== "checklist-machine") return null;
  return (N.data.services || []).find((s) => s.host === f.host && s.port === f.port && s.protocol === f.protocol) || null;
}

function fillVars(text, host) {
  if (!N.fill) return text;
  const st = S.state;
  const vars = { IP: host || st.target, DC: st.target, DOMAIN: st.domain || (st.mode === "bounty" ? st.target : ""), URL: st.urls[0] || "", WL: "/usr/share/seclists" };
  return fillIp(text.replace(/\$\{?(IP|DC|DOMAIN|URL|WL)\}?\b/g, (m, k) => vars[k] || m));
}

async function checkItem(it, checked) {
  try {
    await api(`/api/workspaces/${S.ws}/docs/${N.doc}/items/${it.id}`, { method: "PUT", body: { checked } });
    it.checked = checked; renderNotes();
  } catch (e) { toast(e.message, true); }
}

function notesBlock() {
  const box = h("div", { id: "notes" }, h("p", { class: "muted" }, "Chargement…"));
  (async () => {
    try {
      if (!S.docs.length) S.docs = await api("/api/docs");
      if (!S.docs.some((d) => d.id === N.doc) && S.docs.length) N.doc = S.docs[0].id;
      N.data = await api(`/api/workspaces/${S.ws}/docs/${N.doc}`);
      renderNotes();
      if (N.focus?.fresh) { N.focus.fresh = false; $("#notes .n-focus")?.scrollIntoView({ block: "start" }); }
    } catch (e) { box.replaceChildren(h("p", { class: "error" }, e.message)); }
  })();
  return box;
}

const isDone = (it) => it.checked || it.auto_done.length > 0;

function renderNotes() {
  const box = $("#notes"); if (!box || !N.data) return;
  const d = N.data;
  const q = N.q.toLowerCase();
  // Les sections masquées (pas de SMB, pas d'AD sur un Linux…) ne comptent pas dans l'avancement
  const all = d.sections.filter((s) => !N.relevant || s.relevant).flatMap((s) => s.items);
  const done = all.filter(isDone).length;
  const pct = all.length ? Math.round((100 * done) / all.length) : 0;

  const focus = q ? null : focusedService();
  const named = new Set(focus ? focus.items : []);

  const docSel = h("select", { onchange: (e) => { N.doc = e.target.value; localStorage.setItem("chocodoc", N.doc); render(); } },
    S.docs.map((x) => h("option", { value: x.id, selected: x.id === N.doc }, `${x.title}${x.custom ? " (perso)" : ""}`)));
  const search = h("input", { placeholder: "Chercher (kerberoast, smb, sqli…)", value: N.q, autocomplete: "off" });
  search.oninput = () => { N.q = search.value; clearTimeout(search._t); search._t = setTimeout(() => { renderNotes(); const s = $("#notes .n-search"); if (s) { s.focus(); s.setSelectionRange(s.value.length, s.value.length); } }, 200); };
  search.classList.add("n-search");
  const opt = (key, label) => h("label", { class: "chk" }, h("input", { type: "checkbox", checked: N[key], onchange: (e) => { N[key] = e.target.checked; renderNotes(); } }), label);

  const hiddenSecs = d.sections.filter((s) => !s.relevant).length;
  const head = h("div", { class: "panel" },
    h("div", { class: "row left wrap" }, docSel, h("div", { class: "grow" }), search),
    h("div", { class: "progress" }, h("div", { style: `width:${pct}%` })),
    h("div", { class: "row left wrap small" }, h("strong", {}, `${done}/${all.length} cases (${pct} %)`),
      opt("relevant", `Seulement les sections utiles${hiddenSecs ? ` (${hiddenSecs} masquées)` : ""}`),
      opt("hideDone", "Masquer ce qui est fait"), opt("fill", "Remplir $IP, $DOMAIN, $URL…"),
      h("button", { class: "ghost small", onclick: () => { const anyOpen = N.open.size > 0; N.open = anyOpen ? new Set() : new Set(d.sections.map((s) => s.id)); renderNotes(); } }, "Tout ouvrir / fermer")));

  const banner = focus ? h("div", { class: "panel n-focus" }, h("div", { class: "row left wrap" },
    h("div", { class: "grow" }, h("strong", {}, `${focus.host} · ${focus.port}/${focus.protocol} ${focus.name}`),
      focus.usual !== focus.port ? h("div", { class: "muted small" }, `Les commandes visent le port habituel (${focus.usual}) : remplace-le par ${focus.port}.`) : null),
    h("button", { class: "ghost small", onclick: () => { N.focus = null; renderNotes(); } }, "Toute la checklist"))) : null;

  const shown = focus ? d.sections.filter((s) => s.id === focus.section)
    : d.sections.filter((s) => s.items.length && (!N.relevant || s.relevant || q));
  const secs = shown.map((s) => {
    let items = named.size ? [...s.items].sort((a, b) => named.has(b.id) - named.has(a.id)) : s.items;
    if (q) items = items.filter((it) => `${s.title} ${s.parent} ${it.label} ${it.note} ${it.body}`.toLowerCase().includes(q));
    if (N.hideDone) items = items.filter((it) => !isDone(it));
    if (!items.length) return null;
    const sdone = s.items.filter(isDone).length;
    const open = q || focus || N.open.has(s.id);
    const tags = [s.ports.length ? s.ports.join(",") : null, s.web ? "web" : null].filter(Boolean).join(" · ");
    return h("div", { class: `n-sec${sdone === s.items.length ? " complete" : ""}${s.level === 3 ? " sub" : ""}` },
      h("div", { class: "n-head", onclick: () => { N.open.has(s.id) ? N.open.delete(s.id) : N.open.add(s.id); renderNotes(); } },
        h("span", { class: "caret" }, open ? "▾" : "▸"),
        h("strong", { class: "grow" }, s.parent ? h("span", { class: "muted" }, `${s.parent} › `) : null, s.title),
        tags ? h("span", { class: "badge" }, tags) : null,
        h("span", { class: "n-count" }, `${sdone}/${s.items.length}`)),
      open && s.text ? h("p", { class: "n-text" }, s.text) : null,
      open ? h("ul", { class: "n-items" }, items.map((it) => {
        const body = fillVars(it.body, focus?.host);
        return h("li", { class: `${isDone(it) ? "done" : ""}${named.has(it.id) ? " hit" : ""}` },
          h("input", { type: "checkbox", checked: isDone(it), title: it.auto_done.length && !it.checked ? "Fait par ChocoScan" : "",
            onchange: (e) => checkItem(it, e.target.checked) }),
          h("div", { class: "grow" },
            h("div", {}, it.label, it.auto_done.length ? h("span", { class: "badge auto", title: "Outil déjà lancé depuis ChocoScan" }, `fait par ChocoScan (${it.auto_done.join(", ")})`) : null),
            it.note ? h("div", { class: "n-note" }, fillVars(it.note, focus?.host)) : null,
            body ? h("div", { class: "n-body" }, h("code", {}, body), h("button", { class: "ghost small", onclick: () => copy(body) }, "Copier")) : null));
      })) : null);
  }).filter(Boolean);

  box.replaceChildren(head, ...(banner ? [banner] : []), ...(secs.length ? secs : [h("p", { class: "muted" }, q ? "Aucune case ne correspond." : "Tout est fait ici 🎉")]),
    h("p", { class: "muted small" }, "Ajoute tes propres pense-bêtes en Markdown dans ~/.chocoscan/docs/ (même format : ## section, - [ ] titre :: commande)."));
}
