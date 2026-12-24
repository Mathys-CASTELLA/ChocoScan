// Pense-bête.
"use strict";

// ── Pense-bête ────────────────────────────────────────────────────────────────
const N = { doc: localStorage.getItem("chocodoc") || "checklist-machine", data: null, relevant: true, q: "", fill: true, open: new Set(), hideDone: false };

function fillVars(text) {
  if (!N.fill) return text;
  const st = S.state;
  const vars = { IP: st.target, DC: st.target, DOMAIN: st.domain || (st.mode === "bounty" ? st.target : ""), URL: st.urls[0] || "", WL: "/usr/share/seclists" };
  let out = text.replace(/\$\{?(IP|DC|DOMAIN|URL|WL)\}?\b/g, (m, k) => vars[k] || m);
  const lh = st.lhost || S.lhost;
  if (lh) out = out.replace(/\bATTACKER_IP\b/g, lh);
  return out;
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

  const secs = d.sections.filter((s) => s.items.length && (!N.relevant || s.relevant || q)).map((s) => {
    let items = s.items;
    if (q) items = items.filter((it) => `${s.title} ${s.parent} ${it.label} ${it.note} ${it.body}`.toLowerCase().includes(q));
    if (N.hideDone) items = items.filter((it) => !isDone(it));
    if (!items.length) return null;
    const sdone = s.items.filter(isDone).length;
    const open = q || N.open.has(s.id);
    const tags = [s.ports.length ? s.ports.join(",") : null, s.web ? "web" : null].filter(Boolean).join(" · ");
    return h("div", { class: `n-sec${sdone === s.items.length ? " complete" : ""}${s.level === 3 ? " sub" : ""}` },
      h("div", { class: "n-head", onclick: () => { N.open.has(s.id) ? N.open.delete(s.id) : N.open.add(s.id); renderNotes(); } },
        h("span", { class: "caret" }, open ? "▾" : "▸"),
        h("strong", { class: "grow" }, s.parent ? h("span", { class: "muted" }, `${s.parent} › `) : null, s.title),
        tags ? h("span", { class: "badge" }, tags) : null,
        h("span", { class: "n-count" }, `${sdone}/${s.items.length}`)),
      open && s.text ? h("p", { class: "n-text" }, s.text) : null,
      open ? h("ul", { class: "n-items" }, items.map((it) => {
        const body = fillVars(it.body);
        return h("li", { class: isDone(it) ? "done" : "" },
          h("input", { type: "checkbox", checked: isDone(it), title: it.auto_done.length && !it.checked ? "Fait par ChocoScan" : "",
            onchange: (e) => checkItem(it, e.target.checked) }),
          h("div", { class: "grow" },
            h("div", {}, it.label, it.auto_done.length ? h("span", { class: "badge auto", title: "Outil déjà lancé depuis ChocoScan" }, `fait par ChocoScan (${it.auto_done.join(", ")})`) : null),
            it.note ? h("div", { class: "n-note" }, fillVars(it.note)) : null,
            body ? h("div", { class: "n-body" }, h("code", {}, body), h("button", { class: "ghost small", onclick: () => copy(body) }, "Copier")) : null));
      })) : null);
  }).filter(Boolean);

  box.replaceChildren(head, ...(secs.length ? secs : [h("p", { class: "muted" }, q ? "Aucune case ne correspond." : "Tout est fait ici 🎉")]),
    h("p", { class: "muted small" }, "Ajoute tes propres pense-bêtes en Markdown dans ~/.chocoscan/docs/ (même format : ## section, - [ ] titre :: commande)."));
}
