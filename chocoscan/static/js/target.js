// Onglet Workspace & rapport.
"use strict";

function workspaceBlock() {
  const st = S.state;
  const ws = S.ws;
  const notes = h("textarea", { rows: 10, placeholder: "Notes libres : pistes, flags… (les identifiants ont leur onglet)" });
  notes.value = st.notes;
  notes.oninput = () => { clearTimeout(notes._t); notes._t = setTimeout(() => {
    const text = notes.value;
    api(`/api/workspaces/${ws}`, { method: "PATCH", body: { notes: text } })
      .then(() => { if (S.ws === ws && S.state) S.state.notes = text; notes._base = text; toast("Notes enregistrées"); })
      .catch((e) => toast(e.message, true)); }, 800); };

  const domain = h("input", { value: st.domain, placeholder: "box.htb" });
  const scope = h("input", { value: st.scope.join(", ") });
  const exclude = h("input", { value: (st.exclude || []).join(", "), placeholder: "admin.site.com, 10.0.0.5" });
  const header = h("input", { value: st.header || "", placeholder: "X-Bug-Bounty: ton_pseudo" });
  const rate = h("input", { type: "number", min: 0, step: "0.5", value: st.rate_limit || "", placeholder: "aucun", size: 6 });
  const list = (v) => v.split(",").map((s) => s.trim()).filter(Boolean);
  const save = async () => {
    try {
      await api(`/api/workspaces/${ws}`, { method: "PATCH", body: {
        domain: domain.value.trim(), scope: list(scope.value), exclude: list(exclude.value), header: header.value.trim(),
        rate_limit: Number(rate.value) || 0 } });
      toast("Workspace mis à jour"); await refreshState();
    } catch (e) { toast(e.message, true); }
  };
  const exportMd = async () => {
    try {
      const md = await api(`/api/workspaces/${S.ws}/report.md`);
      triggerBlobDownload(new Blob([md], { type: "text/markdown" }), `${S.ws}.md`);
    } catch (e) { toast(e.message, true); }
  };

  return h("div", {},
    h("div", { class: "panel" }, h("h3", {}, "Cible"),
      h("div", { class: "row left" }, h("label", {}, "Domaine", domain), h("label", { class: "grow" }, "Scope", scope),
        h("button", { onclick: save }, "Enregistrer")),
      h("div", { class: "row left" }, h("label", { class: "grow" }, "Exclus du scope (règles du programme)", exclude),
        h("label", { class: "grow" }, "En-tête ajouté aux requêtes web", header),
        h("label", { title: "Mode bug bounty : chaque outil est ralenti à ce débit (jamais accéléré)" }, "Débit max (req/s)", rate)),
      h("p", { class: "muted small" }, "Un domaine du scope couvre ses sous-domaines (*.site.com s'écrit site.com). Les exclusions passent avant : un outil visant un hôte exclu est refusé, et ses résultats sont ignorés."),
      h("div", { class: "row left" },
        h("button", { class: "ghost small", onclick: scopeImportDialog }, "📥 Importer le scope d'un programme"), burpButton())),
    missionPanel(),
    bountyLists(st),
    h("div", { class: "panel" }, h("h3", {}, `Services (${st.services.length})`),
      st.services.length ? h("table", {}, h("tr", {}, ["Hôte", "Port", "Service", "Version", ""].map((c) => h("th", {}, c))),
        st.services.map((s) => h("tr", {}, h("td", {}, s.host), h("td", {}, `${s.port}/${s.protocol}`),
          h("td", {}, s.name), h("td", {}, `${s.product} ${s.version}`), h("td", {}, defaultCredsButton(s), " ", guideButton(s)))))
        : h("p", { class: "muted" }, "Lance un scan Nmap pour remplir cette liste.")),
    st.urls.length ? h("div", { class: "panel" }, h("h3", {}, "URLs"),
      h("ul", {}, st.urls.map((u) => h("li", {}, h("a", { href: u, target: "_blank", rel: "noreferrer" }, u))))) : null,
    findingsBlock([...new Set(st.findings.map((f) => f.source))]),
    h("div", { class: "panel" }, h("h3", {}, "Notes"), notes),
    h("div", { class: "row left" }, h("button", { onclick: exportMd }, "Exporter l'état en Markdown"),
      h("button", { class: "ghost", onclick: sessionsDialog, title: "Point de reprise complet, à recharger plus tard (ou sur un autre PC)" }, "💾 Sauvegarder la session"),
      h("span", { class: "muted small" }, "Pour un writeup HTB ou une trame de rapport de pentest : onglet « Journal & writeup ».")));
}

function bountyLists(st) {
  if (!st.subdomains.length && !st.endpoint_count) return null;
  const box = h("div", { class: "panel" });
  const results = h("ul", { class: "endpoints mono small" });
  const q = h("input", { placeholder: "Filtrer les URLs (ex : ?id=, .js, /api/)…" });
  const load = async () => {
    try {
      const r = await api(`/api/workspaces/${S.ws}/endpoints?limit=300&q=${encodeURIComponent(q.value)}`);
      results.replaceChildren(...r.items.map((u) => h("li", {}, h("a", { href: u, target: "_blank", rel: "noreferrer" }, u))),
        ...(r.total > r.items.length ? [h("li", { class: "muted" }, `… ${r.total - r.items.length} autre(s) : filtre ou télécharge la liste`)] : []));
    } catch (e) { toast(e.message, true); }
  };
  q.oninput = () => { clearTimeout(q._t); q._t = setTimeout(load, 300); };
  const dl = (kind) => h("button", { class: "ghost small", onclick: () => download(`/api/workspaces/${S.ws}/files/${kind}`, `${S.ws}-${kind}.txt`) }, `⬇ ${kind}.txt`);
  box.append(...[h("h3", {}, `Sous-domaines (${st.subdomains.length}) et URLs collectées (${st.endpoint_count || 0})`),
    h("div", { class: "row left" }, dl("subdomains"), dl("urls"), dl("endpoints"),
      h("span", { class: "muted small" }, "Listes prêtes pour tes propres outils (toujours dans le scope).")),
    st.subdomains.length ? h("details", {}, h("summary", {}, "Sous-domaines"),
      h("ul", { class: "mono small" }, st.subdomains.slice(0, 500).map((x) => h("li", {}, x)))) : null,
    st.endpoint_count ? h("div", {}, q, results) : null].filter(Boolean));
  if (st.endpoint_count) load();
  return box;
}
