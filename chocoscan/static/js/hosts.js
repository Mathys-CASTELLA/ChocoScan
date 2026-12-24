// Noms d'hôte trouvés et /etc/hosts.
"use strict";

// ── Noms d'hôte trouvés et /etc/hosts ─────────────────────────────────────────
const HOST_STATUS = { ok: ["✓ dans le fichier", "ok"], manquant: ["manquant", "warn"], "autre-ip": ["autre IP", "bad"] };

async function setDomain(dom) {
  await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { domain: dom } });
  toast(`Domaine ${dom} utilisé : ajouté au scope, URLs web mises à jour`);
  await refreshState();
}

// Écrit /etc/hosts ; si sudo veut un mot de passe, le demande dans la fenêtre (jamais gardé)
async function applyHosts(box, password) {
  const r = await api(`/api/workspaces/${S.ws}/hosts/apply`, { method: "POST", body: password === undefined ? {} : { password } });
  if (!r.need_password) {
    toast(r.added.length ? `Ajouté : ${r.added.join(", ")}` : "Rien à ajouter");
    await refreshState(); await hostsDialog();
    return;
  }
  const input = h("input", { type: "password", id: "hosts-password", autocomplete: "off", placeholder: "Mot de passe sudo" });
  box.replaceChildren(h("form", { class: "hosts-sudo", onsubmit: async (e) => {
    e.preventDefault();
    const pw = input.value; input.value = "";
    if (!pw) return;
    try { await applyHosts(box, pw); } catch (err) { toast(err.message, true); } } },
  h("label", { class: "small", for: "hosts-password" }, `${r.message}. Il sert une seule fois et n'est pas enregistré.`),
  h("div", { class: "hosts-cmd" }, input, h("button", { class: "small" }, "Valider"))));
  input.focus();
}

async function hostsDialog() {
  const dlg = $("#dlg-hosts"), body = $("#hosts-body");
  const ws = S.ws;
  let r;
  try { r = await api(`/api/workspaces/${ws}/hosts`); } catch (e) { toast(e.message, true); return; }
  if (S.ws !== ws || !S.state) return;
  const st = S.state;
  const use = (name) => h("button", { class: "small", onclick: async () => {
    try { await setDomain(name); await hostsDialog(); } catch (e) { toast(e.message, true); } } }, "Utiliser ce domaine");
  const best = r.names.find((n) => n.name === r.domain);
  body.replaceChildren(...[
    h("h3", {}, "Noms d'hôte trouvés"),
    !r.names.length ? h("p", { class: "muted" },
      "Rien pour l'instant. Lance un scan nmap : ChocoScan repère les redirections web (box.htb), le domaine AD (LDAP, NTLM, SMB), les certificats TLS et les vhosts trouvés par ffuf.") : null,
    r.domain && r.domain !== st.domain ? h("div", { class: "hosts-best" },
      h("div", { class: "grow" }, h("strong", {}, `Domaine conseillé : ${r.domain}`),
        h("div", { class: "muted small" }, `trouvé par ${best ? best.source : "?"}` + (st.domain ? ` · domaine actuel : ${st.domain}` : ""))),
      use(r.domain)) : null,
    r.names.length ? h("table", { class: "hosts-table" },
      h("tr", {}, h("th", {}, "Nom"), h("th", {}, "IP"), h("th", {}, "Trouvé par"), h("th", {}, r.path), h("th", {}, "")),
      ...r.names.map((n) => h("tr", {},
        h("td", { class: "mono" }, n.name + (n.name === st.domain ? "  (domaine)" : "")),
        h("td", { class: "mono" }, n.ip),
        h("td", { class: "muted small" }, n.source),
        h("td", {}, h("span", { class: `hstat ${HOST_STATUS[n.status][1]}` }, HOST_STATUS[n.status][0])),
        h("td", {}, n.kind === "domain" && n.name !== st.domain && n.name !== r.domain ? use(n.name) : null)))) : null,
    r.scope_missing && r.scope_missing.length ? h("div", { class: "hosts-best" },
      h("div", { class: "grow" }, h("strong", {}, `Hors scope : ${r.scope_missing.join(", ")}`),
        h("div", { class: "muted small" }, "Trouvés sur une IP du scope. Sans eux, le repeater et les outils refusent ces noms (en-tête Host compris).")),
      h("button", { class: "small", onclick: async () => {
        try {
          const x = await api(`/api/workspaces/${S.ws}/hosts/scope`, { method: "POST", body: {} });
          toast(`Ajouté au scope : ${x.added.join(", ")}`); await hostsDialog(); await refreshState();
        } catch (e) { toast(e.message, true); } } }, "Ajouter au scope")) : null,
    ...r.stale.map((x) => h("p", { class: "error small" }, x)),
    ...r.protected.map((x) => h("p", { class: "muted small" }, `${x} est aussi le nom de ta machine : à changer à la main si besoin (${r.path}).`)),
    r.fixable ? h("div", { id: "hosts-apply" },
      h("button", { onclick: async (e) => {
        const btn = e.currentTarget; btn.disabled = true;
        try { await applyHosts(btn.parentElement); } catch (err) { toast(err.message, true); btn.disabled = false; } } },
      `Ajouter ${r.fixable} nom(s) à ${r.path}`),
      h("div", { class: "muted small" }, "Une ancienne IP est remplacée, le reste du fichier ne change pas.")) : null,
    r.missing ? h("details", {}, h("summary", { class: "small" }, `Le faire à la main (${r.admin})`),
      r.stale.length ? h("p", { class: "small" }, `Supprime d'abord les anciennes lignes de ${r.path}.`) : null,
      h("div", { class: "hosts-cmd" }, h("pre", { class: "mono grow" }, r.command),
        h("button", { class: "small", onclick: () => copy(r.command) }, "Copier"))) : null,
    r.names.length && !r.missing ? h("p", { class: "small" }, `✓ Tous les noms sont dans ${r.path}.`) : null,
    r.names.length ? h("div", { class: "row left" }, h("button", { class: "ghost", onclick: async () => {
      await hostsDialog(); await refreshState(); } }, "J'ai ajouté, revérifier")) : null,
  ].filter(Boolean));
  if (!dlg.open) dlg.showModal();
}
