// Cloud.
"use strict";

// ── Cloud ─────────────────────────────────────────────────────────────────────
const ACCESS_HELP = {
  anon: "Ne demande aucun compte : seulement des informations publiques. Disponible aussi en bug bounty.",
  aws: "Utilise un profil AWS (aws configure --profile …). « Qui suis-je (AWS) » doit d'abord confirmer que son compte est dans le scope.",
  azure: "Se connecte avec un compte Entra ID (utilisateur et mot de passe de l'onglet Identifiants). Le tenant doit être dans le scope.",
  azcli: "Utilise ta session « az login ». « Qui suis-je (Azure) » doit d'abord confirmer que son tenant est dans le scope.",
  token: "Réutilise le jeton obtenu par « ROADrecon : connexion » (rangé dans le workspace).",
};
const CLOUD_KIND = { account: "compte AWS", tenant: "tenant", domain: "domaine", keyword: "mot-clé" };

// Mêmes valeurs par défaut que le serveur (cloud_defaults) : tirées du scope cloud et des découvertes
function cloudKind(e) {
  if (/^\d{12}$/.test(e)) return "account";
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(e)) return "tenant";
  if (/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(e)) return "domain";
  return "keyword";
}
function cloudKeywords(st) {
  const out = new Set();
  for (const e of st.cloud_scope || []) {
    const k = cloudKind(e);
    if (k === "keyword") out.add(e);
    else if (k === "domain" && e.split(".")[0].length >= 3) out.add(e.split(".")[0]);
  }
  return [...out].sort();
}
function cloudDefault(v, st) {
  const scope = st.cloud_scope || [];
  const kws = cloudKeywords(st);
  if (v === "cloud_domain") return scope.find((e) => cloudKind(e) === "domain") || st.domain || "";
  if (v === "cloud_keyword") return kws[0] || "";
  if (v === "cloud_tenant") {
    const t = (st.cloud_tenants || []).find((x) => x.tenant_id && (scope.includes(x.tenant_id) || scope.includes(x.domain)));
    return t ? t.tenant_id : scope.find((e) => ["tenant", "domain"].includes(cloudKind(e))) || "";
  }
  if (v === "bucket") {
    const a = (st.cloud_assets || []).find((x) => x.platform === "aws" && x.name && kws.some((k) => x.name.includes(k)));
    return a ? a.name : "";
  }
  if (v === "pacu_session") return `chocoscan-${S.ws}`.replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 40);
  return "";
}

function cloudBlock() {
  const box = h("div");
  (async () => {
    let c;
    try { c = await api(`/api/workspaces/${S.ws}/cloud`); } catch (e) { box.replaceChildren(h("p", { class: "muted" }, e.message)); return; }
    if (!box.isConnected) return;                // onglet ou cible changés entre-temps
    const bounty = S.state.mode === "bounty";
    box.replaceChildren(...[cloudScopePanel(c), bounty ? null : cloudIdentityPanel(c), cloudTenantsPanel(c), cloudAssetsPanel(c),
      bounty ? null : cloudReportsPanel(c), findingsBlock(["prowler", "cloud"])].filter(Boolean));
  })();
  return box;
}

function cloudScopePanel(c) {
  const ta = h("textarea", { rows: 3, placeholder: "123456789012\ncontoso.com\ncontoso" });
  ta.value = (c.scope || []).join("\n");
  const save = async () => {
    try {
      await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { cloud_scope: ta.value.split("\n").map((x) => x.trim()).filter(Boolean) } });
      await refreshState(); toast("Scope cloud enregistré"); render();
    } catch (e) { toast(e.message, true); }
  };
  const chips = (c.scope || []).map((e) => h("span", { class: "badge" }, `${CLOUD_KIND[c.kinds[e]] || "?"} : ${e}`));
  return h("div", { class: "panel" }, h("h3", {}, "Scope cloud"),
    h("p", { class: "muted small" }, "Une entrée par ligne, seulement ce que la mission autorise : ID de compte AWS (12 chiffres), ID de tenant Entra ID, domaine (contoso.com), mot-clé des buckets (contoso). Un domaine vaut aussi mot-clé (contoso.com → contoso)."),
    ta, chips.length ? h("div", { class: "row left wrap" }, ...chips) : null,
    h("div", { class: "row" }, h("button", { class: "small", onclick: save }, "Enregistrer le scope")));
}

function cloudIdentityPanel(c) {
  const rows = (c.identities || []).map((i) => h("tr", {},
    h("td", {}, i.provider === "aws" ? `AWS · profil ${i.profile}` : "Azure · az login"),
    h("td", {}, h("code", {}, i.provider === "aws" ? i.account : i.tenant)),
    h("td", { class: "small" }, i.provider === "aws" ? i.arn : `${i.user || "?"} · ${i.subscription_name || i.subscription || ""}`),
    h("td", {}, i.ok ? h("span", { class: "badge ok" }, "dans le scope") : h("span", { class: "badge noisy", title: i.why }, "bloqué"))));
  const keys = S.state.creds.filter((x) => x.kind === "clé AWS");
  return h("div", { class: "panel" }, h("h3", {}, "Qui suis-je"),
    rows.length
      ? h("table", {}, h("thead", {}, h("tr", {}, ...["Session", "Compte / tenant", "Identité", ""].map((x) => h("th", {}, x)))), h("tbody", {}, rows))
      : h("p", { class: "muted small" }, "Pas encore vérifié. Les outils 🔑 Profil AWS et 🔑 Session az login refusent de partir tant que « Qui suis-je » n'a pas confirmé un compte du scope (vérification valable 12 h)."),
    h("div", { class: "row left" },
      h("button", { class: "small", onclick: () => wifiRun("aws-whoami") }, "Qui suis-je (AWS)"),
      h("button", { class: "small ghost", onclick: () => wifiRun("az-whoami") }, "Qui suis-je (Azure)")),
    keys.length ? h("p", { class: "hint small" }, `${keys.length} clé(s) AWS trouvée(s) dans Identifiants (${keys.map((k) => k.user).join(", ")}). `,
      "Avec sa clé secrète : aws configure --profile client, puis « Qui suis-je (AWS) » avec ce profil.") : null);
}

function cloudTenantsPanel(c) {
  if (!(c.tenants || []).length)
    return h("div", { class: "panel" }, h("h3", {}, "Tenants Microsoft 365"),
      h("p", { class: "muted small" }, "Lance « Tenant Microsoft 365 (cloud-recon) » sur le domaine du client : ID du tenant, authentification gérée ou fédérée (ADFS)."));
  return h("div", { class: "panel" }, h("h3", {}, "Tenants Microsoft 365"),
    h("table", {}, h("thead", {}, h("tr", {}, ...["Domaine", "M365", "Authentification", "ID du tenant", "Région", ""].map((x) => h("th", {}, x)))),
      h("tbody", {}, c.tenants.map((t) => h("tr", {},
        h("td", {}, t.domain), h("td", {}, t.m365 ? "oui" : "non"),
        h("td", {}, t.namespace === "Federated" ? h("span", { title: t.auth_url }, `fédérée (${t.brand || "IdP"})`) : t.namespace === "Managed" ? "Entra ID" : "—"),
        h("td", {}, t.tenant_id ? h("code", {}, t.tenant_id) : "—"), h("td", {}, t.region || "—"),
        h("td", {}, t.in_scope && t.tenant_id && S.state.mode !== "bounty"
          ? h("button", { class: "small ghost", onclick: () => wifiRun("roadrecon-device", { cloud_tenant: t.tenant_id }) }, "ROADrecon")
          : t.in_scope ? "" : h("span", { class: "muted small", title: "Ajoute le domaine ou l'ID du tenant au scope cloud" }, "hors scope")))))));
}

function cloudAssetsPanel(c) {
  const assets = c.assets || [];
  if (!assets.length)
    return h("div", { class: "panel" }, h("h3", {}, "Buckets et stockages"),
      h("p", { class: "muted small" }, "Lance « Buckets et stockages publics (cloud_enum) » avec un mot-clé du scope."));
  const label = { public: "OUVERT", protected: "protégé", disabled: "désactivé" };
  return h("div", { class: "panel" }, h("h3", {}, `Buckets et stockages (${assets.length})`),
    h("table", {}, h("thead", {}, h("tr", {}, ...["Nom", "Type", "Accès", "URL", ""].map((x) => h("th", {}, x)))),
      h("tbody", {}, assets.map((a) => h("tr", {},
        h("td", {}, h("code", {}, a.name)), h("td", { class: "small" }, `${a.platform} · ${a.kind}`),
        h("td", {}, h("span", { class: a.access === "public" ? "badge noisy" : "badge" }, label[a.access] || a.access)),
        h("td", { class: "small" }, a.url),
        h("td", {}, a.platform === "aws" && a.access === "public" && a.in_scope
          ? h("button", { class: "small", onclick: () => wifiRun("s3-anon", { bucket: a.name }) }, "Lister")
          : a.in_scope ? "" : h("span", { class: "muted small" }, "hors scope")))))),
    h("p", { class: "muted small" }, "Un nom qui contient le mot-clé n'appartient pas forcément au client : vérifie (contenu, tags, DNS) avant d'aller plus loin."));
}

async function cloudDownload(file) {
  try {
    const r = await fetch(`/api/workspaces/${S.ws}/cloud/file?file=${encodeURIComponent(file)}`, { headers: { "X-Token": TOKEN } });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
    triggerBlobDownload(await r.blob(), file);
  } catch (e) { toast(e.message, true); }
}

function cloudReportsPanel(c) {
  const p = c.prowler || {};
  const sev = Object.entries(p).map(([k, n]) => h("span", { class: `badge sev-${k}` }, `${n} ${k}`));
  const files = [...(c.reports || []).map((f) => ({ ...f, what: "Rapport Prowler" })),
    ...(c.exports || []).map((f) => ({ ...f, what: "Export AzureHound (à importer dans BloodHound CE)" }))];
  return h("div", { class: "panel" }, h("h3", {}, "Rapports et exports"),
    sev.length ? h("div", { class: "row left" }, h("span", {}, "Prowler :"), ...sev) : null,
    files.length
      ? files.map((f) => h("div", { class: "row" }, h("span", { class: "grow" }, `${f.what} · `, h("code", {}, f.file)),
          h("button", { class: "small ghost", onclick: () => cloudDownload(f.file) }, "Télécharger")))
      : h("p", { class: "muted small" }, "Les rapports HTML de Prowler et les exports d'AzureHound apparaîtront ici."),
    c.roadrecon_token || c.roadrecon_db ? h("p", { class: "small" }, "ROADrecon : ",
      c.roadrecon_token ? "jeton obtenu" : "", c.roadrecon_token && c.roadrecon_db ? ", " : "",
      c.roadrecon_db ? "base roadrecon.db prête (« ROADrecon : interface web »)" : "") : null);
}
