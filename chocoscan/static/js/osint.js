// OSINT.
"use strict";

// ── OSINT ─────────────────────────────────────────────────────────────────────
function osintBlock() {
  const box = h("div");
  (async () => {
    let o;
    try { o = await api(`/api/workspaces/${S.ws}/osint`); } catch (e) { box.replaceChildren(h("p", { class: "muted" }, e.message)); return; }
    if (!box.isConnected) return;                // onglet ou cible changés entre-temps
    S.osintDefaults = o.defaults || {};
    box.replaceChildren(osintScopePanel(o), osintEmailsPanel(o), osintUsersPanel(o), osintPasswordsPanel(o), osintInfraPanel(o), osintMetaPanel(o),
      osintMailPanel(o), osintDorksPanel(o), osintSitesPanel(o), findingsBlock(["osint"]));
  })();
  return box;
}

function osintScopePanel(o) {
  const ta = h("textarea", { rows: 3, placeholder: "contoso.com\ngithub.com/contoso" });
  ta.value = (o.scope || []).join("\n");
  const save = async () => {
    try {
      await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { osint_scope: ta.value.split("\n").map((x) => x.trim()).filter(Boolean) } });
      await refreshState(); toast("Scope OSINT enregistré"); render();
    } catch (e) { toast(e.message, true); }
  };
  return h("div", { class: "panel" }, h("h3", {}, "Scope OSINT"),
    h("p", { class: "muted small" }, "Les domaines de l'organisation et son organisation GitHub, un par ligne. Le domaine de la cible compte déjà. On ne cherche que l'organisation et ses adresses professionnelles, jamais les comptes personnels de quelqu'un."),
    ta, h("div", { class: "row" }, h("button", { class: "small", onclick: save }, "Enregistrer le scope")));
}

function osintEmailsPanel(o) {
  const emails = (o.emails || []).filter((e) => e.in_scope);
  const fmt = o.format && o.format.format;
  const addFromEmails = async () => {
    try {
      const r = await api(`/api/workspaces/${S.ws}/osint/users`, { method: "POST", body: { from_emails: true } });
      await refreshState(); toast(`${r.added} utilisateur(s) ajouté(s) à la liste`); render();
    } catch (e) { toast(e.message, true); }
  };
  return h("div", { class: "panel" }, h("h3", {}, `Adresses de l'organisation (${emails.length})`),
    emails.length
      ? h("div", {},
          fmt ? h("p", {}, "Format probable : ", h("strong", {}, fmt), ` (ex : ${o.format.example}), ${Math.round(o.format.share * 100)} % des adresses.`) : null,
          h("div", { class: "row left wrap" }, ...emails.slice(0, 60).map((e) => h("span", { class: "badge" }, e.email)),
            emails.length > 60 ? h("span", { class: "muted small" }, `… et ${emails.length - 60} autre(s)`) : null),
          h("div", { class: "row left" },
            h("button", { class: "small", disabled: !o.people_new, onclick: addFromEmails },
              o.people_new ? `Ajouter ${o.people_new} identifiant(s) à la liste d'utilisateurs` : "Identifiants déjà dans la liste"),
            S.state.mode === "bounty" ? null : h("button", { class: "small ghost", onclick: () => wifiRun("osint-holehe", { email: (emails.find((e) => e.person) || emails[0]).email }) }, "holehe sur une adresse")))
      : h("p", { class: "muted small" }, "Lance « Adresses et sous-domaines (theHarvester) » : les adresses du domaine arrivent ici, les sous-domaines dans Recon."));
}

function osintUsersPanel(o) {
  const ta = h("textarea", { rows: 4, placeholder: "Jean Dupont\nMarie-Claire Martin\nDURAND Paul" });
  const sel = h("select", {}, ...Object.entries(o.formats || {}).map(([k, ex]) =>
    h("option", { value: k, selected: o.format && o.format.format === k }, `${k} (${ex})`)));
  const go = async () => {
    const names = ta.value.split("\n").map((x) => x.trim()).filter(Boolean);
    if (!names.length) return toast("Colle au moins un « Prénom Nom »", true);
    try {
      const r = await api(`/api/workspaces/${S.ws}/osint/users`, { method: "POST", body: { names, format: sel.value } });
      await refreshState(); toast(`${r.added} identifiant(s) ajouté(s) (${r.sample.join(", ")}…)`); ta.value = "";
    } catch (e) { toast(e.message, true); }
  };
  const found = o.names || [];
  const fill = () => { ta.value = found.map((n) => n.name).join("\n"); };
  return h("div", { class: "panel" }, h("h3", {}, "Noms → identifiants"),
    found.length ? h("div", { class: "row left" },
      h("span", {}, `${found.length} nom(s) trouvé(s) (${[...new Set(found.map((n) => n.source))].join(", ")})`),
      h("button", { class: "small ghost", onclick: fill }, "Mettre ces noms dans la liste")) : null,
    h("p", { class: "muted small" }, "Colle les noms des employés trouvés (site, LinkedIn, organigramme), choisis le format : ChocoScan génère les identifiants (accents retirés) et les ajoute à la liste d'utilisateurs de l'onglet AD (kerbrute, AS-REP roasting, spraying)."),
    ta, h("div", { class: "row" }, h("label", {}, "Format ", sel), h("button", { class: "small", onclick: go }, "Générer et ajouter")));
}

// Comptes créés par le système : ils ne disent rien de la cible
const SYSTEM_USERS = new Set(["administrator", "administrateur", "admin", "guest", "krbtgt", "defaultaccount", "root", "anonymous", "nobody", "www", "data", "daemon", "user", "test"]);

// « svc_backup », « jean.dupont » -> backup, jean, dupont
function userWords() {
  const all = [...(S.state.users || []).map((u) => u.name), ...(S.state.creds || []).map((c) => c.user)];
  const parts = all.flatMap((u) => String(u || "").split("@")[0].split("\\").pop().toLowerCase().split(/[^\p{L}\p{N}]+/u));
  return [...new Set(parts)].filter((w) => w.length >= 4 && !SYSTEM_USERS.has(w) && !/^\d+$/.test(w));
}

function osintPasswordsPanel(o) {
  const kw = h("textarea", { rows: 2, placeholder: "nom de la box ou de la société, projet…" });
  kw.value = [S.state.name, S.state.domain].filter(Boolean).join("\n");
  const names = h("textarea", { rows: 3, placeholder: "Jean Dupont\nMarie-Claire Martin" });
  const found = o.names || [];
  const fill = () => { names.value = found.map((n) => n.name).join("\n"); };
  const site = o.site_words || [], people = userWords();
  // Complète ce qui est déjà écrit, sans doublon ni dépasser ce que le serveur accepte
  const add = (words) => {
    const lines = kw.value.split("\n").map((x) => x.trim()).filter(Boolean);
    kw.value = [...new Set([...lines, ...words])].slice(0, 200).join("\n"); kw.rows = 8;
  };
  const go = async () => {
    const keywords = kw.value.split("\n").map((x) => x.trim()).filter(Boolean);
    const list = names.value.split("\n").map((x) => x.trim()).filter(Boolean);
    if (!keywords.length && !list.length) return toast("Donne au moins un mot-clé ou un nom", true);
    try {
      const r = await api(`/api/workspaces/${S.ws}/osint/passwords`, { method: "POST", body: { keywords, names: list } });
      await refreshState(); toast(`${r.added} mot(s) de passe généré(s) (${r.sample.slice(0, 3).join(", ")}…)`);
    } catch (e) { toast(e.message, true); }
  };
  return h("div", { class: "panel" }, h("h3", {}, "Mots-clés → mots de passe"),
    h("div", { class: "row left wrap" },
      S.state.urls.length ? h("button", { class: "small ghost", onclick: () => wifiRun("site-words") }, site.length ? "Relire le site" : "Lire les mots du site") : null,
      site.length ? h("button", { class: "small ghost", onclick: () => add(site) }, `Mettre les ${site.length} mots du site`) : null,
      people.length ? h("button", { class: "small ghost", onclick: () => add(people) }, `Mettre les utilisateurs trouvés (${people.length})`) : null,
      found.length ? h("button", { class: "small ghost", onclick: fill }, "Mettre les noms trouvés") : null),
    h("p", { class: "muted small" }, "Nom de la box/société, projet, employés trouvés : ChocoScan en tire des mots de passe candidats (capitalisé, +123, +année…), proposés ensuite dans le sélecteur de wordlist des outils de spray (nxc, hydra). Une proposition, pas des identifiants confirmés."),
    h("label", {}, "Mots-clés", kw), h("label", {}, "Noms (optionnel)", names),
    h("div", { class: "row" }, h("button", { class: "small", onclick: go }, "Générer"),
      S.state.osint_password_count ? h("span", { class: "muted small" }, `${S.state.osint_password_count} déjà générés`) : null));
}

function flag(cc) {
  return /^[A-Z]{2}$/.test(cc || "") ? String.fromCodePoint(...[...cc].map((c) => 0x1F1A5 + c.charCodeAt(0))) : "";
}

const INFRA_KIND = { cdn: ["CDN", "warn", "Le vrai serveur est caché derrière : cherche son IP d'origine"],
  cloud: ["cloud", "", "Hébergé chez un fournisseur cloud : voir aussi l'onglet Cloud"],
  client: ["réseau du client", "ok", "Le bloc réseau porte le nom du client : ses propres serveurs"],
  fai: ["hébergeur / FAI", "", ""], "privé": ["privé", "", "Adresse interne ou VPN : pas de géolocalisation"] };

function osintInfraPanel(o) {
  const infra = o.infra || [];
  const run = h("button", { class: "small", onclick: () => wifiRun("osint-ip") }, infra.length ? "Relancer" : "Géolocaliser l'infrastructure");
  if (!infra.length)
    return h("div", { class: "panel" }, h("h3", {}, "Infrastructure et géolocalisation"),
      h("p", { class: "muted small" }, "Où sont les serveurs du client (pays, ville), chez qui (hébergeur, cloud, CDN ou son propre réseau), et quels ports Shodan y a déjà vus. Seulement les IP et domaines du scope."),
      h("div", { class: "row left" }, run));
  const kind = (k) => { const [label, cls, tip] = INFRA_KIND[k] || [k || "?", "", ""]; return h("span", { class: `badge ${cls}`, title: tip }, label); };
  const map = (x) => {
    const [lat, lon] = (x.loc || "").split(",");
    return lat && lon ? h("a", { href: `https://www.openstreetmap.org/?mlat=${encodeURIComponent(lat)}&mlon=${encodeURIComponent(lon)}#map=11/${encodeURIComponent(lat)}/${encodeURIComponent(lon)}`,
      target: "_blank", rel: "noreferrer", title: "Position approximative (ville du fournisseur)" }, "carte") : null;
  };
  return h("div", { class: "panel" }, h("h3", {}, `Infrastructure et géolocalisation (${infra.length} IP)`),
    h("div", { class: "row left wrap" }, ...(o.countries || []).map(([c, n]) => h("span", { class: "badge" }, `${flag(c)} ${c} : ${n}`)), run),
    h("table", {}, h("thead", {}, h("tr", {}, ...["IP", "Noms", "Lieu", "Fournisseur", "Shodan", ""].map((x) => h("th", {}, x)))),
      h("tbody", {}, infra.map((x) => h("tr", {},
        h("td", {}, h("code", {}, x.ip)),
        h("td", { class: "small" }, (x.names || []).join(", ")),
        h("td", {}, x.private ? "—" : `${flag(x.country)} ${[x.city, x.country].filter(Boolean).join(", ")}`),
        h("td", {}, kind(x.private ? "privé" : x.kind), " ", h("span", { class: "small" }, [x.provider || x.org, x.asn].filter(Boolean).join(" · ")),
          x.net_name ? h("div", { class: "muted small" }, `${x.net_name}${x.net_range ? " (" + x.net_range + ")" : ""}`) : null),
        h("td", { class: "small" }, (x.ports || []).join(", ") || "—",
          (x.vulns || []).length ? h("span", {}, " ", h("a", { href: `https://www.shodan.io/host/${encodeURIComponent(x.ip)}`, target: "_blank", rel: "noreferrer" },
            h("span", { class: "badge noisy" }, `${x.vulns.length} CVE`))) : null),
        h("td", {}, map(x)))))),
    h("p", { class: "muted small" }, "La géolocalisation d'une IP donne la ville du centre de données ou du fournisseur, pas une adresse précise."));
}

function osintMetaPanel(o) {
  const m = o.meta || {};
  const copy = () => copyText(o.docs_dir, "Chemin copié");
  const list = (label, items) => (items || []).length
    ? h("p", { class: "small" }, h("strong", {}, `${label} : `), items.slice(0, 25).join(", "), items.length > 25 ? ` … (+${items.length - 25})` : "") : null;
  return h("div", { class: "panel" }, h("h3", {}, "Métadonnées des documents publiés"),
    h("p", { class: "muted small" }, "Télécharge les PDF, documents Office et images publiés par le client (recherche « Documents publiés » plus bas) dans ce dossier, puis lis leurs métadonnées : noms et logins des auteurs, logiciels et versions, chemins internes, GPS."),
    h("div", { class: "row left" }, h("code", {}, o.docs_dir || ""), h("button", { class: "small ghost", onclick: copy }, "Copier"),
      h("button", { class: "small", onclick: () => wifiRun("osint-meta") }, "Lire les métadonnées")),
    m.files ? h("div", {},
      h("p", { class: "small" }, `${m.files} fichier(s) lu(s)`),
      list("Auteurs", m.authors), list("Logiciels", m.software), list("Chemins internes", m.paths), list("Adresses", m.emails),
      (m.gps || []).length ? h("p", { class: "small" }, h("span", { class: "badge warn" }, `GPS dans ${m.gps.length} fichier(s)`), " ",
        ...m.gps.slice(0, 5).map((g) => h("a", { href: `https://www.openstreetmap.org/?mlat=${g.lat}&mlon=${g.lon}#map=16/${g.lat}/${g.lon}`, target: "_blank", rel: "noreferrer" }, g.file.split("/").pop() + " "))) : null) : null);
}

const OSINT_SITES = [
  ["Plages IP et ASN (bgp.he.net)", (d, c) => `https://bgp.he.net/search?search%5Bsearch%5D=${encodeURIComponent(c)}&commit=Search`],
  ["Certificats (crt.sh)", (d) => `https://crt.sh/?q=${encodeURIComponent("%." + d)}`],
  ["Serveurs vus par Shodan", (d) => `https://www.shodan.io/search?query=${encodeURIComponent(`ssl:"${d}"`)}`],
  ["Serveurs vus par Censys", (d) => `https://search.censys.io/search?resource=hosts&q=${encodeURIComponent(d)}`],
  ["Historique des IP (derrière un CDN)", (d) => `https://viewdns.info/iphistory/?domain=${encodeURIComponent(d)}`],
  ["Anciennes pages (Wayback Machine)", (d) => `https://web.archive.org/web/*/${encodeURIComponent(d)}/*`],
  ["Code qui cite le domaine (GitHub)", (d) => `https://github.com/search?q=${encodeURIComponent(`"${d}"`)}&type=code`],
  ["Adresses pro (Hunter)", (d) => `https://hunter.io/search/${encodeURIComponent(d)}`],
  ["Entreprise (Pappers)", (d, c) => `https://www.pappers.fr/recherche?q=${encodeURIComponent(c)}`],
];

function osintSitesPanel(o) {
  const d = (o.domains || [])[0];
  if (!d) return h("div");
  const c = d.split(".")[0];
  return h("details", { class: "panel" }, h("summary", {}, h("strong", {}, `Sites OSINT pour ${d}`)),
    h("p", { class: "muted small" }, "Des liens à ouvrir toi-même, déjà remplis avec le domaine ou le nom de l'entreprise : ChocoScan ne les interroge pas."),
    h("ul", {}, OSINT_SITES.map(([label, url]) => h("li", {}, h("a", { href: url(d, c), target: "_blank", rel: "noreferrer" }, label)))));
}

function osintMailPanel(o) {
  if (!(o.mail || []).length)
    return h("div", { class: "panel" }, h("h3", {}, "Messagerie"),
      h("p", { class: "muted small" }, "Lance « Usurpation d'e-mail (SPF / DMARC) » : fournisseur (Microsoft 365, Google), SPF, DMARC et verdict."));
  return h("div", { class: "panel" }, h("h3", {}, "Messagerie"),
    h("table", {}, h("thead", {}, h("tr", {}, ...["Domaine", "Fournisseur", "SPF", "DMARC", "Usurpation"].map((x) => h("th", {}, x)))),
      h("tbody", {}, o.mail.map((m) => h("tr", {},
        h("td", {}, m.domain), h("td", {}, m.provider || (m.mx || [])[0] || "—"),
        h("td", { class: "small" }, m.spf_all || (m.spf ? "?" : "aucun")), h("td", { class: "small" }, m.dmarc ? `p=${m.policy || "?"}` : "aucun"),
        h("td", {}, m.spoofable ? h("span", { class: "badge noisy", title: (m.issues || []).join(", ") }, "possible")
          : h("span", { class: "badge ok" }, "bloquée")))))));
}

const DORKS = [
  ["Documents publiés", (d) => `site:${d} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)`],
  ["Pages de connexion", (d) => `site:${d} (inurl:login OR inurl:signin OR inurl:admin OR intitle:login)`],
  ["Fichiers sensibles", (d) => `site:${d} (ext:env OR ext:sql OR ext:bak OR ext:log OR ext:conf)`],
  ["Index de dossiers", (d) => `site:${d} intitle:"index of"`],
  ["Adresses e-mail", (d) => `"@${d}"`],
  ["Code sur GitHub", (d) => `site:github.com "${d}"`],
  ["Pastes et tickets", (d) => `(site:pastebin.com OR site:trello.com OR site:atlassian.net) "${d}"`],
  ["Buckets", (d) => `(site:s3.amazonaws.com OR site:blob.core.windows.net OR site:storage.googleapis.com) "${d.split(".")[0]}"`],
];

function osintDorksPanel(o) {
  const domains = o.domains || [];
  if (!domains.length) return h("div");
  const d = domains[0];
  return h("details", { class: "panel" }, h("summary", {}, h("strong", {}, `Recherches Google (dorks) pour ${d}`)),
    h("p", { class: "muted small" }, "Des liens à ouvrir toi-même : ChocoScan ne fait aucune requête à Google."),
    h("ul", {}, DORKS.map(([label, q]) => h("li", {}, h("a", { href: `https://www.google.com/search?q=${encodeURIComponent(q(d))}`,
      target: "_blank", rel: "noreferrer" }, label), " ", h("code", { class: "small" }, q(d))))));
}
