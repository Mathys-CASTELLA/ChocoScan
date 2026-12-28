// Résultats : tableau, CVE, preuves liées, rapport d'une faille.
"use strict";

// ── Blocs spécifiques aux phases ──────────────────────────────────────────────
const R = { sort: { key: "confidence", dir: 1 }, q: "", source: "", status: new Set(), showAll: false, where: "", limit: 0, top: 0 };
const R_PAGE = 200;                              // lignes affichées d'un coup : au-delà, la page se fige
const byText = new Intl.Collator("fr", { numeric: true });
const CONF_ORDER = { "confirmé": 0, "probable": 1, "à vérifier": 2, "écarté": 3 };
const CONF_CLASS = { "confirmé": "c-ok", "probable": "c-prob", "à vérifier": "c-verify", "écarté": "c-off" };

async function verifyCve(f, all = false) {
  try {
    const r = await api(`/api/workspaces/${S.ws}/cves/verify`, { method: "POST",
      body: all ? { all: true } : { cve: f.cve, host: f.host, port: f.port } });
    toast(`${r.jobs.length} vérification(s) lancée(s)` + (r.errors.length ? ` · ${r.errors.join(" ; ")}` : ""));
    await refreshJobs();
    if (!all && r.jobs[0]) selectJob(r.jobs[0].id);
  } catch (e) { toast(e.message, true); }
}

async function lookupCves(force = false) {
  try {
    const r = await api(`/api/workspaces/${S.ws}/cves/lookup?force=${force}`, { method: "POST" });
    toast(r.started ? `Recherche des CVE sur le NVD (${r.products} produit(s))…` : "Recherche déjà en cours");
    await refreshState();
  } catch (e) { toast(e.message, true); }
}

function cveStatusBar() {
  const st = S.state, l = st.cve_lookup || {};
  const apps = st.webapps || [];
  const versioned = st.services.filter((s) => s.version).length + apps.length;
  if (!versioned && !l.status) return null;
  const when = l.at ? new Date(l.at * 1000).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" }) : "";
  const cls = { ok: "ok", running: "run", offline: "warn", partial: "warn" }[l.status] || "";
  const text = l.status === "running" ? `⏳ ${l.message}`
    : l.status ? `${l.status === "ok" ? "✓" : "⚠"} ${l.message}${when ? ` (${when})` : ""}`
    : `${versioned} service(s) ou appli(s) web avec une version : CVE pas encore recherchées.`;
  const bar = h("div", { class: `cve-bar ${cls}` },
    h("span", { class: "grow", title: (l.errors || []).join("\n") }, "CVE du ", h("a", { href: "https://nvd.nist.gov/", target: "_blank", rel: "noreferrer" }, "NVD"), " · ", text),
    h("button", { class: "ghost small", disabled: l.status === "running", title: "Ignore le cache de 24 h",
      onclick: () => lookupCves(true) }, l.status ? "Rechercher à nouveau" : "Rechercher les CVE"));
  if (!apps.length) return bar;
  // Applis web reconnues (WhatWeb, httpx, « Versions des applis web ») : leurs CVE sont cherchées aussi
  return h("div", {}, bar, h("div", { class: "webapps small" }, h("span", { class: "muted" }, "Applis web : "),
    apps.map((a) => h("span", { class: "badge webapp", title: `${a.url} · vu par ${a.source}${a.extra ? ` · ${a.extra}` : ""}` },
      `${a.name} ${a.version}`, h("span", { class: "muted" }, ` ${a.host}${[80, 443].includes(a.port) ? "" : `:${a.port}`}`)))));
}

// ── Détails NVD d'une CVE : description, CVSS, CWE, références ───────────────
const REF_GROUPS = [["Exploits", (t) => t.includes("Exploit")], ["Correctifs", (t) => t.includes("Patch")],
  ["Avis", (t) => t.some((x) => /Advisory|Mitigation/.test(x))], ["Autres liens", () => true]];

function cvssCalcUrl(vector) {
  const m = /^CVSS:(3\.[01]|4\.0)\//.exec(vector || "");
  if (m) return m[1] === "4.0" ? `https://www.first.org/cvss/calculator/4.0#${vector}` : `https://www.first.org/cvss/calculator/${m[1]}#${vector}`;
  return "";
}

function cveDetails(f) {
  const refs = f.refs || [];
  const left = [...refs];
  const groups = REF_GROUPS.map(([label, test]) => {
    const items = left.filter((r) => test(r.tags || []));
    items.forEach((r) => left.splice(left.indexOf(r), 1));
    return [label, items];
  }).filter(([, items]) => items.length);
  const calc = cvssCalcUrl(f.cvss_vector);
  $("#xpl-title").textContent = f.cve;
  const cwes = (f.cwes || []).flatMap((c, i) => [i ? ", " : "",
    h("a", { href: `https://cwe.mitre.org/data/definitions/${c.replace("CWE-", "")}.html`, target: "_blank", rel: "noreferrer" }, c)]);
  const blocks = [
    h("p", { class: "small muted" }, f.target ? `Touché : ${f.target}` : "", f.confidence ? ` · ${f.confidence}` : ""),
    h("p", { class: "cve-desc" }, f.description || f.title),
    h("p", { class: "small" },
      f.score != null ? h("span", { class: `cvss ${f.score >= 9 ? "crit" : f.score >= 7 ? "high" : f.score >= 4 ? "med" : "low"}` }, f.score.toFixed(1)) : "CVSS inconnu",
      f.cvss_vector ? [" ", calc ? h("a", { href: calc, target: "_blank", rel: "noreferrer", title: "Calculatrice CVSS du FIRST" }, h("code", {}, f.cvss_vector)) : h("code", {}, f.cvss_vector)] : null,
      f.kev ? h("span", { class: "badge kev" }, "🔥 exploitée (CISA KEV)") : null),
    cwes.length ? h("p", { class: "small" }, "Faiblesse : ", ...cwes) : null,
    ...groups.map(([label, items]) => h("div", { class: "cve-refs" }, h("h4", {}, `${label} (${items.length})`),
      h("ul", {}, items.map((r) => h("li", {},
        /^https?:\/\//i.test(r.url) ? h("a", { href: r.url, target: "_blank", rel: "noreferrer" }, r.url) : r.url,
        (r.tags || []).map((t) => h("span", { class: "badge ref-tag" }, t))))))),
    refs.length ? null : h("p", { class: "small muted" }, "Pas de détail enregistré : relance « Rechercher à nouveau » pour les récupérer."),
    h("p", { class: "small" }, h("a", { href: f.url, target: "_blank", rel: "noreferrer" }, "Fiche complète sur le NVD"))];
  $("#xpl-body").replaceChildren(...blocks.filter((x) => x != null));
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
}

// ── Scripts d'une CVE : vérification (.sh) et exploit public (Exploit-DB) ─────
const EDB_RE = /exploit-db\.com\/(?:exploits|download)\/(\d{1,7})|\bEDB-(\d{1,7})\b/g;
const edbIds = (f) => [...new Set([...`${f.exploit || ""} ${f.url || ""} ${f.detail || ""}`.matchAll(EDB_RE)].map((m) => m[1] || m[2]))];

const BOUNTY_SOURCES = new Set(["manuel", "nuclei", "dalfox", "urls", "arjun", "takeover", "js", "ab", "verif", "upload", "graphql"]);

// ── Preuves liées ───────────────────────────────────────────────────────────

const findingRef = (f) => ({ source: f.source, title: f.title, url: f.url || "", host: f.host || "", port: f.port ?? null });
// Machine d'un résultat nmap : « … sur le port 80 » ne dit pas laquelle, sur un réseau
const nmapPlace = (f) => f.source === "nmap" && f.host && !f.title.includes(f.host)
  ? (f.port ? `${f.host.includes(":") ? `[${f.host}]` : f.host}:${f.port}` : f.host) : "";
const sameFinding = (a, b) => JSON.stringify(findingRef(a)) === JSON.stringify(findingRef(b));

/** Les preuves d'un résultat : voir, ouvrir l'origine, retirer. */
async function proofsDialog(f) {
  const ws = S.ws;
  const list = [];
  for (const p of f.proofs || []) {
    try { list.push(await api(`/api/workspaces/${ws}/proofs/${p.id}`)); } catch (e) { toast(e.message, true); }
  }
  const reopen = async () => {
    await refreshState();
    const again = S.state.findings.find((x) => sameFinding(x, f));
    if (again) proofsDialog(again); else $("#dlg-exploit").close();
  };
  const console_ = (id) => S.jobs.some((j) => j.id === id)
    ? h("button", { class: "ghost small", onclick: () => { $("#dlg-exploit").close(); selectJob(id); } }, "Ouvrir la console") : null;
  const block = (label, text) => text ? [h("h4", {}, label), h("pre", { class: "xpl-code proof-text" }, text)] : [];
  const item = (p) => {
    const [kind, id] = (p.ref || "").split(":");
    return h("div", { class: "proof" },
      h("div", { class: "row left wrap" }, h("strong", { class: "grow proof-title" }, p.title), h("span", { class: "muted small" }, jWhen(p.ts)),
        kind === "job" ? console_(id) : null,
        h("button", { class: "ghost small", title: "Détacher cette preuve du résultat", onclick: async () => {
          if (!confirm("Retirer cette preuve du résultat ?")) return;
          try { await api(`/api/workspaces/${ws}/proofs/${p.id}`, { method: "DELETE" }); await reopen(); } catch (e) { toast(e.message, true); } } }, "Retirer")),
      ...block("Commande", p.command), ...block("Requête", p.request), ...block("Réponse", p.response), ...block("Extrait de la sortie", p.text));
  };
  $("#xpl-title").textContent = "Preuves liées";
  $("#xpl-body").replaceChildren(...[
    h("p", {}, h("strong", {}, f.title), f.url && f.source !== "cve" ? h("span", { class: "muted small" }, ` ${f.url}`) : null),
    f.job ? h("div", { class: "row left wrap" }, h("span", { class: "muted small" }, "Trouvé par : ",
      (S.jobs.find((j) => j.id === f.job) || {}).tool_name || f.job), console_(f.job)) : null,
    ...list.map(item),
    list.length ? null : h("p", { class: "muted" }, "Aucune preuve liée. Dans le Repeater, envoie la requête puis « 🔗 Lier à un résultat ». Dans la console, sélectionne les lignes utiles puis « 🔗 Preuve »."),
    h("div", { class: "row left wrap" },
      list.length ? h("p", { class: "muted small grow" }, "Copies gardées telles quelles ici ; les rapports masquent cookies et jetons de session.") : null,
      f.source === "manuel" ? h("button", { class: "ghost small", onclick: async () => {
        if (!confirm("Supprimer ce résultat et ses preuves ?")) return;
        try { await api(`/api/workspaces/${ws}/findings/remove`, { method: "POST", body: findingRef(f) }); await reopen(); toast("Résultat supprimé"); }
        catch (e) { toast(e.message, true); } } }, "🗑 Supprimer ce résultat") : null)].filter(Boolean));
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
}

/** Lie une preuve ({ repeater } ou { job, text }) à un nouveau résultat ou à un résultat existant. */
function linkProof(origin, url = "") {
  const ws = S.ws;
  const link = async (to) => {
    try {
      await api(`/api/workspaces/${ws}/proofs`, { method: "POST", body: { ...origin, ...to } });
      $("#dlg-exploit").close(); toast(to.new ? "Vulnérabilité notée, preuve liée" : "Preuve liée au résultat"); await refreshState();
    } catch (e) { toast(e.message, true); }
  };
  const title = h("input", { class: "grow proof-new", maxlength: 300, placeholder: "ex : injection SQL sur /login", autocomplete: "off" });
  const sev = h("select", { title: "Sévérité" }, [["", "Sévérité : à évaluer"], ["critical", "Critique"], ["high", "Haute"], ["medium", "Moyenne"], ["low", "Basse"], ["info", "Information"]]
    .map(([v, l]) => h("option", { value: v }, l)));
  const create = () => title.value.trim() ? link({ new: { title: title.value.trim(), severity: sev.value, url } }) : toast("Donne un titre", true);
  title.onkeydown = (e) => { if (e.key === "Enter") create(); };
  const known = S.state.findings.filter((f) => f.confidence !== "écarté");
  const flt = h("input", { placeholder: "Filtrer les résultats…", class: "proof-filter" });
  const ul = h("ul", { class: "proof-pick" });
  const draw = () => {
    const q = flt.value.toLowerCase();
    const hits = known.filter((f) => `${f.source} ${f.title} ${f.url} ${f.target || ""} ${nmapPlace(f)}`.toLowerCase().includes(q));
    ul.replaceChildren(...hits.slice(0, 40).map((f) => h("li", {}, h("button", { class: "ghost", onclick: () => link({ finding: findingRef(f) }) },
      h("span", { class: `badge src-${f.source}` }, f.source), " ", f.title,
      h("span", { class: "muted small" }, ` ${f.source === "cve" ? f.target || "" : f.url || nmapPlace(f)}`)))),
    hits.length > 40 ? h("li", { class: "muted small" }, `… et ${hits.length - 40} autres : filtre pour les voir`) : hits.length ? "" : h("li", { class: "muted small" }, "Aucun résultat ne correspond."));
  };
  flt.oninput = draw; draw();
  $("#xpl-title").textContent = "Lier cette preuve";
  $("#xpl-body").replaceChildren(...[
    h("h4", {}, "Nouvelle vulnérabilité"),
    h("div", { class: "row left wrap" }, title, sev, h("button", { onclick: create }, "Noter et lier")),
    known.length ? h("h4", {}, "Ou un résultat existant") : null, known.length ? flt : null, known.length ? ul : null].filter(Boolean));
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
  title.focus();
}

async function bountyReport(f) {
  try {
    const text = await api(`/api/workspaces/${S.ws}/findings/report`, { method: "POST",
      body: findingRef(f) });
    const name = `rapport-${f.source}-${(f.title.replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "resultat")}.md`;
    $("#xpl-title").textContent = "Brouillon de rapport bug bounty";
    $("#xpl-body").replaceChildren(
      h("p", { class: "muted small" }, (f.proofs || []).length
        ? "Les preuves liées sont incluses, cookies et jetons de session masqués. Relis les réponses (données d'autres personnes), complète l'impact et vérifie le scope avant d'envoyer."
        : "Aucune preuve liée : ajoute-en une depuis le Repeater ou la console, puis rouvre ce rapport. Reproduis à la main et vérifie le scope avant d'envoyer."),
      h("div", { class: "row left" },
        h("button", { class: "small", onclick: () => triggerBlobDownload(new Blob([text], { type: "text/markdown" }), name) }, "Télécharger (.md)"),
        h("button", { class: "ghost small", onclick: () => copy(text) }, "Copier"),
        h("button", { class: "ghost small", title: "L'ajouter à « Mes rapports » pour suivre son statut et sa prime",
          onclick: () => submissionDialog({ title: f.title, severity: f.severity || "", finding: `${f.source}:${f.title}`, status: "brouillon" }) }, "📌 Suivre ce rapport"),
        aiOn() ? h("button", { class: "ghost small", title: "Mode IA : réécrire le résumé et l'impact, marquer ce qui manque (sans rien inventer)",
          onclick: () => { $("#dlg-exploit").close(); aiAsk({ kind: "report", ...findingRef(f) }); } }, "🤖 Améliorer avec l'IA") : null),
      h("pre", { class: "xpl-code report-md" }, text));
    if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
  } catch (e) { toast(e.message, true); }
}

/** Actions d'un résultat, la plus utile d'abord : deux boutons sur la ligne, le reste dans « ⋯ ». */
function findingActions(f) {
  const cve = f.source === "cve";
  const ids = cve || f.source === "searchsploit" ? edbIds(f).slice(0, 3) : [];
  const report = BOUNTY_SOURCES.has(f.source) || (S.state.mode === "bounty" && f.source !== "searchsploit");
  const proofs = (f.proofs || []).length;
  const btn = (label, title, onclick, cls = "") => h("button", { class: `ghost small ${cls}`.trim(), title, onclick }, label);
  const proof = btn(`🔗 Preuve${proofs > 1 ? "s" : ""}${proofs ? ` (${proofs})` : ""}`,
    proofs ? "Voir les preuves liées : requête et réponse, ou commande et sortie" : "Aucune preuve liée pour l'instant",
    () => proofsDialog(f), proofs ? "has-proof" : "");
  const all = [
    proofs ? proof : null,
    f.checkable && f.confidence !== "confirmé" ? btn("✔ Vérifier", "Lancer la commande de vérification", () => verifyCve(f)) : null,
    cve ? btn("🎯 Adapter l'exploit", "Choisir et adapter l'exploit : modules Metasploit prêts à coller, exploits publics à copier", () => accessDialog(f)) : null,
    cve && f.cve ? btn("🗄️ PoC GitHub", "PoC de cette CVE : ton placard, et la recherche sur GitHub", () => placardDialog(f)) : null,
    ...ids.map((id) => btn(`⬇ Exploit EDB-${id}`, "Copier l'exploit depuis Exploit-DB (copie locale de searchsploit) dans le workspace", () => fetchExploit(id))),
    report ? btn("📝 Rapport", "Brouillon de rapport (HackerOne, YesWeHack, Intigriti)", () => bountyReport(f)) : null,
    /^https?:\/\//i.test(f.url || "") ? btn("🔁 Repeater", "Ouvrir cette URL dans le Repeater HTTP pour la modifier et la renvoyer",
      () => repeaterDialog(f.request && f.request.url ? { ...f.request } : { method: "GET", url: f.url, headers: "", body: "" })) : null,
    cve ? btn("ⓘ Détails", "Description complète, vecteur CVSS, CWE et liens du NVD (avis, correctifs, exploits)", () => cveDetails(f)) : null,
    proofs ? null : proof,
    aiOn() ? btn("🤖 Analyser", "Mode IA : faux positif ? comment le vérifier à la main ? impact ?", () => aiAsk({ kind: "finding", ...findingRef(f) })) : null,
    cve && f.checkable ? btn("⬇ Vérification .sh", "Script bash qui lance la vérification (ne fait que tester)",
      () => download(`/api/workspaces/${S.ws}/cves/check.sh?cve=${encodeURIComponent(f.cve)}&host=${encodeURIComponent(f.host)}&port=${f.port}`,
        `verif-${f.cve}-${f.host}-${f.port}.sh`)) : null].filter(Boolean);
  if (all.length <= 3) return h("span", { class: "script-btns" }, all);
  const more = h("button", { class: "ghost small", title: "Autres actions", "aria-label": "Autres actions", "aria-haspopup": "menu", "aria-expanded": "false" }, "⋯");
  more.onclick = () => openMenu(more, all.slice(2));
  return h("span", { class: "script-btns" }, all.slice(0, 2), more);
}

/** Détail d'un résultat : trois lignes, puis tout le texte au clic. */
function detailText(f) {
  const text = f.detail || "";
  if (text.length < 140 && text.split("\n").length <= 3) return linkify(text);
  return h("details", { class: "long" }, h("summary", { title: "Tout afficher ou réduire" }, linkify(text)));
}

function findingsBlock(sources) {
  const bar = sources.includes("cve") ? cveStatusBar() : null;
  const everything = S.state.findings.filter((f) => sources.includes(f.source));
  if (!everything.length) return bar ? h("div", { class: "panel" }, bar) : h("div");
  // Les CVE KEV récentes d'une techno détectée restent visibles : c'est souvent LA piste de la box
  const hidden = everything.filter((f) => (f.confidence === "à vérifier" && !f.kev_recent) || f.confidence === "écarté");
  const all = R.showAll ? everything : everything.filter((f) => !hidden.includes(f));
  const wrap = h("div", { class: "panel" });
  const cols = [["source", "Source"], ["confidence", "Confiance"], ["score", "CVSS"], ["status", "Statut"], ["size", "Taille"],
    ["title", "Résultat"], ["detail", "Détail"]];
  const hasStatus = everything.some((f) => f.status != null);
  const hasCve = everything.some((f) => f.source === "cve");
  const shownCols = cols.filter(([k]) => (hasStatus || (k !== "status" && k !== "size")) && (hasCve || (k !== "confidence" && k !== "score")));
  const srcs = [...new Set(all.map((f) => f.source))];
  const statuses = [...new Set(all.map((f) => f.status).filter((x) => x != null))].sort();
  if (R.source && !srcs.includes(R.source)) R.source = "";
  for (const s of [...R.status]) if (!statuses.includes(s)) R.status.delete(s);

  // Nombre de lignes et défilement gardés quand le même tableau est redessiné
  const where = `${S.ws} ${S.phase}`;
  if (R.where !== where) Object.assign(R, { where, limit: R_PAGE, top: 0 });

  const draw = (limit = R_PAGE) => {
    R.limit = limit;
    const q = R.q.toLowerCase();
    let rows = all.filter((f) =>
      (!R.source || f.source === R.source) &&
      (!R.status.size || R.status.has(f.status)) &&
      (!q || `${f.title} ${f.detail} ${f.url} ${nmapPlace(f)} ${f.description || ""} ${(f.cwes || []).join(" ")}`.toLowerCase().includes(q)));
    const { key, dir } = R.sort;
    const val = (f) => key === "confidence" ? (f.confidence ? CONF_ORDER[f.confidence] * 100 - (f.kev ? 20 : 0) - (f.exploit ? 10 : 0) - (f.score || 0) : null)
      : key === "score" ? (f.score == null ? null : -f.score) : f[key];
    rows.sort((a, b) => {
      const x = val(a), y = val(b);
      if (x == null && y == null) return 0;
      if (x == null) return 1;
      if (y == null) return -1;
      return (typeof x === "number" && typeof y === "number" ? x - y : byText.compare(String(x), String(y))) * dir;
    });
    const head = h("tr", {}, shownCols.map(([k, label]) => h("th", { onclick: () => {
      R.sort = { key: k, dir: R.sort.key === k ? -R.sort.dir : 1 }; draw(); } },
      label + (R.sort.key === k ? (R.sort.dir > 0 ? " ▲" : " ▼") : ""))));
    const body = rows.slice(0, limit).map((f) => h("tr", {}, shownCols.map(([k]) => {
      if (k === "source") return h("td", {}, h("span", { class: `badge src-${f.source}` }, f.source));
      if (k === "status") return h("td", { class: f.status ? `st-${String(f.status)[0]}` : "" }, f.status ?? "");
      if (k === "confidence") return h("td", {}, f.confidence ? h("span", { class: `conf ${CONF_CLASS[f.confidence]}` }, f.confidence) : "");
      if (k === "score") return h("td", {}, f.score != null ? h("span", { class: `cvss ${f.score >= 9 ? "crit" : f.score >= 7 ? "high" : f.score >= 4 ? "med" : "low"}` }, f.score.toFixed(1)) : "");
      // Lien seulement vers une vraie URL web (pas un ARN, ni javascript:)
      if (k === "title") return h("td", {}, /^https?:\/\//i.test(f.url || "") ? h("a", { href: f.url, target: "_blank", rel: "noreferrer" }, f.title) : h("strong", {}, linkify(f.title)),
        nmapPlace(f) ? h("span", { class: "muted small" }, ` ${nmapPlace(f)}`) : null,
        f.severity ? h("span", { class: `badge sev sev-${f.severity}` }, f.severity) : null,
        f.kev ? h("span", { class: "badge kev", title: "Catalogue CISA des vulnérabilités exploitées (KEV)" }, "🔥 exploitée") : null,
        f.kev_recent ? h("span", { class: "badge kev-recent", title: `Ajoutée au KEV le ${f.kev_recent} : techno détectée, mais la version visible ne dit pas si le correctif est appliqué` }, "KEV récente · vérifier le build") : null,
        f.exploit ? h("a", { class: "badge xpl", href: f.exploit, target: "_blank", rel: "noreferrer", title: f.exploit }, "exploit public") : null,
        findingActions(f));
      if (k === "detail") return h("td", { class: "detail" }, detailText(f));
      return h("td", {}, f[k] ?? "");
    })));
    table.replaceChildren(head, ...body);
    const left = rows.length - limit;
    more.replaceChildren(...(left > 0 ? [h("span", { class: "muted small" }, `${limit} lignes affichées sur ${rows.length}. Le filtre et le tri portent sur toutes.`),
      h("button", { class: "ghost small", onclick: () => draw(limit + R_PAGE) }, `Afficher ${Math.min(left, R_PAGE)} de plus`)] : []));
    count.textContent = rows.length === all.length ? `${all.length}` : `${rows.length} / ${all.length}`;
  };

  const table = h("table", { class: "sortable" });
  const more = h("div", { class: "row left res-more" });
  const scroll = h("div", { class: "res-wrap" }, table, more);
  scroll.onscroll = () => { if (scroll.isConnected) R.top = scroll.scrollTop; };
  const count = h("span");
  const search = h("input", { placeholder: "Filtrer les résultats…", value: R.q });
  search.oninput = () => { R.q = search.value; draw(); };
  const srcSel = srcs.length > 1 ? h("select", { onchange: (e) => { R.source = e.target.value; draw(); } },
    h("option", { value: "" }, "Toutes les sources"), srcs.map((x) => h("option", { value: x, selected: R.source === x }, x))) : null;
  const chips = statuses.map((st) => {
    const c = h("button", { class: "chip" + (R.status.has(st) ? " on" : ""), onclick: () => {
      R.status.has(st) ? R.status.delete(st) : R.status.add(st); c.classList.toggle("on"); draw(); } }, String(st));
    return c;
  });
  const toggle = hidden.length ? h("label", { class: "chk small" },
    h("input", { type: "checkbox", checked: R.showAll, onchange: (e) => { R.showAll = e.target.checked; render(); } }),
    `Afficher « à vérifier » et « écarté » (${hidden.length})`) : null;
  const checkable = everything.filter((f) => f.checkable && (f.confidence === "probable" || f.confidence === "à vérifier"));
  const verifyAll = checkable.length ? h("button", { class: "small", onclick: () => verifyCve(null, true) },
    `Vérifier les CVE (${checkable.length})`) : null;
  wrap.append(...[h("h3", {}, "Résultats (", count, ")"), bar,
    h("div", { class: "res-tools" }, search, srcSel, chips.length ? h("span", { class: "muted small" }, "Statut :") : null, chips, toggle, verifyAll),
    scroll].filter(Boolean));
  draw(R.limit);
  queueMicrotask(() => { scroll.scrollTop = R.top; });   // une fois le panneau dans la page
  return wrap;
}
