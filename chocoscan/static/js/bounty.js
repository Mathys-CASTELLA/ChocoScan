// Bug bounty : scope, nouveautés, captures, comparateur, rapports envoyés.
"use strict";

// ── Bug bounty ────────────────────────────────────────────────────────────────
function bountyBar(d) {
  const b = d.bounty;
  const pb = S.reg.playbooks.find((p) => p.id === "recon-bugbounty");
  return h("div", { class: "autopilot bounty" },
    h("div", { class: "grow" }, h("strong", {}, "🐞 Bug bounty"),
      h("div", { class: "muted small" },
        `Scope : ${S.state.scope.join(", ")}` + (b.exclude.length ? ` · exclus : ${b.exclude.join(", ")}` : "") +
        (b.header ? ` · en-tête : ${b.header}` : " · aucun en-tête de programme") +
        (b.rate_limit ? ` · débit max : ${b.rate_limit} req/s` : "")),
      h("div", { class: "muted small" }, "Les scanners et les bots IA trouvent vite le facile, souvent déjà signalé. Tes chances : contrôle d'accès (deux comptes), logique métier, nouveaux assets, et un rapport vérifié à la main.")),
    h("div", { class: "bb-btns" },
      h("button", { class: "ghost small", onclick: scopeImportDialog, title: "Coller le scope copié depuis HackerOne, YesWeHack ou Intigriti" }, "📥 Importer le scope"),
      burpButton(),
      h("button", { class: "ghost small", onclick: () => { N.doc = "bug-bounty"; localStorage.setItem("chocodoc", N.doc); goTab("notes"); } }, "📋 Méthodo et checklist")),
    ...(pb ? [h("button", { onclick: () => startPlaybook(pb), disabled: d.busy, title: pb.help }, "Recon bug bounty")] : []));
}

const newsTotal = (b) => Object.values(b.news || {}).reduce((x, y) => x + y, 0);
const fmtDate = (ts) => new Date(ts * 1000).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" });

function burpButton() {
  return h("button", { class: "ghost small", title: "Fichier de scope pour Burp : Settings > Project > Scope > ⚙ > Load options (mode avancé)",
    onclick: () => download(`/api/workspaces/${S.ws}/burp-scope.json`, `${S.ws}-burp-scope.json`) }, "⬇ Scope Burp");
}

// Surveillance : ce qui est apparu depuis la dernière visite
function newsPanel(d) {
  const b = d.bounty;
  const total = newsTotal(b);
  const box = h("div", { class: "panel", id: "bb-news" });
  const pb = S.reg.playbooks.find((p) => p.id === "recon-bugbounty");
  const since = b.seen_ts ? `depuis ta dernière visite (${fmtDate(b.seen_ts)})` : "depuis le début";
  const last = b.last_recon ? ` · dernière recon : ${fmtDate(b.last_recon)}` : "";
  const markSeen = async () => {
    try { await api(`/api/workspaces/${S.ws}/nouveautes/vu`, { method: "POST" }); toast("Tout est marqué comme vu"); render(); }
    catch (e) { toast(e.message, true); }
  };
  const every = h("select", { title: "Seulement quand ChocoScan est lancé", onchange: async (e) => {
    try { await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { recon_every_days: Number(e.target.value) } });
      toast(Number(e.target.value) ? "Recon planifiée" : "Recon planifiée arrêtée"); await refreshState(); }
    catch (err) { toast(err.message, true); } } },
    [[0, "jamais"], [1, "chaque jour"], [3, "tous les 3 jours"], [7, "chaque semaine"], [14, "toutes les 2 semaines"], [30, "chaque mois"]]
      .map(([v, l]) => h("option", { value: v, selected: (b.recon_every_days || 0) === v }, l)));
  const buttons = h("div", { class: "row left wrap" },
    total ? h("button", { class: "small", onclick: markSeen }, "Tout marquer comme vu") : null,
    pb ? h("button", { class: "ghost small", onclick: () => startPlaybook(pb), disabled: d.busy, title: "Relance subfinder, httpx, gau et katana : seules les nouveautés seront signalées" }, "Relancer la recon") : null,
    h("label", { class: "inline small" }, "Relancer seule : ", every));
  box.append(h("h3", {}, total ? `🆕 ${total} nouveauté(s) ${since}` : "🆕 Nouveautés"),
    h("p", { class: "muted small" }, total
      ? (b.seen_ts ? "Nouveaux sous-domaines, sites et URLs : souvent les cibles les moins testées." + last
        : "Première recon : tout est nouveau. Marque tout comme vu, puis relance la recon dans quelques jours pour ne voir que ce qui apparaît." + last)
      : `Rien de nouveau ${since}${last}. Relance la recon régulièrement : un nouveau sous-domaine est souvent la meilleure piste.`),
    buttons);
  if (!total) return box;
  const lists = h("div", { class: "news-grid" }, h("p", { class: "muted" }, "Chargement…"));
  box.append(lists);
  api(`/api/workspaces/${S.ws}/nouveautes?limit=50`).then((n) => {
    const LABEL = { subdomain: "Sous-domaines", site: "Sites vivants", url: "URLs" };
    lists.replaceChildren(...Object.entries(LABEL).filter(([k]) => n.counts[k]).map(([k, label]) =>
      h("div", {}, h("strong", {}, `${label} (${n.counts[k]})`),
        h("ul", { class: "endpoints mono small" }, n.items[k].map((e) => h("li", { title: fmtDate(e.ts) },
          k === "subdomain" ? e.item : h("a", { href: e.item, target: "_blank", rel: "noreferrer" }, e.item))),
          ...(n.counts[k] > n.items[k].length ? [h("li", { class: "muted" }, `… et ${n.counts[k] - n.items[k].length} autre(s)`)] : [])))));
  }).catch((e) => lists.replaceChildren(h("p", { class: "error" }, e.message)));
  return box;
}

// Captures d'écran des sites vivants (httpx -ss)
const capCache = new Map();
async function captureURL(file) {
  const key = `${S.ws}/${file}`;
  if (!capCache.has(key)) {
    const res = await fetch(`/api/workspaces/${S.ws}/captures/file?path=${encodeURIComponent(file)}`, { headers: { "X-Token": TOKEN } });
    if (!res.ok) throw new Error("capture introuvable");
    capCache.set(key, URL.createObjectURL(await res.blob()));
  }
  return capCache.get(key);
}

function capturesPanel(d) {
  const box = h("div", { class: "panel" }, h("h3", {}, "Captures d'écran"));
  const tool = S.reg.tools.find((t) => t.id === "httpx-captures");
  const empty = () => box.append(h("p", { class: "muted small" }, d.bounty.live
    ? "Aucune capture : lance « Captures d'écran » (httpx -ss) pour voir tous les sites d'un coup d'œil (logins, panneaux d'admin, pages par défaut, erreurs). "
    : "Les captures arrivent après httpx (sites vivants). ",
    ...(tool && d.bounty.live ? [h("button", { class: "small", onclick: () => tool.installed ? runDialog(tool) : toast(`${tool.needs} n'est pas installé`, true) }, "Lancer les captures")] : [])));
  if (!d.bounty.captures) { empty(); return box; }
  const q = h("input", { placeholder: "Filtrer (URL, titre, statut)…" });
  const grid = h("div", { class: "gallery" });
  box.append(h("div", { class: "row left" }, q, h("span", { class: "muted small" }, "Clique sur une image pour l'agrandir.")), grid);
  api(`/api/workspaces/${S.ws}/captures`).then((caps) => {
    if (!caps.length) { box.replaceChildren(box.firstChild); empty(); return; }
    const draw = () => {
      const f = q.value.toLowerCase();
      grid.replaceChildren(...caps.filter((c) => !f || `${c.url} ${c.title} ${c.status}`.toLowerCase().includes(f)).slice(0, 120).map((c) => {
        const img = h("img", { alt: c.url, loading: "lazy" });
        captureURL(c.file).then((u) => { img.src = u; }).catch(() => img.replaceWith(h("div", { class: "muted small cap-missing" }, "image absente")));
        return h("figure", { class: "cap", onclick: () => showCapture(c) }, img,
          h("figcaption", { class: "small" },
            h("span", { class: c.status ? `st-${String(c.status)[0]}` : "" }, c.status ? `${c.status} ` : ""),
            h("a", { href: c.url, target: "_blank", rel: "noreferrer", onclick: (e) => e.stopPropagation() }, c.url),
            c.title ? h("div", { class: "muted" }, c.title) : ""));
      }));
    };
    q.oninput = draw;
    draw();
  }).catch((e) => box.append(h("p", { class: "error" }, e.message)));
  return box;
}

async function showCapture(c) {
  try {
    $("#xpl-title").textContent = c.url;
    $("#xpl-body").replaceChildren(
      h("p", { class: "muted small" }, [c.status, c.title].filter(Boolean).join(" · ") || " ",
        " ", h("a", { href: c.url, target: "_blank", rel: "noreferrer" }, "Ouvrir le site")),
      h("img", { class: "cap-full", src: await captureURL(c.file), alt: c.url }));
    if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
  } catch (e) { toast(e.message, true); }
}

// Import du scope d'un programme (HackerOne, YesWeHack, Intigriti)
function scopeImportDialog() {
  const text = h("textarea", { rows: 10, placeholder: "Colle ici la section « Scope » de la page du programme (in scope ET out of scope), ou le CSV exporté depuis HackerOne." });
  const out = h("div");
  const analyse = async () => {
    if (!text.value.trim()) { toast("Colle d'abord le scope du programme", true); return; }
    try { showScopeProposal(await api("/api/scope/parse", { method: "POST", body: { text: text.value } }), out); }
    catch (e) { toast(e.message, true); }
  };
  const file = h("input", { type: "file", accept: ".csv,.txt,text/csv,text/plain", onchange: async (e) => {
    const f = e.target.files[0]; if (!f) return;
    text.value = await f.text(); analyse();
  } });
  $("#xpl-title").textContent = "Importer le scope d'un programme";
  $("#xpl-body").replaceChildren(
    h("p", { class: "muted small" }, "HackerOne : bouton « Download CSV » de l'onglet Scope, ou copier-coller. YesWeHack, Intigriti, Bugcrowd : copie le tableau des cibles, avec la partie « Out of scope ». Rien n'est appliqué avant ta relecture."),
    text,
    h("div", { class: "row left" }, h("button", { onclick: analyse }, "Analyser"), h("label", { class: "small" }, "ou un fichier CSV ", file)),
    out);
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
  text.focus();
}

function showScopeProposal(p, out) {
  const target = S.state.target;
  const covers = (host, list) => list.some((e) => host === e || host.endsWith("." + e));
  const isIp = /^[\d.:/]+$/.test(target);
  const notes = [...p.notes];
  let scope = [...p.scope];
  if (!isIp && scope.length && !covers(target, scope)) {
    notes.unshift(`La cible du workspace (${target}) n'apparaît pas dans le scope importé : elle est ajoutée pour que les outils puissent encore la viser. Retire-la si elle n'est pas éligible.`);
    scope = [target, ...scope];
  }
  const excluded = !isIp && covers(target, p.exclude);
  const scopeIn = h("textarea", { rows: Math.min(8, Math.max(2, scope.length)) }); scopeIn.value = scope.join("\n");
  const exclIn = h("textarea", { rows: Math.min(8, Math.max(2, p.exclude.length)) }); exclIn.value = p.exclude.join("\n");
  const headerIn = h("input", { value: p.header || S.state.header || "", placeholder: "X-Bug-Bounty: ton_pseudo" });
  const rateIn = h("input", { type: "number", min: 0, step: "0.5", value: p.rate || S.state.rate_limit || "", placeholder: "aucun", size: 6 });
  const lines = (t) => t.value.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
  const apply = async () => {
    try {
      await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { scope: lines(scopeIn), exclude: lines(exclIn), header: headerIn.value.trim(), rate_limit: Number(rateIn.value) || 0 } });
      toast("Scope du programme appliqué"); $("#dlg-exploit").close(); await refreshState();
    } catch (e) { toast(e.message, true); }
  };
  out.replaceChildren(...[
    h("h4", {}, `Proposition (lu comme : ${p.format})`),
    !p.scope.length ? h("p", { class: "error" }, "Aucun domaine, URL ou IP reconnu dans le scope : vérifie ce que tu as collé.") : null,
    excluded ? h("p", { class: "error" }, `La cible du workspace (${target}) est dans les exclusions du programme : l'import sera refusé. Crée un workspace sur un asset éligible.`) : null,
    h("div", { class: "row left top" },
      h("label", { class: "grow" }, `Dans le scope (${scope.length})`, scopeIn),
      h("label", { class: "grow" }, `Exclus (${p.exclude.length})`, exclIn)),
    h("div", { class: "row left" }, h("label", { class: "grow" }, "En-tête demandé par le programme", headerIn),
      h("label", {}, "Débit max (req/s)", rateIn)),
    notes.length ? h("ul", { class: "small warn-list" }, notes.map((n) => h("li", {}, n))) : null,
    p.ignored.length ? h("details", {}, h("summary", { class: "small" }, `${p.ignored.length} élément(s) ignoré(s) (applis mobiles, code source, autres types)`),
      h("ul", { class: "mono small" }, p.ignored.slice(0, 100).map((x) => h("li", {}, x)))) : null,
    h("p", { class: "muted small" }, "Le scope actuel du workspace sera remplacé. Un domaine couvre ses sous-domaines ; les exclusions passent toujours avant."),
    h("div", { class: "row left" }, h("button", { onclick: apply, disabled: excluded }, "Appliquer au workspace"))].filter(Boolean));
}

// ── Comparateur deux comptes (IDOR) ──────────────────────────────────────────
const ID_URL = /[?&][\w-]*(id|uid|uuid|user|account|order|invoice|doc|file|num|no)=[\w-]+|\/\d{2,}(\/|$|\?)|\/[0-9a-f]{8}-[0-9a-f]{4}-/i;

function abPanel() {
  const st = S.state, acc = st.accounts || {};
  const ta = (v, ph, rows = 3) => { const t = h("textarea", { rows, placeholder: ph, spellcheck: "false" }); t.value = v || ""; return t; };
  const aH = ta(acc.a_headers, "Cookie: session=…   (ou Authorization: Bearer …)");
  const bH = ta(acc.b_headers, "Cookie: session=…");
  const aM = h("input", { value: acc.a_marker || "", placeholder: "ex : alice@test.com, n° de commande…" });
  const bM = h("input", { value: acc.b_marker || "", placeholder: "ex : bob@test.com" });
  const reqs = ta((st.ab_requests || []).join("\n"),
    "GET https://app.site.com/api/orders/1234\nhttps://app.site.com/account/invoices/88.pdf\nPOST https://app.site.com/api/orders/1234/cancel {}", 7);
  const tool = S.reg.tools.find((t) => t.id === "ab-compare");
  const body = () => ({ a_headers: aH.value, a_marker: aM.value, b_headers: bH.value, b_marker: bM.value,
    requests: reqs.value.split("\n").map((x) => x.trim()).filter(Boolean) });
  const save = async (quiet = false) => {
    const ws = S.ws;
    try { const r = await api(`/api/workspaces/${ws}/ab`, { method: "PUT", body: body() });
      if (!quiet) toast(`Comparateur enregistré (${r.requests} requête(s))`);
      const fresh = await fetchState(ws);
      if (S.ws !== ws) return false;
      S.state = fresh; return true; }
    catch (e) { toast(e.message, true); return false; }
  };
  const suggest = async () => {
    try {
      const r = await api(`/api/workspaces/${S.ws}/endpoints?limit=5000`);
      const api_routes = st.findings.filter((f) => f.source === "js" && f.title.startsWith("Route d'API") && f.url).map((f) => f.url);
      const have = new Set(reqs.value.split("\n").map((x) => x.trim().replace(/^(GET|HEAD)\s+/i, "")));
      const add = [...new Set([...r.items.filter((u) => ID_URL.test(u)), ...api_routes])].filter((u) => !have.has(u)).slice(0, 40);
      if (!add.length) { toast("Aucune URL à identifiant dans les URLs collectées"); return; }
      reqs.value = [reqs.value.trim(), ...add.map((u) => `GET ${u}`)].filter(Boolean).join("\n");
      toast(`${add.length} URL(s) ajoutée(s) : garde surtout celles qui touchent les objets de A`);
    } catch (e) { toast(e.message, true); }
  };
  const run = async () => { if (await save(true) && tool) runDialog(tool); };
  const acct = (label, hdr, marker) => h("div", { class: "ab-acc grow" }, h("strong", {}, label),
    h("label", {}, "En-têtes de session (un par ligne)", hdr), h("label", {}, "Donnée qui n'appartient qu'à ce compte", marker));
  return h("div", { class: "panel ab" },
    h("h3", {}, "👥 Comparateur deux comptes (IDOR, contrôle d'accès)"),
    h("p", { class: "muted small" }, "Crée deux comptes de test, A et B. Connecte-toi avec chacun et copie l'en-tête Cookie (ou Authorization) de chaque session depuis Burp ou les outils du navigateur. Liste ensuite des requêtes faites avec A qui touchent SES objets : commandes, factures, profil, routes d'API. ChocoScan les rejoue avec la session de B, puis sans session, et signale ce que B ou un visiteur ne devrait pas voir."),
    h("div", { class: "row left top wrap" }, acct("Compte A (propriétaire)", aH, aM), acct("Compte B (l'autre utilisateur)", bH, bM)),
    h("label", {}, "Requêtes du compte A : « GET url », « POST url corps » ou juste l'URL", reqs),
    h("div", { class: "row left wrap" },
      h("button", { onclick: () => save() }, "Enregistrer"),
      h("button", { class: "ghost small", onclick: suggest, title: "URLs collectées avec un identifiant (?id=, /orders/1234, UUID) et routes d'API du JavaScript" }, "+ URLs à identifiant"),
      tool ? h("button", { class: "small", onclick: run }, "Lancer la comparaison") : null),
    h("p", { class: "muted small" }, "Les sessions restent dans state.json sur ta machine et n'apparaissent ni dans les commandes ni dans les rapports. POST, PUT, PATCH et DELETE ne partent que si tu coches l'option au lancement : ils peuvent modifier des données, utilise uniquement tes comptes de test. La donnée propre à A (e-mail, pseudo) rend le verdict fiable : si elle apparaît dans la réponse de B, c'est une IDOR."));
}

// ── Mes rapports (suivi des soumissions) ──────────────────────────────────────
const SUB_STATUSES = ["brouillon", "envoyé", "trié", "doublon", "informatif", "non applicable", "résolu", "payé"];
const SUB_CLASS = { "payé": "win", "résolu": "win", "trié": "run", "doublon": "bad", "informatif": "muted", "non applicable": "muted" };

function submissionDialog(prefill = {}, existing = null) {
  const v = { platform: "", link: "", severity: "", status: "envoyé", bounty: 0, note: "", ...prefill, ...(existing || {}) };
  const title = h("input", { value: v.title || "" });
  const platform = h("select", {}, ["", "HackerOne", "YesWeHack", "Intigriti", "Bugcrowd", "Programme privé"].map((x) =>
    h("option", { value: x, selected: v.platform === x }, x || "—")));
  const link = h("input", { value: v.link, placeholder: "https://hackerone.com/reports/…" });
  const sev = h("select", {}, ["", "critical", "high", "medium", "low", "info"].map((x) => h("option", { value: x, selected: v.severity === x }, x || "—")));
  const status = h("select", {}, SUB_STATUSES.map((x) => h("option", { value: x, selected: v.status === x }, x)));
  const bounty = h("input", { type: "number", min: 0, step: 50, value: v.bounty || "", placeholder: "0", size: 8 });
  const note = h("textarea", { rows: 3, placeholder: "Réponse du triage, ce que tu retiens…" }); note.value = v.note || "";
  const submit = async () => {
    const body = { title: title.value, platform: platform.value, link: link.value.trim(), severity: sev.value,
      status: status.value, bounty: Number(bounty.value) || 0, note: note.value, finding: v.finding || "" };
    try {
      await api(existing ? `/api/workspaces/${S.ws}/submissions/${existing.id}` : `/api/workspaces/${S.ws}/submissions`,
        { method: existing ? "PATCH" : "POST", body });
      toast(existing ? "Rapport mis à jour" : "Rapport ajouté à « Mes rapports »"); $("#dlg-exploit").close(); await refreshState();
    } catch (e) { toast(e.message, true); }
  };
  $("#xpl-title").textContent = existing ? "Modifier le rapport" : "Suivre un rapport";
  $("#xpl-body").replaceChildren(
    h("label", {}, "Titre", title),
    h("div", { class: "row left wrap" }, h("label", {}, "Plateforme", platform), h("label", {}, "Sévérité", sev),
      h("label", {}, "Statut", status), h("label", {}, "Prime (€ ou $)", bounty)),
    h("label", {}, "Lien du rapport sur la plateforme", link),
    h("label", {}, "Notes", note),
    h("div", { class: "row left" }, h("button", { onclick: submit }, existing ? "Enregistrer" : "Ajouter")));
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
}

function submissionsPanel() {
  const box = h("div", { class: "panel", id: "bb-subs" }, h("h3", {}, "📌 Mes rapports"), h("p", { class: "muted" }, "Chargement…"));
  api("/api/submissions").then((all) => {
    const mine = all.items.filter((x) => x.workspace === S.ws);
    const s = all.stats;
    const patch = async (x, change) => {
      try { await api(`/api/workspaces/${S.ws}/submissions/${x.id}`, { method: "PATCH", body: { ...x, ...change } }); toast("Rapport mis à jour"); render(); }
      catch (e) { toast(e.message, true); }
    };
    const del = async (x) => {
      if (!confirm(`Retirer « ${x.title} » de tes rapports ?`)) return;
      try { await api(`/api/workspaces/${S.ws}/submissions/${x.id}`, { method: "DELETE" }); render(); } catch (e) { toast(e.message, true); }
    };
    box.replaceChildren(...[
      h("h3", {}, "📌 Mes rapports"),
      s.sent ? h("p", { class: "small" }, `Tous programmes : ${s.sent} envoyé(s) · ${s.pending} en attente · ${s.paid} payé(s) · `,
        h("span", { class: s.duplicate_rate >= 0.5 ? "bad-text" : "" }, `${s.duplicates} doublon(s) (${Math.round(s.duplicate_rate * 100)} % des rapports clos)`),
        s.total_bounty ? ` · ${s.total_bounty.toLocaleString("fr-FR")} € / $ reçus` : "",
        s.expected_bounty ? ` · ${s.expected_bounty.toLocaleString("fr-FR")} € / $ annoncés, pas encore payés` : "") : null,
      s.duplicate_rate >= 0.5 && s.sent >= 4 ? h("p", { class: "muted small" }, "Beaucoup de doublons : les bugs trouvés par les outils sont souvent déjà signalés. Mise sur les nouveaux assets, le contrôle d'accès et la logique métier.") : null,
      mine.length ? h("table", {}, h("tr", {}, ["Rapport", "Plateforme", "Sévérité", "Statut", "Prime", ""].map((x) => h("th", {}, x))),
        mine.map((x) => {
          const sel = h("select", { class: `sub-st ${SUB_CLASS[x.status] || ""}`, onchange: (e) => patch(x, { status: e.target.value }) },
            SUB_STATUSES.map((v) => h("option", { value: v, selected: x.status === v }, v)));
          const bounty = h("input", { type: "number", min: 0, step: 50, value: x.bounty || "", size: 7, placeholder: "0",
            onchange: (e) => patch(x, { bounty: Number(e.target.value) || 0 }) });
          return h("tr", {}, h("td", {}, x.link ? h("a", { href: x.link, target: "_blank", rel: "noreferrer" }, x.title) : x.title,
              x.note ? h("div", { class: "muted small" }, x.note.slice(0, 120)) : ""),
            h("td", {}, x.platform || ""), h("td", {}, x.severity ? h("span", { class: `badge sev sev-${x.severity}` }, x.severity) : ""),
            h("td", {}, sel), h("td", {}, bounty),
            h("td", {}, h("button", { class: "ghost small", onclick: () => submissionDialog({}, x) }, "✎"),
              h("button", { class: "ghost small", onclick: () => del(x), title: "Retirer" }, "🗑")));
        }))
        : h("p", { class: "muted small" }, "Aucun rapport suivi sur ce programme. Le bouton « 📌 Suivre ce rapport » du brouillon de rapport l'ajoute ici, ou ajoute-le à la main."),
      h("div", { class: "row left" }, h("button", { class: "ghost small", onclick: () => submissionDialog() }, "+ Ajouter un rapport"))].filter(Boolean));
  }).catch((e) => box.replaceChildren(h("h3", {}, "📌 Mes rapports"), h("p", { class: "error" }, e.message)));
  return box;
}

function bountyMap(d) {
  const live = S.state.findings.filter((f) => f.source === "httpx");
  const leads = S.state.findings.filter((f) => f.source === "urls" || f.source === "arjun");
  const vulns = S.state.findings.filter((f) => f.source === "nuclei" && f.severity !== "info");
  return h("div", { class: "panel" }, h("h3", {}, "Surface d'attaque"),
    live.length ? h("table", {}, h("tr", {}, ["Statut", "Site", "Titre, serveur, technos"].map((x) => h("th", {}, x))),
      live.slice(0, 60).map((f) => h("tr", {}, h("td", { class: f.status ? `st-${String(f.status)[0]}` : "" }, f.status ?? ""),
        h("td", {}, h("a", { href: f.url, target: "_blank", rel: "noreferrer" }, f.url)), h("td", { class: "detail" }, f.detail))))
      : h("p", { class: "muted" }, d.bounty.subdomains ? "Sous-domaines trouvés : lance httpx pour voir lesquels répondent."
        : "Aucun site pour l'instant. Lance la Recon bug bounty."),
    leads.length || vulns.length ? h("p", { class: "small" },
      vulns.length ? `${vulns.length} résultat(s) nuclei à vérifier à la main. ` : "",
      leads.length ? `${leads.length} piste(s) dans les URLs et paramètres. ` : "",
      h("a", { href: "#", onclick: (e) => { e.preventDefault(); goTab(vulns.length ? "exploits" : "recon"); } }, "Voir")) : null);
}
