// Tableau de bord : pilote automatique, avancement, carte, flags.
"use strict";

// ── Tableau de bord ───────────────────────────────────────────────────────────
const STATUS_CLASS = { "fait": "ok", "en cours": "run", "à faire": "todo", "rien à énumérer": "na", "pas de domaine": "na" };

function dashboardBlock() {
  const box = h("div", { class: "dash" }, h("p", { class: "muted" }, "Chargement…"));
  api(`/api/workspaces/${S.ws}/dashboard`)
    .then((d) => { if (box.isConnected) box.replaceChildren(...(aiOn() ? [aiPanel()] : []), ...renderDashboard(d)); })
    .catch((e) => box.replaceChildren(h("p", { class: "error" }, e.message)));
  return box;
}

let dashTimer;
function scheduleDash() {
  if (S.phase !== "dashboard") return;
  clearTimeout(dashTimer); dashTimer = setTimeout(() => render({ keep: true }), 400);
}

function goTab(id) { S.phase = id; render(); }

async function doAction(a) {
  if (a.kind === "playbook") {
    const pb = S.reg.playbooks.find((p) => p.id === a.target);
    if (pb) await startPlaybook(pb);
  } else if (a.kind === "tool") {
    const t = S.reg.tools.find((x) => x.id === a.target);
    if (t && t.installed) runDialog(t); else toast(`${t ? t.needs : a.target} n'est pas installé`, true);
  } else if (a.kind === "domain") {
    try { await setDomain(a.target); if (S.state.hosts_missing) await hostsDialog(); }
    catch (e) { toast(e.message, true); }
  } else if (a.kind === "hosts") {
    await hostsDialog();
  } else if (a.kind === "verify") {
    await verifyCve(null, true);
  } else if (a.kind === "cves") {
    await lookupCves(true);
  } else if (a.kind === "machines") {
    await machinesDialog();
  } else if (a.kind === "tab") goTab(a.target);
}

// ── Pilote automatique ────────────────────────────────────────────────────────
function autopilotBar(d) {
  const reel = S.state.mode !== "ctf";
  const bar = h("div", { class: "autopilot" },
    h("div", { class: "grow" }, h("strong", {}, "🚀 Pilote automatique"),
      h("div", { class: "muted small" }, reel
        ? "Disponible en mode CTF seulement : en mode réel ou bug bounty, tu choisis ce que tu lances."
        : `Recon complète, puis énumération${d.linux ? "" : " SMB/AD, Active Directory"} et réutilisation des identifiants selon ce qui est trouvé, puis tous les ports. Un rapport résume tout à la fin.`)),
    h("span", { class: "ap-reports" }),
    h("button", { onclick: startAutopilot, disabled: reel || d.busy,
      title: d.busy ? "Un playbook tourne déjà" : "" }, "Tout lancer"));
  api(`/api/workspaces/${S.ws}/rapports`).then((list) => {
    if (list.length) bar.querySelector(".ap-reports").replaceChildren(
      h("button", { class: "ghost small", onclick: () => showReport(list[0]), title: list[0] }, "📄 Dernier rapport"));
  }).catch(() => {});
  return bar;
}

async function startAutopilot() {
  if (!confirm(`Lancer le pilote automatique sur ${S.state.target}${S.state.domain ? " / " + S.state.domain : ""} ?\n\n` +
    "Il enchaîne la recon, l'énumération et l'Active Directory selon les ports trouvés, dans le scope de la cible. Tu peux l'arrêter à tout moment.")) return;
  try { const run = await api(`/api/workspaces/${S.ws}/autopilot`, { method: "POST" }); upsertRun(run); render(); toast("Pilote automatique lancé"); }
  catch (e) { toast(e.message, true); }
}

async function showReport(name) {
  try {
    const text = await api(`/api/workspaces/${S.ws}/rapports/${encodeURIComponent(name)}`);
    $("#xpl-title").textContent = `Rapport du pilote : ${name}`;
    $("#xpl-body").replaceChildren(
      h("div", { class: "row left" },
        h("button", { class: "small", onclick: () => download(`/api/workspaces/${S.ws}/rapports/${encodeURIComponent(name)}`, name) }, "Télécharger (.md)"),
        h("button", { class: "ghost small", onclick: () => copy(text) }, "Copier")),
      h("pre", { class: "xpl-code report-md" }, text));
    if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
  } catch (e) { toast(e.message, true); }
}

function renderDashboard(d) {
  const c = d.counts;
  const tile = (n, label, cls = "", onclick = null) =>
    h("div", { class: `tile ${cls}` + (onclick ? " link" : ""), onclick }, h("b", {}, n), h("span", {}, label));
  const b = d.bounty;
  const tiles = b ? h("div", { class: "tiles" },
    tile(b.subdomains, "sous-domaines", "", () => goTab("workspace")),
    tile(b.live, "sites vivants", "", () => goTab("recon")),
    tile(S.state.endpoint_count || 0, "URLs collectées", "", () => goTab("workspace")),
    tile(b.leads, "pistes", b.leads ? "hot" : "", () => goTab("recon")),
    tile(b.nuclei_high, "nuclei high/critical", b.nuclei_high ? "hot" : "", () => goTab("exploits")),
    tile(b.idor + b.verified, "IDOR et pistes confirmées", b.idor + b.verified ? "hot" : "", () => goTab("enum")),
    tile(b.takeover_high, "prises de contrôle probables", b.takeover_high ? "hot" : "", () => goTab("recon")),
    tile(b.js_secrets, `secrets JS${b.js_files ? ` (${b.js_files} fichiers .js)` : ""}`, b.js_secrets ? "hot" : "", () => goTab("enum")),
    tile(newsTotal(b), "nouveautés", newsTotal(b) && b.seen_ts ? "win" : "", () => document.getElementById("bb-news")?.scrollIntoView({ behavior: "smooth" }))) : h("div", { class: "tiles" },
    tile(c.hosts, c.hosts > 1 ? "hôtes" : "hôte"),
    tile(c.ports, "ports ouverts"),
    tile(c.urls, "URLs web", "", () => goTab("recon")),
    tile(c.cves, "CVE fiables", c.cves ? "hot" : "", () => goTab("exploits")),
    tile(c.confirmed, "confirmées", c.confirmed ? "win" : "", () => goTab("exploits")),
    tile(c.creds, c.creds_valid ? `identifiants (${c.creds_valid} valides)` : "identifiants", c.creds_valid ? "win" : "", () => goTab("creds")),
    tile(c.jobs, "jobs lancés"));

  const steps = h("div", { class: "phases" }, d.phases.map((p, i) =>
    h("div", { class: `phase-step ${STATUS_CLASS[p.status] || ""}`, onclick: () => goTab(p.id), title: p.tools.join(", ") },
      h("div", { class: "phase-num" }, p.status === "fait" ? "✓" : String(i + 1)),
      h("div", {}, h("strong", {}, p.label), h("div", { class: "small" }, p.status),
        p.tools.length ? h("div", { class: "muted small" }, p.tools.slice(0, 3).join(", ") + (p.tools.length > 3 ? "…" : "")) : null))));

  const actions = d.actions.length
    ? h("ul", { class: "actions" }, d.actions.map((a) => h("li", {},
        h("div", { class: "grow" }, h("strong", {}, a.label), h("div", { class: "muted small" }, a.why)),
        h("button", { class: "small", onclick: () => doAction(a), disabled: a.kind === "playbook" && d.busy }, "Go"))))
    : h("p", { class: "muted" }, "Rien d'évident à faire : regarde les résultats et tes notes.");

  const cats = Object.fromEntries(d.categories.map((x) => [x.id, x.label]));
  const hosts = d.hosts.length ? d.hosts.map((host) => {
    const groups = {};
    for (const p of host.ports) (groups[p.category] ||= []).push(p);
    return h("div", { class: "host" },
      h("div", { class: "host-head" }, h("strong", {}, host.host),
        host.host === d.target && d.domain ? h("span", { class: "muted" }, ` · ${d.domain}`) : null,
        h("span", { class: "muted small" }, ` · ${host.ports.length} port(s)`)),
      h("div", { class: "cat-grid" }, d.categories.filter((x) => groups[x.id]).map((cat) =>
        h("div", { class: `cat cat-${cat.id}` }, h("div", { class: "cat-title" }, cats[cat.id]),
          groups[cat.id].map((p) => h("div", { class: "port" + (p.cves.some((x) => x.confidence === "confirmé") ? " pwned" : p.cves.length ? " vuln" : "") },
            h("div", { class: "port-head" }, h("b", {}, `${p.port}`), h("span", { class: "muted small" }, `/${p.protocol} ${p.name}`)),
            p.product ? h("div", { class: "small" }, `${p.product} ${p.version}`.trim()) : null,
            p.urls.length ? h("a", { href: p.urls[0], target: "_blank", rel: "noreferrer", class: "small" }, p.urls[0]) : null,
            p.cves.length || p.cves_verify ? h("div", { class: "port-cves" }, p.cves.map((x) =>
              h("a", { href: x.url, target: "_blank", rel: "noreferrer", class: `conf ${CONF_CLASS[x.confidence]}`,
                title: x.kev ? "Exploitée dans la nature (CISA KEV)" : "" }, x.cve + (x.kev ? " 🔥" : ""))),
              p.cves_verify ? h("span", { class: "muted small" }, `+${p.cves_verify} à vérifier`) : null) : null,
            guideButton(p, host.host)))))));
  }) : [h("p", { class: "muted" }, "Aucun service découvert. Lance la Recon complète pour remplir la carte.")];

  const hasEntry = !b && (S.state.findings || []).some((f) => f.source === "cve" || f.source === "searchsploit");
  const footIn = !b && (hasEntry || (S.state.journal || []).some((e) => ["foothold", "privesc", "flag"].includes(e.kind) || (S.jobs || []).some((j) => j.connected)));
  return [b ? bountyBar(d) : autopilotBar(d), tiles,
    !b ? flagsPanel() : null,
    h("div", { class: "dash-row" },
      h("div", { class: "panel grow" }, h("h3", {}, "Avancement"), steps),
      h("div", { class: "panel next" }, h("h3", {}, "Prochaines actions"), actions)),
    carnetBlock(),
    questsOn() && (footIn || (S.state.services || []).length || (S.state.findings || []).length) ? questsBlock() : null,
    b ? newsPanel(d) : null,
    b && !d.hosts.length ? bountyMap(d) : h("div", { class: "panel" }, h("h3", {}, "Carte de la cible"), ...hosts),
    b && d.hosts.length ? bountyMap(d) : null,
    b ? capturesPanel(d) : null,
    b ? submissionsPanel() : null].filter(Boolean);
}

function flagsPanel() {
  const flags = (S.state.journal || []).filter((e) => e.kind === "flag");
  const addFlag = async () => {
    const next = ["user.txt", "root.txt"].find((n) => !flags.some((f) => f.text === n)) || `Flag ${flags.length + 1}`;
    const label = prompt("Nom du flag (ex : user.txt ou root.txt)", next);
    if (!label) return;
    const val = prompt("Valeur du flag", "");
    if (val === null) return;
    try {
      await api(`/api/workspaces/${S.ws}/journal`, {
        method: "POST",
        body: { kind: "flag", text: label.trim(), detail: val.trim(), phase: /root|admin|system|proof/i.test(label) ? "post" : "access" },
      });
      toast("Flag enregistré dans le journal");
      await refreshState();
    } catch (e) { toast(e.message, true); }
  };
  return h("div", { class: "panel" },
    h("div", { class: "row" },
      h("h3", { class: "grow" }, `🏁 Flags (${flags.length})`),
      h("button", { class: "ghost small", onclick: addFlag }, "+ Enregistrer un flag")),
    flags.length
      ? h("div", { class: "row left" }, flags.map((f) => h("span", { class: "badge", title: f.detail || f.text },
          `${f.text}${f.detail ? " · " + f.detail.slice(0, 18) + (f.detail.length > 18 ? "…" : "") : ""}`,
          f.detail ? h("button", { class: "ghost small", onclick: () => copy(f.detail), title: "Copier le flag" }, "⧉") : null)))
      : h("p", { class: "muted small" }, "Aucun flag enregistré. Les flags lus dans un shell (user.txt, root.txt, HTB{…}, DANTE{…}) se notent tout seuls."));
}
