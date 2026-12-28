// Outils : cartes, installation, wordlists, ajout d'un outil.
"use strict";

function toolCard(t) {
  const badges = [
    t.custom ? h("span", { class: "badge mine" }, "perso") : null,
    t.root ? h("span", { class: "badge warn" }, "root") : null,
    t.noisy ? h("span", { class: "badge noisy", title: "Bruyant : confirmation en mode réel et bug bounty" }, "bruyant") : null,
    ...(t.hardware || []).map((hw) => h("span", { class: `badge hw hw-${hw.id}`, title: HW_HELP[hw.id] || "" }, hw.label)),
    t.access ? h("span", { class: `badge access access-${t.access.id}`, title: ACCESS_HELP[t.access.id] || "" }, t.access.label) : null,
    t.installed || (t.install_methods || []).length ? null : h("span", { class: "badge" }, `${t.needs} absent`),
    t.via_wsl ? h("span", { class: "badge", title: "Pas de version Windows : ChocoScan le lance dans Kali (WSL2)" }, "via Kali") : null].filter(Boolean);
  return h("div", { class: "card tool" + (t.installed ? "" : " missing") },
    h("div", { class: "card-head" }, h("strong", {}, t.name),
      t.custom ? null : h("button", { class: "ghost small", title: "À quoi sert cet outil, quand l'utiliser et quoi lire", "aria-label": `Guide : ${t.name}`, onclick: () => guideDialog(t) }, "?"),
      t.custom ? h("button", { class: "ghost small", title: "Modifier", onclick: () => toolDialog(t) }, "✎") : null,
      t.custom ? h("button", { class: "ghost small", title: "Supprimer", onclick: () => deleteTool(t) }, "✕") : null,
      t.installed || !(t.install_methods || []).length
        ? h("button", { class: "small", onclick: () => runDialog(t), disabled: !t.installed }, "Lancer")
        : h("button", { class: "small install", title: `Installer ${t.needs}`,
          onclick: () => installDialog(missingTools().filter((x) => x.needs === t.needs)) }, "Installer")),
    badges.length ? h("div", { class: "badges" }, badges) : null,
    h("p", { class: "muted small clamp", title: fillIp(t.help) }, fillIp(t.help)));    // en entier au survol et dans la fenêtre de lancement
}

/** Outils de la phase absents de la machine : repliés, sauf si aucun outil n'est installé. */
function absentTools(tools) {
  const absent = tools.filter((t) => !t.installed);
  if (!absent.length) return null;
  const names = [...new Set(absent.map((t) => t.needs))];
  const all = missingTools();
  return fold(`absents-${S.phase}`, [h("strong", {}, `${absent.length} outil(s) absent(s) de ta machine`),
    h("span", { class: "muted small" }, names.slice(0, 6).join(", ") + (names.length > 6 ? "…" : ""))],
  () => [all.length ? h("button", { class: "small", onclick: () => installDialog(all) }, "Installer ce qui manque") : null,
    h("div", { class: "grid" }, absent.map(toolCard))], { open: absent.length === tools.length, cls: "absent" });
}

async function reloadTools() { S.reg = await api("/api/tools"); render({ keep: true }); }

// ── Installer les outils absents ──────────────────────────────────────────────
const missingTools = () => S.reg.tools.filter((t) => !t.installed && (t.install_methods || []).length);

const INST = { ids: new Set() };          // outils affichés dans la fenêtre d'installation

function installDialog(tools, keep = false) {
  INST.ids = new Set(tools.map((t) => t.id));
  const dlg = $("#dlg-install");
  // Un binaire peut servir à plusieurs outils (nmap -> 4 boutons) : on regroupe
  const bins = new Map();
  for (const t of tools) {
    if (!bins.has(t.needs)) bins.set(t.needs, { needs: t.needs, tool: t, users: [] });
    bins.get(t.needs).users.push(t.name);
  }
  const all = [...bins.values()];
  const win = S.reg.platform?.os === "windows", wsl = S.reg.platform?.wsl || {};
  const batch = S.reg.apt_batch;            // calculé par le serveur : sans les paquets que apt ne connaît pas ici
  const needsApt = all.some((b) => b.tool.install_methods.some((m) => m.kind === "apt"));
  const aptBlock = (title, b, what) => h("div", { class: "panel inst-apt" }, h("strong", {}, title),
    h("div", { class: "n-body" }, h("code", {}, b.command),
      h("button", { class: "ghost small", onclick: () => copy(b.command) }, "Copier"),
      b.run ? h("button", { class: "small", onclick: () => runAptInstall(what) }, "Installer") : null),
    (b.skipped || []).length ? h("p", { class: "muted small" }, `Laissés de côté, car absents des dépôts de ta distribution : ${b.skipped.join(", ")}. Une autre méthode est proposée plus bas quand elle existe.`) : null);
  const prereq = Object.entries(S.reg.prereq || {}).filter(([kind, p]) => all.some((b) => b.tool.install_methods.some((m) => m.missing === kind))
    && !(all.length > 1 && batch && p.packages.every((x) => batch.packages.includes(x))));       // déjà dans la commande groupée
  if (!keep) { $("#inst-log").hidden = true; $("#inst-log").textContent = ""; $("#inst-status").textContent = ""; }

  const methodRow = (b, m) => h("div", { class: "method" + (m.available ? "" : " off") },
    h("div", { class: "grow" }, h("strong", {}, m.label),
      m.sudo && m.available ? h("span", { class: "muted small" }, win ? "  · ou à coller dans PowerShell" : m.run ? "  · ton système demandera l'autorisation" : "  · à coller dans ton terminal (sudo)") : null,
      m.reason ? h("span", { class: "muted small" }, `  · ${m.reason}`) : null,
      m.command && (m.available || m.kind !== "apt") ? h("pre", { class: "preview" }, m.command) : null),
    m.kind === "web" ? h("a", { href: m.package, target: "_blank", rel: "noreferrer" }, "Ouvrir ↗") : null,
    m.sudo && m.available ? h("button", { class: "ghost small", onclick: () => copy(m.command) }, "Copier") : null,
    m.run || (!m.sudo && m.kind !== "web") ? h("button", { class: "small", disabled: !m.run, onclick: () => runToolInstall(b.tool, m) }, "Installer") : null);

  const blocks = all.map((b) => h("div", { class: "inst-bin" },
    h("div", { class: "card-head" }, h("strong", {}, b.needs), h("span", { class: "muted small" }, `pour ${b.users.join(", ")}`)),
    // Liste complète : la ligne apt seulement si c'est le seul moyen (le reste est dans « Tout en une commande »)
    ...b.tool.install_methods.filter((m) => all.length === 1 || !m.sudo || (m.available && !b.tool.install_methods.some((x) => !x.sudo && x.run)))
      .map((m) => methodRow(b, m)),
    b.tool.install_methods.some((m) => m.available || (S.reg.prereq || {})[m.missing]) ? null : h("p", { class: "muted small" }, "Rien d'installable directement sur cette distribution : installe-le à la main, puis « J'ai installé, revérifier ».")));

  $("#inst-body").replaceChildren(...[
    h("h3", {}, all.length === 1 ? `Installer ${all[0].needs}` : `Installer les ${all.length} outils absents`),
    win ? h("p", { class: "muted small" }, "winget, pipx, go et les releases GitHub s'installent ici sous Windows. ",
      "Les outils sans version Windows s'installent dans Kali (WSL2) : ChocoScan les y lance ensuite tout seul.")
      : h("p", { class: "muted small" }, "pipx, go, gem et les dépôts GitHub s'installent ici, sans sudo, dans ton dossier personnel. ",
      "Un paquet apt demande les droits admin : ton système ouvre sa propre fenêtre de mot de passe, ou tu copies la commande dans ton terminal. ChocoScan ne lance jamais sudo."),
    win && !wsl.installed && needsApt ? h("div", { class: "panel inst-apt" },
      h("strong", {}, "D'abord, installer Kali dans WSL2 (une seule fois)"),
      h("p", { class: "muted small" }, "Dans PowerShell en administrateur, puis redémarre Windows et ouvre Kali une fois pour créer ton utilisateur :"),
      h("div", { class: "n-body" }, h("code", {}, wsl.install_cmd), h("button", { class: "ghost small", onclick: () => copy(wsl.install_cmd) }, "Copier"))) : null,
    all.length > 1 && batch ? aptBlock(`Tout en une commande (${win ? "Kali dans WSL2, PowerShell" : S.reg.apt ? "Kali / Debian" : "nom des paquets Debian"})`, batch, "all") : null,
    ...prereq.map(([kind, b]) => aptBlock(`D'abord ${kind}, qui installe les autres`, b, kind)),
    ...(all.length > 1 ? [h("p", { class: "muted small" }, "Ou un par un, sans sudo quand c'est possible :")] : []),
    ...blocks,
    h("div", { class: "row left" }, h("button", { class: "ghost", onclick: recheckTools }, "J'ai installé, revérifier")),
  ].filter(Boolean));
  if (!dlg.open) dlg.showModal();
}

async function recheckTools() {
  const before = new Set(S.reg.tools.filter((t) => t.installed).map((t) => t.id));
  S.reg = await api("/api/tools?fresh=1"); render({ keep: true });
  const now = S.reg.tools.filter((t) => t.installed && !before.has(t.id)).map((t) => t.needs);
  const left = missingTools();
  $("#inst-status").textContent = now.length ? `✓ Installé : ${[...new Set(now)].join(", ")}` : "Rien de nouveau : vérifie que le binaire est dans ton PATH.";
  if (!left.length) { toast("Tous les outils sont installés"); return $("#dlg-install").close(); }
  // pipx vient d'arriver : les boutons qui l'attendaient doivent s'activer, sans perdre la sortie affichée
  const mine = left.filter((t) => INST.ids.has(t.id));
  if (mine.length && $("#dlg-install").open && $("#inst-body .inst-bin")) installDialog(mine, true);
}

// ── Wordlists : choix dans la fenêtre de lancement, téléchargement ────────────
const WL = { data: null };
const WL_VARS = { wordlist_dirs: "dirs", wordlist_vhosts: "vhosts", wordlist_users: "users", wordlist_passwords: "passwords" };
const fmtSize = (n) => n >= 1e6 ? `${(n / 1e6).toFixed(1).replace(".", ",")} Mo` : n >= 1000 ? `${Math.round(n / 1000)} Ko` : `${n} o`;

async function loadWordlists() {
  try { WL.data = await api("/api/wordlists"); } catch { WL.data = null; }
  return WL.data;
}

// Wordlists par défaut absentes, utilisées par les outils installés de la phase
function phaseMissingWordlists(phase) {
  if (!WL.data || !S.state) return [];
  const out = new Map();
  for (const t of S.reg.tools.filter((x) => x.phase === phase && x.installed && !x.via_wsl)) {
    for (const v of t.variables.filter((x) => WL_VARS[x])) {
      if (v === "wordlist_users" && S.state.user_count && t.id !== "kerbrute-users") continue;   // users.txt de la cible
      const d = WL.data.variables[v];
      if (!d || d.present || !d.id) continue;
      const it = WL.data.items.find((x) => x.id === d.id);
      if (!out.has(d.id)) out.set(d.id, { id: d.id, label: it ? it.label : d.id, tools: [] });
      out.get(d.id).tools.push(t.name);
    }
  }
  return [...out.values()];
}

// Champ wordlist : le chemin, une liste des wordlists connues et un bouton ⬇ si elle manque
function wordlistField(v, input, onChange) {
  const kind = WL_VARS[v];
  const items = WL.data ? WL.data.items.filter((x) => x.kind === kind) : [];
  const hint = h("div", { class: "wl-hint muted small" });
  const log = h("pre", { class: "install-log", hidden: true });
  const pick = h("select", { class: "wl-pick", title: "Choisir une wordlist connue" });
  const find = (val) => items.find((x) => x.path === val) || items.find((x) => val && val.replace(/\\/g, "/").split("/").pop() === x.file);
  const draw = () => {
    const cur = find(input.value);
    const own = v === "wordlist_users" && S.state.user_count ? [h("option", { value: S.state.users_file, selected: input.value === S.state.users_file },
      `users.txt de la cible (${S.state.user_count})`)]
      : v === "wordlist_passwords" && S.state.osint_password_count ? [h("option", { value: S.state.osint_passwords_file, selected: input.value === S.state.osint_passwords_file },
      `Mots de passe sur mesure (${S.state.osint_password_count})`)] : [];
    const ownValue = v === "wordlist_users" ? S.state.users_file : S.state.osint_passwords_file;
    const present = items.filter((x) => x.present), absent = items.filter((x) => !x.present);
    pick.replaceChildren(h("option", { value: "" }, cur || own.length && input.value === ownValue ? "Changer de liste…" : "Autre fichier (chemin à la main)"),
      ...own,
      present.length ? h("optgroup", { label: "Sur ta machine" }, present.map((x) => h("option", { value: x.path, selected: cur && cur.id === x.id && cur.present },
        `${x.label} · ${x.desc}`))) : "",
      absent.length ? h("optgroup", { label: "À télécharger (sans sudo)" }, absent.map((x) => h("option", { value: `dl:${x.id}`, selected: cur && cur.id === x.id && !cur.present },
        `⬇ ${x.label} · ${fmtSize(x.size)} · ${x.desc}`))) : "");
    if (cur && !cur.present) {
      hint.className = "wl-hint warn-text small";
      hint.replaceChildren(`${cur.label} n'est pas sur ta machine. `,
        h("button", { type: "button", class: "small", onclick: () => fetchOne(cur) }, cur.gz ? "Décompresser (déjà là en .gz)" : `⬇ Télécharger (${fmtSize(cur.size)})`));
    } else if (cur) {
      hint.className = "wl-hint muted small"; hint.textContent = `✓ ${cur.desc}`;
    } else hint.replaceChildren();
  };
  const fetchOne = async (it) => {
    try {
      const job = await api("/api/wordlists/download", { method: "POST", body: { ids: [it.id] } });
      hint.textContent = `Téléchargement de ${it.label}…`;
      field.classList.add("wl-busy"); onChange();      // « Lancer » grisé tant que la liste n'est pas là
      await trackInstall(job, log, async (j) => {
        field.classList.remove("wl-busy");
        await loadWordlists();
        const fresh = WL.data && WL.data.items.find((x) => x.id === it.id);
        if (j.status === "done" && fresh && fresh.present) {
          items.splice(0, items.length, ...WL.data.items.filter((x) => x.kind === kind));
          input.value = fresh.path; log.hidden = true; toast(`${it.label} téléchargée`);
          S.reg = await api("/api/tools"); render({ keep: true }); onChange();
          draw();
        } else {
          draw();       // avant le message d'échec : sinon draw() l'efface aussitôt
          hint.className = "wl-hint warn-text small";
          hint.replaceChildren(`Échec du téléchargement : regarde la sortie ci-dessous (${exitText(j)}). `,
            h("button", { type: "button", class: "small", onclick: () => fetchOne(it) }, "Réessayer"));
          onChange();
        }
      });
    } catch (e) { toast(e.message, true); }
  };
  pick.onchange = () => {
    const val = pick.value;
    if (val.startsWith("dl:")) { const it = items.find((x) => x.id === val.slice(3)); const dir = WL.data.dir; input.value = dir + (dir.includes("\\") ? "\\" : "/") + it.file; draw(); onChange(); fetchOne(it); return; }
    if (val) input.value = val;
    else { input.focus(); input.select(); }
    draw(); onChange();
  };
  input.addEventListener("input", draw);
  draw();
  const all = h("button", { type: "button", class: "ghost small", title: "Toutes les wordlists : où elles sont, télécharger les autres",
    onclick: async () => { await wordlistDialog(); $("#dlg-install").addEventListener("close", async () => { await loadWordlists();
      items.splice(0, items.length, ...(WL.data ? WL.data.items.filter((x) => x.kind === kind) : [])); draw(); onChange(); }, { once: true }); } }, "📚");
  const field = h("div", { class: "wl-field" }, h("div", { class: "row left" }, input, pick, all), hint, log);
  return field;
}

async function wordlistDialog(focus = []) {
  const dlg = $("#dlg-install");
  if (!await loadWordlists()) { toast("Impossible de lire les wordlists", true); return; }
  const d = WL.data;
  $("#inst-log").hidden = true; $("#inst-log").textContent = ""; $("#inst-status").textContent = "";
  const want = new Set(focus);
  const missingDefaults = Object.values(d.variables).filter((x) => x.id && !x.present).map((x) => x.id);
  const start = async (ids) => {
    try {
      const job = await api("/api/wordlists/download", { method: "POST", body: { ids } });
      $("#inst-status").textContent = "Téléchargement…";
      await trackInstall(job, $("#inst-log"), async (j) => {
        S.reg = await api("/api/tools");
        const log = $("#inst-log"), output = log.textContent;
        await wordlistDialog();            // redessine la fenêtre, et vide la sortie
        if (j.status !== "done") { log.hidden = false; log.textContent = output; }
        $("#inst-status").textContent = j.status === "done" ? "✓ Téléchargé" : `Échec (${exitText(j)}) : regarde la sortie`;
        render({ keep: true });
      });
    } catch (e) { toast(e.message, true); }
  };
  const row = (it) => h("div", { class: "method" + (want.has(it.id) ? " focus" : "") },
    h("div", { class: "grow" }, h("strong", {}, it.label), h("span", { class: "muted small" }, `  · ${fmtSize(it.size)}`),
      h("div", { class: "muted small" }, it.desc),
      it.present ? h("code", { class: "small" }, it.path) : null),
    it.present ? h("span", { class: "badge ok" }, "✓ sur ta machine")
      : h("button", { class: "small", onclick: () => start([it.id]) }, it.gz ? "Décompresser" : "⬇ Télécharger"));
  $("#inst-body").replaceChildren(...[
    h("h3", {}, "📚 Wordlists"),
    h("p", { class: "muted small" }, "Les listes de SecLists, rockyou et jsmith se téléchargent dans ",
      h("code", {}, d.dir), ", sans sudo. Une liste téléchargée remplace toute seule celle par défaut quand elle manque. ",
      "Choisis la liste de chaque lancement dans le champ Wordlist de la fenêtre « Lancer »."),
    missingDefaults.length ? h("div", { class: "panel inst-apt" },
      h("strong", {}, `${missingDefaults.length} liste(s) par défaut absente(s)`),
      h("div", { class: "row left" }, h("button", { onclick: () => start(missingDefaults) }, "⬇ Télécharger les listes par défaut"),
        h("span", { class: "muted small" }, missingDefaults.map((id) => d.items.find((x) => x.id === id)?.label || id).join(", ")))) : null,
    ...Object.entries(d.kinds).map(([kind, label]) => h("div", { class: "inst-bin" },
      h("div", { class: "card-head" }, h("strong", {}, label)),
      ...d.items.filter((x) => x.kind === kind).map(row))),
    h("p", { class: "muted small" }, "En terminal : ", h("code", {}, "chocoscan wordlists"), " et ", h("code", {}, "chocoscan wordlists --download defaut"), "."),
  ].filter(Boolean));
  if (!dlg.open) dlg.showModal();
}

// ── Suivi des installations (outils, wordlists) ───────────────────────────────
const INSTALLS = new Map();          // job -> { log, done } : plusieurs peuvent tourner à la fois

async function trackInstall(job, log, done) {
  log.hidden = false; log.textContent = `$ ${job.command}\n`;
  INSTALLS.set(job.id, { log, done });
  await syncInstalls(job.id);        // une installation très courte peut être finie avant la réponse
}

// La fin d'une installation a pu passer sans être vue (connexion coupée) : on la demande au serveur
async function syncInstalls(only) {
  for (const [id, it] of INSTALLS) {
    if (only && id !== only) continue;
    try {
      const r = await api(`/api/install/jobs/${id}`);
      if (r.job.status === "running" || !INSTALLS.has(id)) continue;
      it.log.textContent = r.log;
      await finishInstall(r.job);
    } catch { /* serveur injoignable : la prochaine reconnexion réessaie */ }
  }
}

async function finishInstall(job) {
  const it = INSTALLS.get(job.id);
  if (!it) return;
  INSTALLS.delete(job.id);
  try { await it.done(job); } catch (e) { toast(e.message, true); }
}
// ── Fin du suivi ──────────────────────────────────────────────────────────────

async function runToolInstall(tool, m) {
  try {
    const job = await api(`/api/tools/${tool.id}/install`, { method: "POST", body: { kind: m.kind } });
    $("#inst-status").textContent = `Installation de ${tool.needs}…`;
    await trackInstall(job, $("#inst-log"), async (j) => {
      await recheckTools();
      $("#inst-status").textContent = j.status === "done"
        ? (S.reg.tools.find((t) => t.id === tool.id)?.installed ? `✓ ${tool.needs} est installé` : `Terminé, mais ${tool.needs} reste introuvable dans le PATH`)
        : m.kind === "apt" ? `Échec (${exitText(j)}). ${APT_HELP}` : `Échec (${exitText(j)}) : regarde la sortie ci-dessus`;
    });
  } catch (e) { toast(e.message, true); }
}

async function runAptInstall(what) {
  try {
    const job = await api("/api/install/apt", { method: "POST", body: { what } });
    $("#inst-status").textContent = "Installation des paquets… (autorise-la dans la fenêtre de ton système si elle s'ouvre)";
    await trackInstall(job, $("#inst-log"), async (j) => {
      await recheckTools();
      if (j.status !== "done") $("#inst-status").textContent = `Échec (${exitText(j)}). ${APT_HELP}`;
      else if (what !== "all" && !S.reg.prereq[what]) $("#inst-status").textContent = `✓ ${what} est installé : tu peux lancer les installations qui en ont besoin`;
    });
  } catch (e) { toast(e.message, true); }
}
const APT_HELP = "Si aucune fenêtre d'autorisation ne s'est ouverte, copie la commande dans ton terminal.";

async function deleteTool(t) {
  if (!confirm(`Supprimer l'outil perso « ${t.name} » ?`)) return;
  try { await api(`/api/tools/${t.id}`, { method: "DELETE" }); toast("Outil supprimé"); await reloadTools(); }
  catch (e) { toast(e.message, true); }
}

// ── Ajout d'outils : créer, importer, installer depuis GitHub ─────────────────
const T = { plan: null, keep: { options: [], modes: {} } };

function showPane(id) {
  document.querySelectorAll("#tool-tabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.pane === id));
  // getAttribute : un champ name="id" masquerait form.id
  document.querySelectorAll("#dlg-tool .pane").forEach((p) => (p.hidden = p.getAttribute("id") !== id));
}

function toolDialog(prefill = {}, pane = "pane-create") {
  const f = $("#pane-create");
  f.reset();
  T.keep = { options: prefill.options || [], modes: prefill.modes || {} };
  f.elements.noisy.checked = !!prefill.noisy;
  $("#tool-phase").replaceChildren(...Object.entries(S.reg.phases).map(([id, l]) => h("option", { value: id }, l)));
  for (const k of ["name", "id", "phase", "needs", "cmd", "help"]) if (prefill[k] != null) f.elements[k].value = prefill[k];
  f.elements.highlight.value = (prefill.highlight || []).join("\n");
  $("#tool-error").textContent = ""; $("#import-error").textContent = "";
  showPane(pane);
  if (!$("#dlg-tool").open) $("#dlg-tool").showModal();
  updateVars();
}

function updateVars() {
  const cmd = $("#pane-create").elements.cmd.value;
  const vars = [...new Set([...cmd.matchAll(/\{(\w+)\}/g)].map((m) => m[1]))];
  $("#tool-vars").textContent = vars.length ? `Détectées : ${vars.join(", ")}` : "";
}

async function submitTool(e) {
  e.preventDefault();
  const body = Object.fromEntries(new FormData($("#pane-create")).entries());
  body.highlight = body.highlight.split("\n").map((x) => x.trim()).filter(Boolean);
  body.noisy = body.noisy === "on";
  if (T.keep.options.length) body.options = T.keep.options;
  if (Object.keys(T.keep.modes).length) body.modes = T.keep.modes;
  try {
    const t = await api("/api/tools", { method: "POST", body });
    $("#dlg-tool").close(); S.phase = t.phase; await reloadTools();
    toast(`« ${t.name} » ajouté${t.installed ? "" : " (binaire introuvable pour l'instant)"}`);
  } catch (err) { $("#tool-error").textContent = err.message; }
}

async function submitImport(e) {
  e.preventDefault();
  const f = new FormData($("#pane-import"));
  try {
    const tools = await api("/api/tools/import", { method: "POST", body: { url: f.get("url"), text: f.get("text") } });
    $("#dlg-tool").close(); await reloadTools();
    toast(`${tools.length} outil(s) importé(s) : ${tools.map((t) => t.name).join(", ")}`);
  } catch (err) { $("#import-error").textContent = err.message; }
}

async function analyzeRepo(e) {
  e.preventDefault();
  const url = new FormData($("#gh-form")).get("url").trim();
  const box = $("#gh-plan");
  $("#gh-log").hidden = true; $("#gh-after").replaceChildren();
  box.replaceChildren(h("p", { class: "muted" }, "Analyse du dépôt…"));
  try {
    const p = await api("/api/install/plan", { method: "POST", body: { url } });
    T.plan = p;
    const first = p.methods.findIndex((m) => m.available);
    const methods = p.methods.map((m, i) => h("label", { class: "method" + (m.available ? "" : " off") },
      h("input", { type: "radio", name: "method", value: m.kind, checked: i === first, disabled: !m.available }),
      h("div", { class: "grow" }, h("strong", {}, m.label), m.available ? null : h("span", { class: "muted small" }, `  (${m.argv[0]} non installé)`),
        h("pre", { class: "preview" }, m.command))));
    box.replaceChildren(...[
      h("div", { class: "repo" }, h("strong", {}, p.repo), `  ★ ${p.stars}`,
        p.archived ? h("span", { class: "badge warn" }, " archivé") : null,
        h("div", { class: "muted small" }, p.description),
        h("div", { class: "muted small" }, `Dernière mise à jour : ${(p.updated || "").slice(0, 10)}`)),
      p.definition ? h("p", { class: "hint" }, "Ce dépôt fournit sa propre définition ChocoScan. ",
        h("button", { class: "small", onclick: () => importProvided(p.definition) }, "L'importer")) : null,
      ...methods,
      h("div", { class: "row" }, h("button", { onclick: runInstall, disabled: first < 0 }, "Installer")),
    ].filter(Boolean));     // un null passé à replaceChildren s'afficherait « null »
  } catch (err) { box.replaceChildren(h("p", { class: "error" }, err.message)); }
}

async function importProvided(text) {
  try {
    const tools = await api("/api/tools/import", { method: "POST", body: { text } });
    await reloadTools(); toast(`${tools.length} outil(s) importé(s)`);
  } catch (err) { toast(err.message, true); }
}

async function runInstall() {
  const kind = ($("#gh-plan input[name=method]:checked") || {}).value;
  if (!kind) return;
  const m = T.plan.methods.find((x) => x.kind === kind);
  if (!confirm(`Lancer cette commande sur ta machine ?\n\n${m.command}`)) return;
  try {
    const job = await api("/api/install/run", { method: "POST", body: { url: T.plan.url, kind } });
    $("#gh-after").replaceChildren(h("button", { class: "danger small", onclick: () =>
      api(`/api/workspaces/_install/jobs/${job.id}`, { method: "DELETE" }).catch((e) => toast(e.message, true)) }, "Arrêter"));
    await trackInstall(job, $("#gh-log"), installFinished);
  } catch (err) { toast(err.message, true); }
}

const exitText = (job) => (job.returncode == null ? "interrompu" : `code ${job.returncode}`);

function installFinished(job) {
  const ok = job.status === "done";
  const m = T.plan.methods.find((x) => job.command === x.command) || {};
  $("#gh-after").replaceChildren(...[
    h("p", { class: ok ? "" : "error" }, ok ? "Installation terminée." : `Échec (${exitText(job)}). Regarde la sortie ci-dessus.`),
    ok && m.kind !== "clone" ? h("button", { onclick: () => toolDialog({
      name: T.plan.repo.split("/")[1], id: T.plan.suggested_id, needs: m.binary || T.plan.suggested_id,
      phase: S.phase in S.reg.phases ? S.phase : "recon", cmd: `${m.binary || T.plan.suggested_id} `,
      help: T.plan.description.slice(0, 140) }) }, "Créer le bouton pour cet outil") : null,
    ok && m.kind === "clone" ? h("p", { class: "muted small" }, "Dépôt cloné. Crée un outil dont la commande pointe vers le script voulu (chemin complet).") : null,
  ].filter(Boolean));
  reloadTools();
}
