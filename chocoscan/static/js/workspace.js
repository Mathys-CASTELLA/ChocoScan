// État partagé (S) et cible ouverte : chargement, mode, jobs, nouvelle cible.
"use strict";

// ── État ──────────────────────────────────────────────────────────────────────
const S = { reg: null, ws: null, state: null, jobs: [], phase: "dashboard", job: null, lhost: "", runs: [], docs: [] };
const SPECIAL = new Set(["dashboard", "creds", "notes", "journal", "workspace"]);

// ── Workspaces ────────────────────────────────────────────────────────────────
async function loadWorkspaces(select) {
  const list = await api("/api/workspaces");
  const sel = $("#ws-select");
  sel.replaceChildren(...list.map((n) => h("option", { value: n }, n)));
  if (!list.length) { $("#app").hidden = true; $("#empty").hidden = false; return; }
  $("#empty").hidden = true; $("#app").hidden = false;
  const name = select || localStorage.getItem("chocows") || list[0];
  sel.value = list.includes(name) ? name : list[0];
  await openWorkspace(sel.value);
}

async function openWorkspace(name) {
  S.ws = name; localStorage.setItem("chocows", name); S.osintDefaults = null;   // valeurs OSINT de la cible précédente
  S.job = null; consoleReset(); $("#console").textContent = ""; $("#flt-count").textContent = ""; $("#console-title").textContent = "Sélectionne un job";
  $("#stdin-form").hidden = true; $("#shell-tools").hidden = true; $("#console-stop").hidden = true;
  if ($("#pty-direct")) $("#pty-direct").checked = false;
  $("#console").classList.remove("pty-direct");
  if ($("#flag-banner")) { $("#flag-banner").hidden = true; $("#flag-banner").replaceChildren(); }
  R.source = ""; R.status.clear(); R.q = "";
  PV.map = null; J.preview = null; J.edit = null;
  for (const url of capCache.values()) URL.revokeObjectURL(url);
  capCache.clear();
  SH.list = []; SH.active = ""; SH.alive = 0; $("#shells").hidden = true;
  // Rien de l'ancienne cible ne reste à l'écran : un clic pendant le chargement l'écrirait dans la nouvelle
  S.state = null; S.jobs = []; S.runs = []; DRAFT.pending = []; DRAFT.focus = null;
  for (const id of ["#tabs", "#phase-actions", "#tool-grid", "#tool-more", "#extra", "#mode-switch"]) $(id).replaceChildren();
  $("#hosts-chip").hidden = true;
  NET.info = null; drawIp(); $("#target-edit").hidden = true;
  PATH.data = null; $("#path").replaceChildren();
  renderJobs(); renderRun();
  setLoading(true);
  $("#ws-info").textContent = "Chargement…";
  try {
    await Promise.all([refreshState(), refreshJobs(), refreshRuns()]);
    await refreshShells();
    await refreshIp();
    drawPath();                                  // les shells et ton IP sont connus maintenant
    if (S.ws === name && S.state) $("#target-edit").hidden = false;
  } catch (e) {
    if (S.ws !== name) return;                   // une autre cible a été choisie entre-temps
    if (!S.state) $("#ws-info").textContent = "Chargement impossible : choisis une autre cible ou recharge la page";
    toast(e.message, true);
  }
}

// Les boutons qui lisent la fiche attendent qu'elle soit là
function setLoading(on) {
  for (const id of ["#app", "#sessions-btn", "#repeater-btn", "#quest-toggle", "#ai-toggle"]) $(id).inert = on;
}

async function refreshRuns() {
  const ws = S.ws;
  const runs = await api(`/api/workspaces/${ws}/playbooks`);
  if (S.ws !== ws) return;
  S.runs = runs;
  renderRun();
}

// La fiche de la cible. On dit au serveur quels résultats on a déjà : il n'envoie que les nouveaux.
async function fetchState(ws) {
  const had = S.state;
  const st = await api(`/api/workspaces/${ws}${had ? `?connus=${had.findings_tag}` : ""}`);
  if (st.findings_from) st.findings = had.findings.slice(0, st.findings_from).concat(st.findings);
  delete st.findings_from;
  return st;
}

// keep : rafraîchissement venu du serveur (job fini, reconnexion), la saisie en cours est gardée
let stateSeq = 0, stateShown = 0;
async function refreshState({ keep = false } = {}) {
  const ws = S.ws, seq = ++stateSeq;
  const fresh = await fetchState(ws);
  if (S.ws !== ws) return;                       // réponse en retard : la cible a changé
  if (seq > stateShown || !S.state) { S.state = fresh; stateShown = seq; }
  const st = S.state;
  setLoading(false);
  renderModeSwitch(); renderAiToggle(); renderQuestToggle();
  $("#ws-info").textContent = `${st.target}${st.domain ? " · " + st.domain : ""} · ${st.services.length} services · ${st.findings.length} résultats`;
  const chip = $("#hosts-chip");
  chip.hidden = !(st.domain_hint && !st.domain) && !st.hosts_missing && !st.scope_missing;
  chip.textContent = st.domain_hint && !st.domain ? `Domaine détecté : ${st.domain_hint}`
    : st.hosts_missing ? `/etc/hosts : ${st.hosts_missing} nom(s) à ajouter` : `${st.scope_missing} nom(s) hors scope`;
  render({ keep });
  drawPath();
}

const MODE_LABEL = { ctf: "CTF", reel: "Réel", bounty: "Bug bounty" };
const MODE_BTN = { ctf: "⚡ CTF", reel: "🛡 Réel", bounty: "🐞 Bug bounty" };
const QUIET = new Set(["reel", "bounty"]);
const MODE_HELP = {
  ctf: "CTF : rapide et agressif (nmap -T4, ffuf 50 threads…)",
  reel: "Réel : lent et discret (nmap -T3 --max-rate 100, ffuf -rate 20…). Les outils bruyants demandent confirmation et les playbooks les sautent.",
  bounty: "Bug bounty : aussi lent que le mode réel, exclusions de scope respectées et en-tête du programme ajouté aux requêtes web. Lis toujours les règles du programme.",
};

function renderModeSwitch() {
  const cur = S.state.mode || "ctf";
  $("#mode-switch").replaceChildren(...Object.keys(MODE_LABEL).map((m) =>
    h("button", { class: `seg-btn${m === cur ? " active " + m : ""}`, title: MODE_HELP[m], onclick: () => setMode(m) },
      MODE_BTN[m])));
}

async function setMode(mode) {
  if (mode === S.state.mode) return;
  try {
    await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { mode } });
    toast(MODE_HELP[mode]); await refreshState();
  } catch (e) { toast(e.message, true); }
}

async function refreshJobs() {
  const ws = S.ws;
  const list = await api(`/api/workspaces/${ws}/jobs`);
  if (S.ws !== ws) return;
  // La fin d'un job a pu arriver en direct pendant la requête : elle ne revient pas en arrière
  const ended = new Map(S.jobs.filter((j) => j.status !== "running").map((j) => [j.id, j]));
  S.jobs = list.map((j) => (j.status === "running" && ended.get(j.id)) || j);
  renderJobs();
  if (S.jobs.some((j) => SHELL_TOOLS.has(j.tool))) await refreshShells();
}

function newWorkspaceDialog(prefill) {
  const dlg = $("#dlg-ws"); $("#form-ws").reset();
  if (prefill && !(prefill instanceof Event))
    for (const [k, v] of Object.entries(prefill)) { const el = $("#form-ws").elements[k]; if (el) el.value = v; }
  dlg.returnValue = "";
  dlg.showModal();
  dlg.onclose = async () => {
    if (dlg.returnValue !== "ok") return;
    const f = new FormData($("#form-ws"));
    try {
      await api("/api/workspaces", { method: "POST", body: {
        name: f.get("name"), target: f.get("target"), domain: f.get("domain"), mode: f.get("mode"),
        scope: f.get("scope").split(",").map((s) => s.trim()).filter(Boolean),
        exclude: f.get("exclude").split(",").map((s) => s.trim()).filter(Boolean), header: f.get("header").trim(),
        mission: f.get("mission").trim(), via: f.get("via").trim(),
      }});
      await loadWorkspaces(f.get("name"));
    } catch (e) { toast(e.message, true); }
  };
}
