// Démarrage : à charger en dernier.
"use strict";

/** À côté du logo : le jour de la version installée, pour voir d'un coup d'œil si la mise à jour a pris. */
function showVersion(v) {
  if (!v) return;
  const day = (opts) => new Date(`${v.date}T12:00`).toLocaleDateString("fr-FR", opts);
  $("#version").textContent = `v2 · ${day({ day: "numeric", month: "short" })}`;
  $("#version").title = `Version du ${day({ dateStyle: "long" })} (${v.commit.slice(0, 7)}). Pour mettre à jour : « chocoscan update » dans un terminal.`;
}

// ── Démarrage ─────────────────────────────────────────────────────────────────
async function init() {
  if (!TOKEN) {
    document.body.replaceChildren(h("div", { class: "empty" }, h("h2", {}, "Jeton manquant"),
      h("p", {}, "Ouvre l'URL complète affichée dans le terminal au lancement de « chocoscan gui »."))); return;
  }
  try { S.reg = await api("/api/tools"); } catch (e) {
    document.body.replaceChildren(h("div", { class: "empty" }, h("h2", {}, "Accès refusé"), h("p", {}, e.message))); return;
  }
  S.lhost = S.reg.lhost;
  showVersion(S.reg.version);
  loadWordlists();
  $("#ws-select").onchange = (e) => openWorkspace(e.target.value);
  $("#ws-new").onclick = $("#ws-new-2").onclick = newWorkspaceDialog;
  $("#hosts-chip").onclick = hostsDialog;
  $("#target-edit").onclick = retargetDialog;
  setupIp();
  setupAlerts();
  setupFind();
  setupPath();
  $("#prefs-btn").onclick = prefsDialog;
  $("#remote-btn").onclick = remoteDialog;
  if ($("#brand-mascot")) $("#brand-mascot").onclick = noctaliGalleryDialog;
  $("#overview-btn").onclick = overviewDialog;
  $("#repeater-btn").onclick = () => (S.ws ? repeaterDialog() : toast("Choisis d'abord une cible", true));
  if ($("#codec-btn")) $("#codec-btn").onclick = () => codecDialog("");
  $("#sessions-btn").onclick = $("#sessions-btn-2").onclick = sessionsDialog;
  $("#ai-toggle").onclick = toggleAi;
  $("#quest-toggle").onclick = toggleQuests;
  $("#console-ai").onclick = () => S.job && aiAsk({ kind: "job", job: S.job });
  $("#console-triage").onclick = () => S.job && aiAsk({ kind: "triage", job: S.job });
  $("#console-stop").onclick = () => api(`/api/workspaces/${S.ws}/jobs/${S.job}`, { method: "DELETE" });
  $("#flt").oninput = scheduleConsole;
  $("#flt-imp").onchange = $("#flt-inv").onchange = renderConsole;
  $("#flt-pin").onclick = pinConsole;
  $("#flt-proof").onclick = proofFromConsole;
  $("#flt-copy").onclick = () => copy(visibleLines().out.map(([l]) => l.plain).join("\n"));
  setupTerminalControls();
  window.addEventListener("resize", schedulePtyResize);
  document.querySelectorAll("#tool-tabs .tab").forEach((b) => (b.onclick = () => showPane(b.dataset.pane)));
  $("#tool-close").onclick = () => $("#dlg-tool").close();
  $("#pane-create").onsubmit = submitTool;
  $("#pane-create").elements.cmd.oninput = updateVars;
  $("#pane-import").onsubmit = submitImport;
  $("#gh-form").onsubmit = analyzeRepo;
  connect();
  refreshRemoteBtn();
  await loadWorkspaces(LINK.ws);
  if (LINK.qr) remoteDialog();
}
init();
