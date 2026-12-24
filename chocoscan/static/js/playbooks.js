// Playbooks et déroulé en cours.
"use strict";

// ── Playbooks ─────────────────────────────────────────────────────────────────
const running = () => S.runs.find((r) => r.status === "running");

function stepLabel(st) {
  let extra = "";
  if (st.for_each === "url") extra = " ×URL";
  if (st.for_each === "service") extra = " ×service";
  if (st.when.includes("domain")) extra += " (si domaine)";
  if (st.when.includes("user")) extra += " (avec identifiant)";
  if (st.options) extra += ` [${st.options.join(", ")}]`;
  if (st.when_port.length) extra += ` (si ${st.when_port.join("/")})`;
  return st.name + extra;
}

function playbookCard(pb) {
  const busy = !!running(), off = pb.steps.filter((st) => !st.installed).length;
  return h("div", { class: "card pb" },
    h("div", { class: "card-head" }, h("strong", {}, pb.name),
      pb.custom ? h("span", { class: "badge mine" }, "perso") : null),
    h("p", { class: "muted small" }, pb.help),
    fold(`etapes-${pb.id}`, `${pb.steps.length} étape(s)${off ? `, dont ${off} sautée(s) : outil absent` : ""}`,
      () => h("div", { class: "steps" }, pb.steps.map((st) =>
        h("span", { class: "step" + (st.installed ? "" : " off"), title: st.installed ? "" : "non installé : étape sautée" }, stepLabel(st)))),
      { session: true }),
    h("button", { onclick: () => startPlaybook(pb), disabled: busy }, busy ? "Un playbook tourne déjà" : "🔍 Rechercher"));
}

async function startPlaybook(pb) {
  const st = S.state;
  const skipped = pb.steps.filter((x) => !x.installed).map((x) => x.name);
  const msg = `Lancer « ${pb.name} » sur ${st.target}${st.domain ? " / " + st.domain : ""} ?\n\n` +
    pb.steps.map((x, i) => `${i + 1}. ${stepLabel(x)}${x.installed ? "" : "  (sauté : non installé)"}`).join("\n");
  if (!confirm(msg)) return;
  const before = [...knownThings(S.state).keys()];
  try {
    const run = await api(`/api/workspaces/${S.ws}/playbooks/${pb.id}`, { method: "POST" });
    markSearch(pb.phase, run, before);
    upsertRun(run); render();
    if (skipped.length) toast(`Sautés (non installés) : ${skipped.join(", ")}`);
  } catch (e) { toast(e.message, true); }
}

function upsertRun(run) {
  const i = S.runs.findIndex((r) => r.id === run.id);
  if (i >= 0) S.runs[i] = run; else S.runs.unshift(run);
  renderRun();
}

function renderRun() {
  const box = $("#pb-run");
  const run = running() || S.runs[0];
  if (!run) { box.hidden = true; return; }
  const pb = S.reg.playbooks.find((p) => p.id === run.playbook);
  box.hidden = false;
  const label = { running: "en cours", done: "terminé", cancelled: "arrêté", failed: "échec" }[run.status] || run.status;
  box.replaceChildren(...[
    h("h3", {}, h("span", {}, `${run.playbook === "auto" ? "🚀" : "Playbook :"} ${run.name} · ${label}`),
      run.report ? h("button", { class: "small", onclick: () => showReport(run.report) }, "📄 Voir le rapport") : null,
      run.status === "running"
        ? h("button", { class: "danger small", onclick: () => api(`/api/playbooks/runs/${run.id}`, { method: "DELETE" }) }, "Arrêter")
        : h("button", { class: "ghost small", onclick: () => { box.hidden = true; } }, "Masquer")),
    pb ? h("div", { class: "steps" }, pb.steps.map((st, i) => h("span", { class: "step" +
      (i < run.current || run.status === "done" ? " ok" : i === run.current && run.status === "running" ? " cur" : "") +
      (st.installed ? "" : " off") }, st.name))) : null,
    h("ul", {}, run.log.slice().reverse().map((l) => h("li", {}, l))),
  ].filter(Boolean));
}
