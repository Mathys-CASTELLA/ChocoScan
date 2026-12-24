// Ctrl+K : retrouver un outil, une recherche ou un onglet sans parcourir les onglets.
"use strict";

const FIND = { items: [], shown: [], pick: 0 };
const FIND_SHOWN = 12;
const plain = (s) => String(s || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();

function findEntries() {
  const phases = visiblePhases(), bounty = S.state.mode === "bounty";
  const hidden = (t) => bounty && ((t.access && t.access.id !== "anon") || t.nobounty);   // comme dans les onglets
  return [
    ...Object.entries(phases).map(([id, label]) => ({ kind: "Onglet", name: label, where: "", extra: id, open: () => goTab(id) })),
    { kind: "Fenêtre", name: "Carnet", where: "", extra: "déjà vu anciennes boxes à retenir", open: carnetDialog },
    ...S.reg.tools.filter((t) => t.phase in phases && !hidden(t)).map((t) => ({
      kind: "Outil", name: t.name, where: phases[t.phase], extra: `${t.id} ${t.cmd || ""} ${t.help || ""}`, off: !t.installed,
      // Rien ne part d'ici : la fenêtre « Lancer » (ou d'installation) s'ouvre, le clic reste le tien
      open: () => {
        goTab(t.phase);
        if (t.installed) runDialog(t);
        else if ((t.install_methods || []).length) installDialog([t]);
        else toast(`${t.needs} n'est pas installé`, true);
      } })),
    ...S.reg.playbooks.filter((p) => p.phase in phases).map((p) => ({
      kind: "Recherche", name: p.name, where: phases[p.phase], extra: `${p.id} ${p.help}`,
      open: () => { goTab(p.phase); startPlaybook(p); } })),
  ];
}

// Tous les mots doivent y être ; ceux trouvés dans le nom passent devant ceux trouvés dans l'aide
function findMatches(query) {
  const words = plain(query).split(/\s+/).filter(Boolean);
  if (!words.length) return FIND.items.filter((it) => it.kind === "Onglet");
  return FIND.items.map((it) => {
    const name = plain(it.name), all = `${name} ${plain(it.extra)} ${plain(it.where)}`;
    if (!words.every((w) => all.includes(w))) return null;
    return { it, score: !words.every((w) => name.includes(w)) ? 2 : name.startsWith(words[0]) ? 0 : 1 };
  }).filter(Boolean).sort((a, b) => a.score - b.score).slice(0, FIND_SHOWN).map((x) => x.it);
}

function drawFind() {
  const list = $("#find-list");
  list.replaceChildren(...(FIND.shown.length ? FIND.shown.map((it, i) => h("button", {
    type: "button", role: "option", class: `find-item${i === FIND.pick ? " active" : ""}`, onclick: () => pickFind(it) },
    h("span", { class: "grow" }, it.name, it.off ? h("span", { class: "muted small" }, " (à installer)") : null),
    h("span", { class: "muted small" }, [it.kind, it.where].filter(Boolean).join(" · "))))
    : [h("p", { class: "muted" }, "Rien trouvé.")]));
  list.querySelector(".active")?.scrollIntoView({ block: "nearest" });
}

function pickFind(item) {
  $("#dlg-find").close();
  item.open();
}

function openFind() {
  const dlg = $("#dlg-find");
  if (dlg.open) return dlg.close();
  if (!S.state || document.querySelector("dialog[open]")) return;
  FIND.items = findEntries();
  const input = $("#find-q");
  input.value = "";
  const update = () => { FIND.shown = findMatches(input.value); FIND.pick = 0; drawFind(); };
  input.oninput = update;
  input.onkeydown = (ev) => {
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      const n = FIND.shown.length;
      if (n) FIND.pick = (FIND.pick + (ev.key === "ArrowDown" ? 1 : n - 1)) % n;
      drawFind();
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      if (FIND.shown[FIND.pick]) pickFind(FIND.shown[FIND.pick]);
    }
  };
  update();
  dlg.showModal();
  input.focus();
}

function setupFind() {
  $("#find-btn").onclick = openFind;
  document.addEventListener("keydown", (ev) => {
    if (!(ev.ctrlKey || ev.metaKey) || ev.altKey || ev.key.toLowerCase() !== "k") return;
    // En saisie directe dans le shell, Ctrl+K appartient au terminal
    if (ev.target === $("#console") && $("#pty-direct")?.checked) return;
    ev.preventDefault();
    openFind();
  });
}
