// Petit guide de chaque outil : son but, quand l'utiliser, quoi lire, et après (guides.yaml).
"use strict";

const GUIDES = { data: null, load: null };
/** Demandés une seule fois, au premier besoin. */
async function guideOf(tool) {
  if (tool.custom) return null;
  GUIDES.load = GUIDES.load || api("/api/guides").then((d) => { GUIDES.data = d; }, (e) => { GUIDES.load = null; throw e; });
  await GUIDES.load;
  return GUIDES.data[tool.id] || null;
}
const guideLines = (guide) => guide.flatMap((x) => [h("dt", {}, x.title), h("dd", {}, x.text)]);

async function guideDialog(tool) {
  try {
    const guide = await guideOf(tool);
    if (!guide) return;
    $("#xpl-title").textContent = tool.name;
    $("#xpl-body").replaceChildren(h("p", { class: "muted small" }, fillIp(tool.help)), h("dl", { class: "guide" }, guideLines(guide)));
    if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
  } catch (e) { toast(e.message, true); }
}

/** Fenêtre Lancer : le même guide, replié. */
async function drawGuide(tool) {
  const box = $("#run-guide");
  box.hidden = true; box.dataset.tool = tool.id;
  const guide = await guideOf(tool).catch(() => null);
  if (!guide || box.dataset.tool !== tool.id) return;      // une autre fenêtre Lancer a pu s'ouvrir entre-temps
  box.open = localStorage.getItem("chocoguide") === "1";
  box.querySelector("summary").onclick = () => localStorage.setItem("chocoguide", box.open ? "0" : "1");
  box.querySelector("dl").replaceChildren(...guideLines(guide));
  box.hidden = false;
}
