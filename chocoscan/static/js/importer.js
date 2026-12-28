// Importer un résultat obtenu hors de ChocoScan : fichier d'un outil ou sortie de terminal.
"use strict";

async function sendImport(body, name, preview) {
  const res = await fetch(`/api/workspaces/${S.ws}/import?preview=${preview}&filename=${encodeURIComponent(name)}`,
    { method: "POST", headers: { "X-Token": TOKEN }, body });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
  return data;
}

function importDialog() {
  const text = h("textarea", { rows: 9, class: "mono", placeholder: "Colle ici la sortie de ton terminal (nmap, ffuf, gobuster, nxc, hydra, dig, secretsdump…)" });
  const fileIn = h("input", { type: "file", hidden: true });
  const drop = h("div", { class: "hub-drop", onclick: () => fileIn.click() }, "Glisse ici un fichier de résultat (nmap -oX / -oN / -oG, ffuf -o, wpscan, nuclei…), ou clique pour le choisir.");
  const out = h("div", { id: "import-out" });
  let body = null, name = "", turn = 0;

  const look = async () => {
    const mine = ++turn;
    if (!body) { out.replaceChildren(); return; }
    try {
      const r = await sendImport(body, name, true);
      if (mine === turn) show(r);                // un texte plus récent a pu partir entre-temps
    } catch (e) { if (mine === turn) out.replaceChildren(h("p", { class: "error" }, e.message)); }
  };
  const save = async (e) => {
    e.target.disabled = true;
    try {
      const r = await sendImport(body, name, false);
      $("#dlg-exploit").close(); toast(`Rangé : ${r.job.parsed}`);
      await refreshState(); selectJob(r.job.id);
    } catch (err) { toast(err.message, true); e.target.disabled = false; }
  };
  const show = (r) => out.replaceChildren(...[
    h("h4", {}, r.kinds.length ? `Reconnu : ${r.kinds.join(", ")}` : "Aucun outil reconnu : lu comme un texte quelconque"),
    r.found.length ? h("ul", { class: "small" }, r.found.map((x) => h("li", {}, x))) : h("p", { class: "muted" }, "Rien à ranger là-dedans."),
    r.skipped.length ? h("p", { class: "error small" }, `Laissé de côté, hors du scope de cette cible : ${r.skipped.join(", ")}.`) : null,
    r.found.length ? h("div", { class: "row left" }, h("button", { onclick: save }, "Ranger dans la fiche")) : null,
  ].filter(Boolean));

  const pick = (f) => { if (!f) return; body = f; name = f.name; text.value = ""; drop.textContent = f.name; look(); };
  text.oninput = () => { body = text.value.trim() ? text.value : null; name = ""; clearTimeout(text._t); text._t = setTimeout(look, 300); };
  fileIn.onchange = () => { pick(fileIn.files[0]); fileIn.value = ""; };
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("drag"); };
  drop.ondragleave = () => drop.classList.remove("drag");
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("drag"); pick(e.dataTransfer.files[0]); };

  $("#xpl-title").textContent = "Importer un résultat";
  $("#xpl-body").replaceChildren(
    h("p", { class: "muted small" }, "Une commande lancée dans ton propre terminal ? ChocoScan reconnaît l'outil et range ce qu'il a trouvé, comme pour ses propres jobs. Rien n'est ajouté avant que tu valides."),
    drop, fileIn, text, out);
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
  text.focus();
}
