// La box a redémarré avec une autre IP : on change l'adresse de la cible sans rien perdre.
"use strict";

// ── Changer l'adresse de la cible ─────────────────────────────────────────────
function retargetDialog() {
  const dlg = $("#dlg-ip"), ws = S.ws, old = S.state.target;
  const input = h("input", { "aria-label": "Nouvelle adresse", placeholder: "10.10.11.42", value: old });
  $("#ip-body").replaceChildren(h("form", { onsubmit: async (e) => {
    e.preventDefault();
    const target = input.value.trim();
    if (!target || target === old) return dlg.close();
    try {
      await api(`/api/workspaces/${ws}`, { method: "PATCH", body: { target } });
      dlg.close();
      await openWorkspace(ws);
      toast(`Cible : ${target}. Si elle a un nom, mets à jour /etc/hosts.`);
    } catch (err) { toast(err.message, true); }
  } },
  h("h3", {}, "La box a une nouvelle IP ?"),
  h("p", { class: "muted small" }, `Services, résultats, URLs et scope passent de ${old} à la nouvelle adresse. `
    + "Journal, identifiants et notes sont gardés, et une sauvegarde est faite avant."),
  h("label", {}, "Nouvelle adresse", input),
  h("div", { class: "row left" }, h("button", {}, "Changer l'adresse"))));
  dlg.showModal();
  input.select();
}
