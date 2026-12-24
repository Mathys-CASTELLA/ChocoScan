// Active Directory : tickets Kerberos, horloge, outils utiles.
"use strict";

// ── Active Directory : gestion des tickets Kerberos (.ccache / KRB5CCNAME) ───
function kerberosBlock() {
  const box = h("div", { class: "panel" });
  const fileIn = h("input", { type: "file", accept: ".ccache", style: "display:none" });
  const statusEl = h("p", { class: "muted small" });
  const listEl = h("div", {});

  const load = async () => {
    try {
      const v = await api(`/api/workspaces/${S.ws}/kerberos`);
      statusEl.replaceChildren(v.krb5ccname
        ? h("span", {}, "Ticket actif injecté dans tous les jobs : ", h("code", {}, `KRB5CCNAME=${v.krb5ccname}`), " ",
            h("button", { type: "button", class: "ghost small", onclick: () => copy(`export KRB5CCNAME=${v.krb5ccname}`) }, "Copier"),
            h("button", { type: "button", class: "ghost small", onclick: async () => {
              await api(`/api/workspaces/${S.ws}/kerberos/active`, { method: "POST", body: { file: "" } });
              toast("KRB5CCNAME désactivé"); await load();
            } }, "Désactiver"))
        : "Aucun ticket actif. Les .ccache produits par impacket-getTGT ou certipy auth apparaissent automatiquement ici.");
      const items = v.tickets || [];
      if (!items.length) {
        listEl.replaceChildren(h("p", { class: "muted small" }, "Aucun ticket .ccache dans ce workspace."));
        return;
      }
      listEl.replaceChildren(h("ul", { class: "cmds" }, items.map((t) => h("li", { class: t.active ? "krb-active" : "" },
        h("code", {}, t.name),
        h("span", { class: "muted small" }, `${(t.size / 1024).toFixed(1)} Ko`),
        t.active ? h("span", { class: "badge" }, "ACTIF")
          : h("button", { type: "button", class: "small", onclick: async () => {
              await api(`/api/workspaces/${S.ws}/kerberos/active`, { method: "POST", body: { file: t.name } });
              toast(`KRB5CCNAME activé : ${t.name}`); await load();
            } }, "Activer KRB5CCNAME"),
        h("button", { type: "button", class: "ghost small danger-text", onclick: async () => {
          await api(`/api/workspaces/${S.ws}/kerberos/file?file=${encodeURIComponent(t.name)}`, { method: "DELETE" });
          await load();
        } }, "✕")))));
    } catch (e) { listEl.replaceChildren(h("p", { class: "error" }, e.message)); }
  };

  fileIn.onchange = async () => {
    const f = fileIn.files && fileIn.files[0];
    fileIn.value = "";
    if (!f) return;
    try {
      const r = await fetch(`/api/workspaces/${S.ws}/kerberos/upload?filename=${encodeURIComponent(f.name)}`, {
        method: "POST",
        headers: { "X-Token": TOKEN },
        body: f,
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.detail || `HTTP ${r.status}`);
      toast(`Ticket importé : ${data.name}`);
      await load();
    } catch (e) { toast(e.message, true); }
  };

  box.append(
    h("div", { class: "row" },
      h("h3", { class: "grow" }, "🎫 Tickets Kerberos (.ccache / KRB5CCNAME)"),
      h("button", { type: "button", class: "ghost small", onclick: () => fileIn.click() }, "+ Importer un .ccache"),
      h("button", { type: "button", class: "ghost small", onclick: load }, "↻ Synchroniser")),
    fileIn, statusEl, listEl);
  load();
  return box;
}

// ── Active Directory : écart d'horloge avec le DC (KRB_AP_ERR_SKEW) ──────────
function clockBlock() {
  const box = h("div", { class: "panel" });
  const statusEl = h("p", { class: "muted small" }, "Pas encore vérifié : lance « Vérifier l'horloge Kerberos ».");

  const load = async () => {
    try {
      const v = await api(`/api/workspaces/${S.ws}/clockskew`);
      if (!v.checked) return;
      const since = new Date(v.checked * 1000).toLocaleString();
      const parts = [`Écart mesuré avec ${v.dc} le ${since} : ${v.offset >= 0 ? "+" : ""}${v.offset.toFixed(1)} s.`];
      if (v.ok) parts.push("Sous les 5 minutes tolérées par Kerberos : rien à corriger.");
      else if (v.corrected) parts.push("Corrigé tout seul avec libfaketime pour les outils AD de ce workspace.");
      else if (v.faketime_installed) parts.push("Au-delà des 5 minutes tolérées, mais pas de correction en cours.");
      else parts.push("Au-delà des 5 minutes tolérées (KRB_AP_ERR_SKEW probable) : installe « faketime » pour que ChocoScan corrige tout seul.");
      statusEl.replaceChildren(parts.join(" "), " ",
        h("button", { type: "button", class: "ghost small", onclick: async () => {
          await api(`/api/workspaces/${S.ws}/clockskew`, { method: "DELETE" }); toast("Correction retirée"); await load();
        } }, "Retirer"));
    } catch (e) { statusEl.replaceChildren(h("span", { class: "error" }, e.message)); }
  };
  load();

  box.append(
    h("div", { class: "row" }, h("h3", { class: "grow" }, "🕒 Horloge Kerberos"),
      h("button", { type: "button", class: "ghost small", onclick: load }, "↻ Actualiser")),
    h("p", { class: "hint small" }, "Kerberos refuse toute authentification si l'horloge diffère de plus de 5 minutes de celle du contrôleur de domaine (fréquent sur une VM pas synchronisée). « Vérifier l'horloge Kerberos » (onglet Outils, Active Directory) mesure l'écart par NTP, sans identifiants."),
    statusEl);
  return box;
}

// Outils d'autres onglets qui servent aussi en Active Directory
const AD_ALSO = ["smb-null", "nxc-smb", "enum4linux", "nxc-auth", "evil-winrm", "hashcat"];
function adAlsoBlock() {
  const tools = AD_ALSO.map((id) => S.reg.tools.find((t) => t.id === id)).filter(Boolean);
  return h("div", { class: "panel" }, h("h3", {}, "Aussi utiles pour l'AD"),
    h("p", { class: "muted small" }, "Ces outils restent dans leur onglet (SMB, accès, cassage de hashes), on les retrouve ici pour ne pas changer d'onglet."),
    h("div", { class: "grid" }, tools.map(toolCard)));
}
