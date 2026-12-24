// Ton IP (LHOST) : choisie une fois, reprise dans les commandes, avec l'alerte quand elle cloche.
"use strict";

// ── LHOST ─────────────────────────────────────────────────────────────────────
const NET = { info: null };
const myIp = () => S.state?.lhost || S.lhost;

// Commandes écrites à la main (pense-bête, guide, aide des outils) : ton IP à la place du mot à remplacer.
// « set LHOST » ou « LHOST= » nomment l'option, pas l'adresse : on n'y touche pas.
const IP_WORDS = /\bATTACKER_IP\b|\bTON_IP\b|\bATTACKER(?=:\d)|\bLHOST(?=:(?:\d|PORT\b|\{))|(?<=\/\/)LHOST\b/g;
const fillIp = (text) => (myIp() ? String(text).replace(IP_WORDS, myIp()) : String(text));

async function refreshIp() {
  const ws = S.ws;
  if (!ws || !S.state) return;
  let info;
  try { info = await api(`/api/workspaces/${ws}/lhost`); } catch { return; }
  if (S.ws !== ws || !S.state) return;
  const before = myIp();
  NET.info = info;
  S.lhost = info.auto;
  S.state.lhost = info.saved;
  drawIp();
  // L'IP a changé (VPN reconnecté, autre choix) : les commandes affichées sont refaites
  if (before && before !== myIp()) { RV.lhost = null; render({ keep: true }); }
}

const warningKey = (info) => `${info.warning.kind}:${info.saved}:${info.auto}`;

function drawIp() {
  const info = NET.info, chip = $("#ip-chip"), bar = $("#ip-banner");
  const warn = info && info.warning && localStorage.getItem("chocoipok") !== warningKey(info) ? info.warning : null;
  chip.hidden = !info;
  bar.hidden = !warn;
  if (!info) return;
  chip.textContent = `${warn ? "⚠" : "📡"} ${info.lhost}`;
  chip.classList.toggle("chip-warn", !!warn);
  if (!warn) return bar.replaceChildren();
  bar.replaceChildren(...[
    h("span", { class: "grow" }, `⚠ ${warn.text}`),
    warn.kind !== "vpn" ? h("button", { class: "small", onclick: () => saveIp("") }, `Utiliser ${info.auto}`) : null,
    h("button", { class: "ghost small", onclick: () => { localStorage.setItem("chocoipok", warningKey(info)); drawIp(); } }, "Ignorer"),
  ].filter(Boolean));
}

async function saveIp(value) {
  try {
    await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { lhost: value } });
    RV.lhost = null;
    S.state.lhost = value;
    await refreshIp();
    render({ keep: true });
    toast(`LHOST : ${myIp()}`);
    return true;
  } catch (e) { toast(e.message, true); return false; }
}

async function ipDialog() {
  await refreshIp();
  const info = NET.info, dlg = $("#dlg-ip");
  if (!info) return;
  const listed = info.addresses.some((a) => a.ip === info.saved);
  const select = h("select", { "aria-label": "Adresse à utiliser" },
    h("option", { value: "" }, `Automatique (${info.auto})`),
    info.addresses.map((a) => h("option", { value: a.ip }, `${a.ip} (${a.iface})`)),
    h("option", { value: "autre" }, "Une autre adresse…"));
  const other = h("input", { "aria-label": "Autre adresse", placeholder: "10.10.14.5", value: info.saved && !listed ? info.saved : "" });
  select.value = !info.saved ? "" : listed ? info.saved : "autre";
  const show = () => { other.hidden = select.value !== "autre"; };
  select.onchange = show; show();
  $("#ip-body").replaceChildren(h("form", { onsubmit: async (e) => {
    e.preventDefault();
    const value = select.value === "autre" ? other.value.trim() : select.value;
    if (await saveIp(value)) dlg.close();
  } },
  h("h3", {}, "Ton IP pour les commandes"),
  h("p", { class: "muted small" }, "Elle remplit les reverse shells, les transferts de fichiers, les outils et les "
    + "commandes du pense-bête. « Automatique » suit tun0 (VPN HTB / THM) quand il change."),
  h("label", {}, "Adresse", select), other,
  h("div", { class: "row left" }, h("button", {}, "Enregistrer"))));
  if (!dlg.open) dlg.showModal();
}

function setupIp() {
  $("#ip-chip").onclick = ipDialog;
  setInterval(() => { if (!document.hidden) refreshIp(); }, 15000);
  window.addEventListener("focus", () => refreshIp());
}
