// Wi-Fi.
"use strict";

// ── Wi-Fi ─────────────────────────────────────────────────────────────────────
const HW_HELP = {
  monitor: "Il faut une carte Wi-Fi qui passe en mode moniteur (souvent une clé USB : la carte interne d'un PC ne le fait presque jamais).",
  injection: "Il faut une carte qui sait aussi émettre des paquets (injection) : clé USB à chipset Atheros AR9271, MediaTek MT7612U ou Realtek RTL8812AU.",
  laptop: "Tu dois être à portée du réseau : un PC portable (sur batterie) plutôt qu'une tour ou un serveur. Dans une VM, passe la clé USB à la VM.",
  gpu: "Le cassage va beaucoup plus vite avec une carte graphique. Sans GPU (VM, portable léger), coche --force et prends une petite wordlist.",
  none: "Aucun matériel particulier : marche sur n'importe quel PC, même sans carte Wi-Fi (captures fournies, Root-Me).",
};
let wifiTimer = null;

function wifiTool(id) { return S.reg.tools.find((t) => t.id === id); }
function wifiRun(id, prefill = {}) { const t = wifiTool(id); if (t) runDialog(t, prefill); }

function wifiBlock() {
  const box = h("div");
  const load = async () => {
    if (S.phase !== "wifi") return;
    let w;
    try { w = await api(`/api/workspaces/${S.ws}/wifi`); } catch (e) { box.replaceChildren(h("p", { class: "muted" }, e.message)); return; }
    if (!box.isConnected) return;                // onglet ou cible changés entre-temps
    box.replaceChildren(wifiScopePanel(w), wifiNetworksPanel(w), wifiCapturesPanel(w), wifiNextPanel(), wifiHardwarePanel());
    const scanning = S.jobs.some((j) => j.status === "running" && String(j.tool).startsWith("airodump"));
    clearTimeout(wifiTimer);
    if (scanning) wifiTimer = setTimeout(load, 5000);      // scan en cours : tableau en direct
  };
  load();
  return box;
}

function wifiScopePanel(w) {
  const ta = h("textarea", { rows: 3, placeholder: "AA:BB:CC:DD:EE:FF\nWifi-Client-Invite" });
  ta.value = (w.scope || []).join("\n");
  const save = async () => {
    try {
      await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { wifi_scope: ta.value.split("\n").map((x) => x.trim()).filter(Boolean) } });
      await refreshState(); toast("Scope Wi-Fi enregistré"); render();
    } catch (e) { toast(e.message, true); }
  };
  return h("div", { class: "panel" }, h("h3", {}, "Scope Wi-Fi"),
    h("p", { class: "muted small" }, "Un BSSID ou un ESSID par ligne : seulement les réseaux que la mission t'autorise à tester. Hors scope, les outils de capture, de désauthentification et de WPS refusent de partir."),
    ta, h("div", { class: "row" }, h("button", { class: "small", onclick: save }, "Enregistrer le scope")));
}

function wifiNetworksPanel(w) {
  const tgt = w.target || {};
  if (!w.networks.length)
    return h("div", { class: "panel" }, h("h3", {}, "Réseaux"),
      h("p", { class: "muted" }, "Aucun réseau pour l'instant : lance « Réseaux autour (airodump-ng) ». Le tableau se remplit pendant le scan."));
  const aim = async (n) => {
    try {
      await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { wifi_target: { bssid: n.bssid, channel: n.channel, essid: n.essid } } });
      await refreshState(); toast(`Réseau visé : ${n.essid || n.bssid}`); render();
    } catch (e) { toast(e.message, true); }
  };
  const rows = w.networks.map((n) => {
    const isTgt = tgt.bssid === n.bssid;
    const clients = (n.clients || []).map((c) => h("div", { class: "small" }, h("code", {}, c.mac), ` ${c.power} dBm `,
      isTgt && n.in_scope ? h("button", { class: "ghost small", title: "Déconnecter cet appareil pour capturer son handshake",
        onclick: () => wifiRun("wifi-deauth", { client: c.mac }) }, "Désauthentifier") : null));
    return h("tr", { class: isTgt ? "wifi-target" : "" },
      h("td", {}, n.essid || h("span", { class: "muted" }, "(caché)")), h("td", {}, h("code", {}, n.bssid)),
      h("td", {}, n.channel), h("td", {}, [n.privacy, n.auth].filter(Boolean).join(" ")), h("td", {}, `${n.power} dBm`),
      h("td", {}, clients.length ? clients : h("span", { class: "muted small" }, "aucun")),
      h("td", {}, n.in_scope
        ? (isTgt ? h("span", { class: "badge ok" }, "visé") : h("button", { class: "small", onclick: () => aim(n) }, "Viser"))
        : h("span", { class: "muted small", title: "Ajoute son BSSID ou son ESSID au scope Wi-Fi pour pouvoir le viser" }, "hors scope")));
  });
  return h("div", { class: "panel" }, h("h3", {}, `Réseaux (${w.networks.length})`),
    h("table", {}, h("thead", {}, h("tr", {}, ...["ESSID", "BSSID", "Canal", "Sécurité", "Signal", "Clients", ""].map((x) => h("th", {}, x)))),
      h("tbody", {}, rows)));
}

function wifiCapturesPanel(w) {
  const caps = (w.captures || []).filter((c) => c.exists).reverse();
  return h("div", { class: "panel" }, h("h3", {}, "Captures"),
    caps.length
      ? caps.map((c) => h("div", { class: "row" }, h("code", { class: "grow" }, c.name),
          h("button", { class: "small", onclick: () => wifiRun("hcxpcapngtool", { capture: c.path }) }, "Convertir pour hashcat"),
          h("button", { class: "ghost small", onclick: () => wifiRun("aircrack", { capture: c.path }) }, "aircrack-ng")))
      : h("p", { class: "muted small" }, "Pas encore de capture. Les hashes WPA convertis arrivent dans Identifiants : bouton « Casser » (hashcat -m 22000)."));
}

function wifiNextPanel() {
  const iface = h("input", { value: S.reg.defaults.wifi_iface || "wlan0", size: 8 });
  const key = S.state.creds.find((c) => c.service === "wifi" && c.kind === "mot de passe");
  const tgt = S.state.wifi_target || {};
  const go = async () => {
    try {
      const r = await api(`/api/wifi/subnet?iface=${encodeURIComponent(iface.value)}`);
      newWorkspaceDialog({ name: `wifi-${(tgt.essid || "reseau").replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 30)}`,
        target: r.subnet, mode: S.state.mode === "ctf" ? "ctf" : "reel" });
    } catch (e) { toast(e.message, true); }
  };
  return h("div", { class: "panel" }, h("h3", {}, "Après la clé : le réseau devient une cible"),
    key ? h("p", {}, "Clé trouvée pour ", h("strong", {}, key.user), " : ",
      h("button", { class: "small", onclick: () => wifiRun("wifi-connect", { essid: key.user, password: key.secret }) }, "Se connecter")) : null,
    h("div", { class: "row" }, h("span", {}, "Carte connectée :"), iface,
      h("button", { class: "small", onclick: go }, "Nouvelle cible pour ce réseau")),
    h("p", { class: "muted small" }, "ChocoScan lit l'adresse de la carte (ex : 192.168.1.0/24) et ouvre « Nouvelle cible » : recon, énumération et AD habituels sur le réseau interne."));
}

function wifiHardwarePanel() {
  return h("details", { class: "panel" }, h("summary", {}, h("strong", {}, "Matériel conseillé")),
    h("ul", {},
      h("li", {}, h("strong", {}, "Une clé USB Wi-Fi compatible mode moniteur et injection. "),
        "Chipsets reconnus par Kali sans pilote à compiler : Atheros AR9271 (2,4 GHz, très fiable), MediaTek MT7612U (2,4 et 5 GHz), Realtek RTL8812AU (pilote parfois à installer). Exemples : Alfa AWUS036NHA, Alfa AWUS036ACH."),
      h("li", {}, h("strong", {}, "Un PC portable. "), "Il faut être à portée du réseau, souvent dans les locaux du client, sur batterie."),
      h("li", {}, h("strong", {}, "Une VM ? "), "Possible, à condition de passer la clé USB à la VM : la carte interne n'est jamais vue comme une carte Wi-Fi."),
      h("li", {}, h("strong", {}, "Un GPU pour casser. "), "hashcat -m 22000 va des dizaines de fois plus vite sur une carte graphique. Sans GPU, aircrack-ng ou une petite wordlist.")),
    h("p", { class: "muted small" }, "Badges sur les outils : 📡 carte Wi-Fi, 💻 PC portable, 🎮 GPU, ✅ sans matériel. Survole-les pour le détail."));
}
