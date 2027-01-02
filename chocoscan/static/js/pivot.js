// Pivot réseau : tunnels, routage, carte de l'interne.
"use strict";

// ── Pivot réseau : tunnel, routage des outils, carte de l'interne ─────────────
// Le cas qui a motivé ce bloc : un shell dans un conteneur Docker, la vraie cible
// sur l'hôte en 172.17.0.1, injoignable depuis le VPN. Ici on choisit le tunnel,
// on fait sortir les autres outils par lui, et on cartographie ce que voit la
// machine compromise.
const PV = { map: null, os: "linux", subnet: "" };

function pivotBlock() {
  const box = h("div");
  const render = async () => {
    let v;
    try { v = await api(`/api/workspaces/${S.ws}/pivot`); }
    catch (e) { box.replaceChildren(h("p", { class: "error" }, e.message)); return; }
    if (!box.isConnected) return;                // onglet ou cible changés entre-temps
    PV.map = v.map && Object.keys(v.map).length ? v.map : null;
    box.replaceChildren(tunnelsPanel(v, render), mapPanel(v, render), sweepPanel(v, render));
  };
  render();
  return box;
}

function tunnelsPanel(v, reload) {
  // Machine interne sans tunnel à elle : la liste montre aussi ceux de la machine par laquelle on l'atteint
  const rows = v.tunnels.map((t) => {
    const at = `/api/workspaces/${t.workspace}/pivot`, elsewhere = t.workspace !== S.ws;
    const port = h("input", { value: t.socks_port || "", size: 6, placeholder: "1080" });
    return h("tr", { class: t.active ? "active-row" : "" },
      h("td", {}, h("span", { class: `dot ${t.up ? "up" : "down"}` }), " ", t.label,
        elsewhere ? h("span", { class: "muted small" }, ` de « ${t.workspace} » `) : null,
        t.active ? h("span", { class: "badge ok" }, "utilisé") : null),
      h("td", { class: "muted small" }, t.kind === "tun" ? "interface (routes)" : "proxy SOCKS"),
      h("td", {}, t.kind === "tun" ? h("span", { class: "muted small" }, "—")
        : h("span", { class: "row left" }, port,
            h("button", { class: "ghost small", title: "Enregistrer le port SOCKS de ce tunnel",
              onclick: async () => {
                try { await api(`${at}/port`, { method: "POST", body: { job: t.id, port: Number(port.value) } }); reload(); }
                catch (e) { toast(e.message, true); } } }, "OK"))),
      h("td", { class: "muted small", title: t.command },
        t.up ? (t.probed ? "debout (SOCKS testé)" : "job en cours") : (t.running ? "job en cours, SOCKS muet" : t.status)),
      h("td", {}, t.up && !t.active
        ? h("button", { class: "small", onclick: async () => {
            try { await api(`${at}/active`, { method: "POST", body: { job: t.id } }); reload(); }
            catch (e) { toast(e.message, true); } } }, "Utiliser")
        : elsewhere ? h("button", { class: "ghost small", onclick: () => loadWorkspaces(t.workspace) }, `Ouvrir « ${t.workspace} »`)
          : h("button", { class: "ghost small", onclick: () => selectJob(t.id) }, "Console")));
  });

  const route = h("input", { type: "checkbox", checked: v.route_requested });
  route.onchange = async () => {
    try { await api(`/api/workspaces/${S.ws}/pivot/route`, { method: "POST", body: { on: route.checked } }); reload(); }
    catch (e) { toast(e.message, true); route.checked = !route.checked; }
  };
  const subnets = h("input", { value: (v.subnets || []).join(", "), class: "grow", placeholder: "172.17.0.0/16, 10.10.0.0/24" });

  return h("div", { class: "panel" }, h("h3", {}, "Tunnel"),
    h("p", { class: "hint small" },
      "Monte un tunnel avec un outil ci-dessus (chisel, ligolo-ng, sshuttle, SSH -D) depuis un shell obtenu, "
      + "puis choisis-le ici. L'état n'est pas deviné : ChocoScan teste la poignée de main SOCKS sur le port local."),
    v.tunnels.length
      ? h("table", { class: "creds" }, h("thead", {}, h("tr", {}, ...["Tunnel", "Type", "Port SOCKS", "État", ""].map((x) => h("th", {}, x)))),
          h("tbody", {}, ...rows))
      : h("p", { class: "muted" }, v.via
        ? `Aucun tunnel lancé. Cette machine s'atteint en passant par « ${v.via} » : monte-le depuis l'onglet Pivot de « ${v.via} », et il servira ici aussi.`
        : "Aucun tunnel lancé pour l'instant."),
    h("label", { class: "chk" }, route,
      h("span", {}, "Router scan, Repeater et vérification des CVE à travers le tunnel")),
    h("p", { class: "muted small" },
      v.route_tools
        ? (v.kind === "tun"
          ? "Actif : tunnel par interface (ligolo / sshuttle), les outils sortent par les routes, sans proxychains."
          : `Actif : les outils sont préfixés par proxychains sur 127.0.0.1:${(v.socks || {}).port}. `
            + "Les scans en paquets bruts (-sS, -sU) ne passent pas par un SOCKS : ils sont ramenés à -sT -Pn.")
        : v.route_requested ? "Demandé, mais aucun tunnel n'est debout : les outils partent en direct."
        : "Coupé : les outils partent en direct depuis ta machine.",
      v.route_tools && v.owner !== S.ws ? ` C'est le tunnel de « ${v.owner} », par laquelle on atteint cette machine.` : null),
    v.route_requested && v.kind !== "tun" && !v.proxychains
      ? h("p", { class: "error" }, "proxychains n'est pas installé (apt install proxychains4) : impossible de router les outils.")
      : null,
    h("div", { class: "row left" }, h("label", { class: "grow" }, "Sous-réseaux internes routés", subnets),
      h("button", { class: "ghost small", onclick: async () => {
        try { await api(`/api/workspaces/${S.ws}/pivot/subnets`, { method: "POST", body: { subnets: subnets.value.split(",").map((x) => x.trim()).filter(Boolean) } }); toast("Sous-réseaux enregistrés"); reload(); }
        catch (e) { toast(e.message, true); } } }, "Enregistrer")));
}

function mapPanel(v, reload) {
  const cmds = h("div");
  const loadCmds = async () => {
    try {
      const { commands } = await api(`/api/pivot/commands?os=${encodeURIComponent(PV.os)}`);
      cmds.replaceChildren(...commands.map((c) => h("div", { class: "shell" },
        h("div", { class: "card-head" }, h("strong", {}, c.label),
          activeShell() ? h("button", { class: "small", title: `Envoyer dans le shell actif (${activeShell().name})`,
            onclick: () => { const t = sendToShell(c.cmd + "\n"); if (t) toast(`Envoyé dans « ${t.name} » — copie la sortie ici`); } }, "Lancer") : null,
          h("button", { class: "small ghost", onclick: () => copy(c.cmd) }, "Copier")),
        h("p", { class: "muted small" }, c.why),
        h("pre", { class: "preview" }, c.cmd))));
    } catch (e) { cmds.replaceChildren(h("p", { class: "error" }, e.message)); }
  };
  loadCmds();
  onShells(cmds, loadCmds);
  const osSeg = h("div", { class: "seg" });
  const drawOs = () => osSeg.replaceChildren(
    ...[["linux", "Linux"], ["windows", "Windows"]].map(([os, label]) =>
      h("button", { type: "button", class: `seg-btn${PV.os === os ? " active ctf" : ""}`,
        onclick: () => { PV.os = os; drawOs(); loadCmds(); } }, label)));
  drawOs();

  const input = h("textarea", { rows: 6, placeholder: "Colle ici la sortie des commandes ci-dessus (ip a, ip route, arp…) ou tout le log du shell." });
  const out = h("div");
  const drawMap = (m) => out.replaceChildren(...(m ? mapView(m) : [h("p", { class: "muted" }, "Rien à afficher.")]));
  const analyse = async (text) => {
    if (!text.trim()) { toast("Colle d'abord une sortie réseau", true); return; }
    try {
      PV.map = await api(`/api/workspaces/${S.ws}/pivot/map`, { method: "POST", body: { text } });
      drawMap(PV.map); drawPath();
    } catch (e) { out.replaceChildren(h("p", { class: "error" }, e.message)); }
  };
  drawMap(PV.map);

  return h("div", { class: "panel" }, h("h3", {}, "Réseau interne vu depuis la cible"),
    h("p", { class: "hint small" },
      "Les commandes ne font que lire. « Lancer » les envoie dans le shell actif, puis « Analyser la console » relit "
      + "ce qui est affiché : ChocoScan en tire les sous-réseaux, les voisins ARP, les ports en écoute et les cibles à viser par le tunnel."),
    osSeg,
    cmds,
    h("h4", {}, "Analyser"),
    input,
    h("div", { class: "row left" },
      h("button", { onclick: () => analyse(input.value) }, "Analyser le texte collé"),
      h("button", { class: "ghost", title: "Analyse directement ce qui est affiché dans la console",
        onclick: () => analyse(consoleText()) }, "Analyser la console")),
    out);
}

function mapView(m) {
  const target = (t) => h("tr", {},
    h("td", {}, h("code", {}, t.ip)),
    h("td", { class: "muted small" }, t.why, t.source === "sweep" ? h("span", { class: "badge ok" }, " balayage actif") : null),
    h("td", {}, h("button", { class: "ghost small", title: "Créer une cible ChocoScan pour cet hôte interne",
      onclick: () => newWorkspaceDialog({ name: `interne-${t.ip.replace(/\./g, "-")}`, target: t.ip, scope: t.ip,
        mission: S.state.mission || "", via: S.ws }) }, "+ Cible")));
  const subnet = (s) => h("tr", { class: s.pivot ? "c-verify" : "" },
    h("td", {}, h("code", {}, s.subnet)),
    h("td", {}, h("span", { class: `badge${s.kind === "conteneur" ? " warn" : ""}` }, s.kind)),
    h("td", { class: "muted small" }, (s.reachable ? "Déjà joignable depuis ta machine. " : "À atteindre par le tunnel. ") + (s.note || "")));
  const all = h("span");                       // « Tout ajouter (5) », quand plusieurs hôtes n'ont pas encore leur cible
  api(`/api/workspaces/${S.ws}/machines`).then(({ items }) => {
    const n = items.filter((x) => !x.target).length;
    if (n > 1) all.replaceChildren(h("button", { class: "ghost small", onclick: machinesDialog }, `Tout ajouter (${n})`));
  }).catch(() => {});
  return [
    h("p", { class: "hint small" }, m.summary || ""),
    m.container ? h("p", { class: "hint warn-text" },
      "Shell dans un conteneur : la passerelle par défaut est l'hôte (souvent 172.17.0.1). "
      + "C'est presque toujours la vraie cible, et elle n'est joignable que par ce shell.") : null,
    m.targets && m.targets.length ? h("div", {}, h("h4", {}, "Cibles repérées ", all),
      h("table", { class: "creds" }, h("tbody", {}, ...m.targets.slice(0, 60).map(target)))) : null,
    m.subnets && m.subnets.length ? h("div", {}, h("h4", {}, "Sous-réseaux"),
      h("table", { class: "creds" }, h("tbody", {}, ...m.subnets.map(subnet)))) : null,
    m.listening && m.listening.length ? h("div", {}, h("h4", {}, "Ports en écoute sur la cible"),
      h("p", { class: "muted small" }, "Un service en écoute sur 127.0.0.1 n'est atteignable que par le tunnel."),
      h("div", { class: "chips" }, ...m.listening.slice(0, 60).map((l) => h("span", { class: `chip${l.local_only ? " sus" : ""}` },
        `${l.address}:${l.port}/${l.proto}`)))) : null,
    m.dns && m.dns.length ? h("p", { class: "muted small" }, `DNS interne : ${m.dns.join(", ")}`) : null,
    m.hosts && m.hosts.length ? h("p", { class: "muted small" },
      `Noms codés en dur : ${m.hosts.slice(0, 10).map((x) => `${x.ip} ${x.names.join(" ")}`).join(" · ")}`) : null,
  ].filter(Boolean);
}

// ── Balayage actif : ping sweep + scan de ports léger, sans nmap ──────────────
// Le panneau ci-dessus ne fait que relire ce que la machine sait déjà (ARP, connexions en
// cours) : un conteneur voisin sur le même pont Docker qui n'a jamais parlé à la cible n'y
// apparaît pas. Ici ChocoScan génère une vraie connexion TCP vers chaque hôte du sous-réseau.
function guessSweepSubnet(v) {
  if (v.subnets && v.subnets.length) return v.subnets[0];
  const subs = (v.map && v.map.subnets) || [];
  const docker = subs.find((s) => s.kind === "conteneur");
  if (docker) return docker.subnet;
  return subs.length ? subs[0].subnet : "";
}

function sweepPanel(v, reload) {
  if (!PV.subnet) PV.subnet = guessSweepSubnet(v);
  const subnetInput = h("input", { value: PV.subnet, class: "grow", placeholder: "172.17.0.0/24" });
  const cmds = h("div");
  const loadSweepCmds = async () => {
    const subnet = subnetInput.value.trim();
    PV.subnet = subnet;
    if (!subnet) {
      cmds.replaceChildren(h("p", { class: "muted small" }, "Indique d'abord un sous-réseau (ex : 172.17.0.0/24)."));
      return;
    }
    try {
      const { commands } = await api(`/api/pivot/sweep/commands?subnet=${encodeURIComponent(subnet)}&os=${encodeURIComponent(PV.os)}`);
      cmds.replaceChildren(...commands.map((c) => h("div", { class: "shell" },
        h("div", { class: "card-head" }, h("strong", {}, c.label),
          activeShell() ? h("button", { class: "small", title: `Envoyer dans le shell actif (${activeShell().name})`,
            onclick: () => { const t = sendToShell(c.cmd + "\n"); if (t) toast(`Envoyé dans « ${t.name} » — copie la sortie ici`); } }, "Lancer") : null,
          h("button", { class: "small ghost", onclick: () => copy(c.cmd) }, "Copier")),
        h("p", { class: "muted small" }, c.why),
        h("pre", { class: "preview" }, c.cmd))));
    } catch (e) { cmds.replaceChildren(h("p", { class: "error" }, e.message)); }
  };
  loadSweepCmds();
  onShells(cmds, loadSweepCmds);

  const input = h("textarea", { rows: 4, placeholder: "Colle ici la sortie du balayage (lignes « UP <ip> <ports> »)." });
  const analyse = async (text) => {
    if (!text.trim()) { toast("Colle d'abord une sortie de balayage", true); return; }
    try {
      await api(`/api/workspaces/${S.ws}/pivot/sweep`, { method: "POST", body: { text } });
      toast("Carte mise à jour avec les hôtes trouvés");
      reload(); drawPath();
    } catch (e) { toast(e.message, true); }
  };

  return h("div", { class: "panel" }, h("h3", {}, "Balayage actif du sous-réseau"),
    h("p", { class: "hint small" },
      "Une vraie connexion TCP sur chaque hôte du sous-réseau : retrouve un conteneur voisin sur le même "
      + "pont Docker même s'il n'a jamais parlé à cette machine (donc absent de l'ARP ci-dessus), ou une API "
      + "Docker/Kubernetes exposée, sans nmap ni ping."),
    h("div", { class: "row left" }, h("label", { class: "grow" }, "Sous-réseau à balayer (/22 max)", subnetInput),
      h("button", { class: "ghost small", onclick: loadSweepCmds }, "Générer les commandes")),
    cmds,
    h("h4", {}, "Analyser"),
    input,
    h("div", { class: "row left" },
      h("button", { onclick: () => analyse(input.value) }, "Analyser le texte collé"),
      h("button", { class: "ghost", title: "Analyse directement ce qui est affiché dans la console",
        onclick: () => analyse(consoleText()) }, "Analyser la console")));
}
