// Accès initial : reverse shells, secrets de l'environnement, fichiers rapatriés.
"use strict";

function revshellChain(r) {
  const step = (ok, text) => h("li", {}, ok ? "✅ " : "❌ ", text);
  const again = (what) => ((r.reused || []).includes(what) ? " (déjà lancé, réutilisé)" : "");
  return [
    h("ul", { class: "small" },
      step(r.serve_job, `Payload servi : ${r.url}${again("serveur")}`),
      step(r.listener_job, `Listener sur le port ${r.lport}${again("listener")}`)),
    h("p", { class: "small" }, h("strong", {}, "À exécuter sur la cible, une seule au choix :")),
    ...r.trigger.map((t) => h("div", { class: "shell" },
      h("div", { class: "card-head" }, h("strong", {}, t.name), h("span", { class: "badge" }, r.os),
        h("button", { class: "small", onclick: () => copy(t.cmd) }, "Copier")),
      h("pre", { class: "preview" }, t.cmd))),
  ];
}

// L'onglet est redessiné dès qu'un job se termine : la saisie et la commande affichée restent
const RV = { ws: "", lhost: null, lport: null, os: "linux", chain: null };

function revshellBlock() {
  if (RV.ws !== S.ws) Object.assign(RV, { ws: S.ws, lhost: null, lport: null, os: "linux", chain: null });
  const lhost = h("input", { value: RV.lhost ?? (S.state.lhost || S.lhost), placeholder: "IP tun0" });
  const lport = h("input", { value: RV.lport ?? (S.reg.defaults.lport || "4444"), size: 6 });
  const list = h("div");
  const ws = S.ws;
  const gen = async (save = false) => {
    const val = lhost.value.trim();
    if (!val) { list.replaceChildren(h("p", { class: "muted" }, "Indique ton IP (tun0 sur HTB) pour générer les shells.")); return; }
    try {
      const shells = await api(`/api/revshells?lhost=${encodeURIComponent(val)}&lport=${encodeURIComponent(lport.value)}`);
      list.replaceChildren(...shells.map((s) => h("div", { class: "shell" },
        h("div", { class: "card-head" }, h("strong", {}, s.name), h("span", { class: "badge" }, s.os),
          h("button", { class: "small ghost", onclick: () => copy(s.cmd) }, "Copier")),
        h("pre", { class: "preview" }, s.cmd))));
      if (save && ws && val !== (S.state?.lhost || "")) {
        api(`/api/workspaces/${ws}`, { method: "PATCH", body: { lhost: val } })
          .then(() => { if (S.ws === ws && S.state) { S.state.lhost = val; refreshIp(); } })
          .catch(() => {});
      }
    } catch (e) { list.replaceChildren(h("p", { class: "error" }, e.message)); }
  };
  lhost.oninput = () => { RV.lhost = lhost.value; clearTimeout(gen._t); gen._t = setTimeout(() => gen(true), 300); };
  lport.oninput = () => { RV.lport = lport.value; clearTimeout(gen._t); gen._t = setTimeout(() => gen(false), 300); };
  gen(false);
  // Tout en un clic : payload servi, listener lancé, commande à coller sur la cible
  const osSel = h("select", { onchange: () => { RV.os = osSel.value; } },
    [["linux", "Linux"], ["windows", "Windows"]].map(([v, l]) => h("option", { value: v, selected: v === RV.os }, l)));
  const chain = h("div", {}, RV.chain ? revshellChain(RV.chain) : null);
  const go = h("button", { onclick: async () => {
    const val = lhost.value.trim();
    const port = Number(lport.value);
    if (!val) return toast("Indique ton IP (LHOST) : tun0 sur HTB", true);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return toast("LPORT invalide (1 à 65535)", true);
    go.disabled = true;
    try {
      const r = await api(`/api/workspaces/${ws}/revshell`, { method: "POST",
        body: { lhost: val, lport: port, os: osSel.value } });
      if (S.ws !== ws) return;
      RV.chain = r;
      chain.replaceChildren(...revshellChain(r));
      await refreshJobs();
      if (r.listener_job && S.ws === ws) await selectShell(r.listener_job);
      if (r.notes.length) toast(r.notes.join(" · "), true);
      else toast("Listener prêt : lance la commande sur la cible");
    } catch (e) { RV.chain = null; chain.replaceChildren(h("p", { class: "error" }, e.message)); }
    finally { go.disabled = false; }
  } }, "⚡ Tout préparer");
  // Ports des listeners qui attendent déjà : pratique quand plusieurs shells tournent
  const live = SH.list.filter((x) => x.alive && x.port);
  return h("div", { class: "panel" }, h("h3", {}, "Reverse shells"),
    h("div", { class: "row left" }, h("label", {}, "LHOST", lhost), h("label", {}, "LPORT", lport),
      h("label", {}, "Cible", osSel), go),
    h("p", { class: "muted small" }, "« Tout préparer » sert le payload, lance le listener et te donne la commande à exécuter sur la cible."),
    chain,
    live.length ? h("p", { class: "hint small" },
      `Listeners en écoute : ${live.map((x) => `${x.name} (port ${x.port})`).join(", ")}. `
      + "Chaque shell reçu devient une session à part dans la console.") : null,
    fold("payloads", "Ou un payload à copier, sans serveur ni listener lancés", () => list));
}

// ── Post-exploit : secrets de l'environnement du process compromis ────────────
const PE = { os: localStorage.getItem("chocopeos") || "linux" };

function secretsBlock() {
  const cmds = h("div");
  const shellLive = () => !!activeShell();      // session active (pas forcément celle affichée)
  const loadCmds = async () => {
    try {
      const { commands } = await api(`/api/postexploit/commands?os=${encodeURIComponent(PE.os)}`);
      cmds.replaceChildren(...commands.map((c) => h("div", { class: "shell" },
        h("div", { class: "card-head" }, h("strong", {}, c.label),
          shellLive() ? h("button", { class: "small", title: `Envoyer dans le shell actif (${activeShell().name})`,
            onclick: () => { const t = sendToShell(c.cmd + "\n"); if (t) toast(`Envoyé dans « ${t.name} »`); } }, "Lancer") : null,
          h("button", { class: "small ghost", onclick: () => copy(c.cmd) }, "Copier")),
        h("p", { class: "muted small" }, c.why),
        h("pre", { class: "preview" }, c.cmd))));
    } catch (e) { cmds.replaceChildren(h("p", { class: "error" }, e.message)); }
  };
  const osSeg = h("div", { class: "seg" });
  const drawOs = () => osSeg.replaceChildren(
    ...[["linux", "Linux"], ["windows", "Windows"]].map(([os, label]) =>
      h("button", { type: "button", class: `seg-btn${PE.os === os ? " active ctf" : ""}`,
        onclick: () => { PE.os = os; localStorage.setItem("chocopeos", os); drawOs(); loadCmds(); } }, label)));
  drawOs();
  loadCmds();
  onShells(cmds, loadCmds);

  // Analyse d'une sortie collée : extrait les secrets probables, masqués, enregistrables
  const input = h("textarea", { rows: 6, placeholder: "Colle ici la sortie de « env », un .env, un dump SQLite… ChocoScan en extrait les secrets." });
  const out = h("div");
  const addHostSoftware = async (item, btn) => {
    btn.disabled = true;
    try {
      await api(`/api/workspaces/${S.ws}/postexploit/host-software`, { method: "POST", body: item });
      toast(`${item.name} ${item.version} ajouté comme cible CVE`);
      await refreshState();
    } catch (e) { toast(e.message, true); btn.disabled = false; }
  };
  const scan = async () => {
    if (!input.value.trim()) { out.replaceChildren(h("p", { class: "muted" }, "Rien à analyser.")); return; }
    try {
      const { findings, creds, host_software } = await api("/api/postexploit/scan", { method: "POST", body: { text: input.value } });
      if (!findings.length && !host_software.length) { out.replaceChildren(h("p", { class: "muted" }, "Rien repéré dans ce texte.")); return; }
      out.replaceChildren(
        findings.length ? h("p", { class: "hint small" }, `${findings.length} secret(s) probable(s). Masqués ici ; vérifie avant d'enregistrer.`) : null,
        findings.length ? h("table", { class: "creds" }, h("tbody", {}, ...findings.map((f, i) => h("tr", {},
          h("td", {}, h("span", { class: "badge" }, f.kind)),
          h("td", {}, f.name ? h("code", {}, f.name) : h("span", { class: "muted" }, "—")),
          h("td", { class: "secret" }, h("code", { title: "Copier le secret en clair", onclick: () => copy(f.value) }, f.masked)),
          h("td", {}, h("button", { class: "ghost small", title: "Enregistrer dans les identifiants", onclick: () => saveCred(creds[i]).then(() => toast("Identifiant enregistré")) }, "Enregistrer")))))) : null,
        host_software.length ? h("p", { class: "hint small" }, "Logiciel reconnu (pas de port réseau scanné, juste la version lue) : ajoute-le comme cible pour chercher ses CVE.") : null,
        host_software.length ? h("table", { class: "creds" }, h("tbody", {}, ...host_software.map((sw) => h("tr", {},
          h("td", {}, h("strong", {}, sw.name)),
          h("td", {}, h("code", {}, sw.version)),
          h("td", {}, h("button", { class: "ghost small", title: "Ajouter comme cible CVE", onclick: (e) => addHostSoftware(sw, e.currentTarget) }, "Ajouter comme cible CVE")))))) : null);
    } catch (e) { out.replaceChildren(h("p", { class: "error" }, e.message)); }
  };

  return h("div", { class: "panel" }, h("h3", {}, "Secrets de l'environnement"),
    h("p", { class: "hint small" }, "Après un shell : lis l'environnement du process, les fichiers de config (.env, config.php…) et les bases SQLite (type langflow.db). Les commandes ne font que lire. « Lancer » les envoie dans le shell actif (barre « Shells » de la console, un clic pour changer de session)."),
    osSeg,
    cmds,
    h("h4", {}, "Analyser une sortie"),
    input,
    h("div", { class: "row left" }, h("button", { onclick: scan }, "Chercher les secrets")),
    out);
}

// ── Post-exploit : rapatrier un fichier de la cible par la console ────────────
function consoleText() { return allLines().map((l) => l.plain).join("\n"); }

function lootBlock() {
  const shellLive = () => !!activeShell();      // session active (pas forcément celle affichée)
  const path = h("input", { placeholder: "/var/www/app/langflow.db", class: "grow" });
  const cmdBox = h("div");
  const gen = async () => {
    if (!path.value.trim()) { cmdBox.replaceChildren(); return; }
    try {
      const g = await api(`/api/postexploit/grab-command?path=${encodeURIComponent(path.value)}&os=${encodeURIComponent(PE.os)}`);
      cmdBox.replaceChildren(h("div", { class: "shell" },
        h("div", { class: "card-head" }, h("strong", {}, g.name),
          shellLive() ? h("button", { class: "small", title: `Envoyer dans le shell actif (${activeShell().name})`,
            onclick: () => { const t = sendToShell(g.cmd + "\n"); if (t) { selectShell(t.id); toast(`Envoyé dans « ${t.name} » — attends le bloc puis « Récupérer »`); } } }, "Lancer") : null,
          h("button", { class: "small ghost", onclick: () => copy(g.cmd) }, "Copier")),
        h("pre", { class: "preview" }, g.cmd)));
    } catch (e) { cmdBox.replaceChildren(h("p", { class: "error" }, e.message)); }
  };
  path.oninput = () => { clearTimeout(path._t); path._t = setTimeout(gen, 300); };
  onShells(cmdBox, () => { if (path.value.trim()) gen(); });

  const result = h("div");
  const list = h("div");
  const refresh = async () => {
    try {
      const { files } = await api(`/api/workspaces/${S.ws}/loot`);
      list.replaceChildren(files.length
        ? h("table", { class: "creds" }, h("tbody", {}, ...files.map((f) => h("tr", {},
            h("td", {}, h("code", {}, f.name)),
            h("td", { class: "muted small" }, `${(f.size / 1024).toFixed(1)} Ko`),
            h("td", {}, h("button", { class: "ghost small", title: "Clé SSH, .zip ou base KeePass : ssh2john/zip2john/keepass2john + john", onclick: () => crackLoot(f) }, "Casser"),
              h("button", { class: "ghost small", onclick: () => dlLoot(f.name) }, "Télécharger"),
              h("button", { class: "ghost small", title: "Supprimer", onclick: async () => { await api(`/api/workspaces/${S.ws}/loot/file?file=${encodeURIComponent(f.name)}`, { method: "DELETE" }); refresh(); } }, "✕"))))))
        : h("p", { class: "muted small" }, "Aucun fichier rapatrié pour l'instant."));
    } catch (e) { list.replaceChildren(h("p", { class: "error" }, e.message)); }
  };
  const grab = async (text) => {
    if (!text.trim()) { result.replaceChildren(h("p", { class: "muted" }, "Rien à décoder : lance la commande dans le shell d'abord.")); return; }
    try {
      const { saved, errors } = await api(`/api/workspaces/${S.ws}/loot/grab`, { method: "POST", body: { text } });
      result.replaceChildren(
        ...saved.map((f) => h("p", { class: "hint small" }, `✓ ${f.name} (${(f.size / 1024).toFixed(1)} Ko) rangé dans loot/`)),
        ...errors.map((f) => h("p", { class: "error small" }, `✗ ${f.name} : ${f.error}`)));
      refresh();
    } catch (e) { result.replaceChildren(h("p", { class: "error" }, e.message)); }
  };
  const pasted = h("textarea", { rows: 4, placeholder: "…ou colle ici la sortie contenant le bloc (si le shell n'est pas dans cette console)." });
  refresh();

  return h("div", { class: "panel" }, h("h3", {}, "Rapatrier un fichier"),
    h("p", { class: "hint small" }, "Fait revenir un fichier de la cible (base SQLite, keytab, .env binaire) par la console du shell, sans ouvrir de port. La cible encode le fichier en base64 ; ChocoScan le décode et le range dans loot/. Pour des fichiers de quelques Mo au plus."),
    h("div", { class: "row left" }, h("label", { class: "grow" }, "Chemin sur la cible", path)),
    cmdBox,
    h("div", { class: "row left" },
      h("button", { onclick: () => grab(consoleText()), title: "Décode le bloc présent dans la console du shell sélectionné" }, "Récupérer depuis la console"),
      h("button", { class: "ghost", onclick: () => grab(pasted.value) }, "Décoder le texte collé")),
    pasted,
    result,
    h("h4", {}, "Fichiers rapatriés"),
    list);
}

async function dlLoot(name) {
  try {
    const res = await fetch(`/api/workspaces/${S.ws}/loot/file?file=${encodeURIComponent(name)}`, { headers: { "X-Token": TOKEN } });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || res.statusText);
    const blob = await res.blob();
    const a = h("a", { href: URL.createObjectURL(blob), download: name }); a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  } catch (e) { toast(e.message, true); }
}
