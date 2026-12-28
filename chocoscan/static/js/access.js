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
      out.replaceChildren(...[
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
          h("td", {}, h("button", { class: "ghost small", title: "Ajouter comme cible CVE", onclick: (e) => addHostSoftware(sw, e.currentTarget) }, "Ajouter comme cible CVE")))))) : null].filter(Boolean));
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
            h("td", {}, h("button", { class: "small", title: "Ce qu'il est et ce qu'il cache : capture réseau, image, programme, archive… Lu, jamais exécuté", onclick: () => scanLoot(f) }, "Analyser"),
              h("button", { class: "ghost small", title: "Clé SSH, .zip ou base KeePass : ssh2john/zip2john/keepass2john + john", onclick: () => crackLoot(f) }, "Casser"),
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
  const fileIn = h("input", { type: "file", multiple: true, hidden: true });
  const drop = h("div", { class: "hub-drop", title: "Glisse un fichier ici, ou clique", onclick: () => fileIn.click() },
    "Glisse ici un fichier de ta machine (capture réseau, image, programme d'un challenge…), ou clique pour le choisir.");
  const upload = async (picked) => {
    for (const f of [...picked]) {
      try {
        const r = await fetch(`/api/workspaces/${S.ws}/loot/upload?filename=${encodeURIComponent(f.name)}`,
          { method: "POST", headers: { "X-Token": TOKEN }, body: f });
        const data = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(data.detail || `HTTP ${r.status}`);
        toast(`Ajouté : ${data.name}. Clique sur « Analyser »`);
      } catch (e) { toast(`${f.name} : ${e.message}`, true); }
    }
    refresh();
  };
  fileIn.onchange = () => { upload(fileIn.files); fileIn.value = ""; };
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("drag"); };
  drop.ondragleave = () => drop.classList.remove("drag");
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("drag"); upload(e.dataTransfer.files); };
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
    h("h4", {}, "Fichiers rapatriés ou déposés"),
    drop, fileIn, list, findingsBlock(["fichier"]));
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

// ── Firefox : déchiffrer un profil (key4.db/logins.json, key3.db/signons.sqlite) ──────────────
// Le mot de passe et le résultat survivent à un rafraîchissement (un job qui se termine
// redessine tout l'onglet), comme RV pour les reverse shells.
const KIND_LABEL = { key4: "profil récent", key3: "vieux profil", logins_json: "profil récent", signons_sqlite: "vieux profil" };
const FX = { ws: "", key: "", logins: "", password: "", result: null, authError: null, show: new Set() };

function firefoxBlock() {
  if (FX.ws !== S.ws) Object.assign(FX, { ws: S.ws, key: "", logins: "", password: "", result: null, authError: null, show: new Set() });
  const body = h("div", { class: "muted small" }, "Recherche de profils Firefox dans le butin…");

  const load = async () => {
    try {
      const { files } = await api(`/api/workspaces/${S.ws}/firefox/profiles`);
      const keys = [...files.key4.map((f) => ({ ...f, kind: "key4" })), ...files.key3.map((f) => ({ ...f, kind: "key3" }))];
      const logins = [...files.logins_json.map((f) => ({ ...f, kind: "logins_json" })), ...files.signons_sqlite.map((f) => ({ ...f, kind: "signons_sqlite" }))];
      if (!keys.length || !logins.length) {
        body.replaceChildren(h("p", { class: "muted small" },
          "Aucun profil Firefox détecté dans le butin pour l'instant. Rapatrie key4.db + logins.json (profil récent) "
          + "ou key3.db + signons.sqlite (vieux profil) via « Rapatrier un fichier » ci-dessus."));
        return;
      }
      if (!keys.some((k) => k.name === FX.key)) FX.key = keys[0].name;
      if (!logins.some((l) => l.name === FX.logins)) FX.logins = logins[0].name;
      body.replaceChildren(form(keys, logins));
    } catch (e) { body.replaceChildren(h("p", { class: "error" }, e.message)); }
  };

  function form(keys, logins) {
    const keySel = h("select", {}, keys.map((k) => h("option", { value: k.name, selected: k.name === FX.key }, `${k.name} (${KIND_LABEL[k.kind]})`)));
    keySel.onchange = () => { FX.key = keySel.value; };
    const loginsSel = h("select", {}, logins.map((l) => h("option", { value: l.name, selected: l.name === FX.logins }, `${l.name} (${KIND_LABEL[l.kind]})`)));
    loginsSel.onchange = () => { FX.logins = loginsSel.value; };
    const existingPw = (S.state.creds || []).find((c) => c.service === "firefox" && c.kind === "mot de passe");
    if (!FX.password && existingPw) FX.password = existingPw.secret;
    const pwInput = h("input", { type: "password", placeholder: "Primary Password (vide si aucun)", value: FX.password });
    pwInput.oninput = () => { FX.password = pwInput.value; };
    const pwHint = h("div");
    const resultBox = h("div");

    const showHint = () => {
      const msg = FX.authError === "wrong" ? h("p", { class: "error small" }, "Primary Password incorrect.")
        : FX.authError === "needs" ? h("p", { class: "hint small" }, "Ce profil est protégé par un Primary Password. Saisis-le, ou casse-le avec une wordlist ci-dessous.")
        : null;
      pwHint.replaceChildren(...(msg ? [msg] : []));
    };
    showHint();

    const toggleShow = (i) => { FX.show.has(i) ? FX.show.delete(i) : FX.show.add(i); showResult(); };
    const rowFor = (l, i) => h("tr", {},
      h("td", {}, h("code", {}, l.hostname || "—")),
      ...(l.error
        ? [h("td", { class: "error small", colspan: "2" }, l.error)]
        : [h("td", {}, l.user || h("span", { class: "muted" }, "(vide)")),
           h("td", { class: "secret" },
             h("code", { onclick: () => toggleShow(i), title: "Afficher / masquer" },
               FX.show.has(i) ? l.password : "•".repeat(8)))]));

    const showResult = () => {
      if (!FX.result) { resultBox.replaceChildren(); return; }
      resultBox.replaceChildren(FX.result.length
        ? h("table", { class: "creds" }, h("tbody", {}, ...FX.result.map(rowFor)))
        : h("p", { class: "muted small" }, "Aucun identifiant dans ce profil."));
    };
    showResult();

    const go = h("button", { onclick: async () => {
      go.disabled = true;
      try {
        const r = await api(`/api/workspaces/${S.ws}/firefox/decrypt`, { method: "POST",
          body: { key: FX.key, logins: FX.logins, password: FX.password } });
        FX.authError = null; FX.result = r.logins; FX.show = new Set();
        toast(`${r.added} identifiant(s) ajouté(s) aux identifiants, résultat rangé dans butin/${r.saved_as}`);
      } catch (e) {
        FX.authError = /mot de passe principal/.test(e.message) ? (FX.password.trim() ? "wrong" : "needs") : null;
        if (!FX.authError) toast(e.message, true);
      }
      go.disabled = false; showHint(); showResult();
    } }, "Déchiffrer");

    const crackBtn = h("button", { class: "ghost", onclick: () => {
      const tool = S.reg.tools.find((t) => t.id === "firefox-crack");
      if (!tool) return toast("Outil firefox-crack introuvable", true);
      runDialog(tool, { loot_file: keys.find((k) => k.name === FX.key).path });
    } }, "Casser avec une wordlist");

    return h("div", {},
      h("div", { class: "row left" }, h("label", {}, "Fichier clé (key4.db / key3.db)", keySel)),
      h("div", { class: "row left" }, h("label", {}, "Identifiants (logins.json / signons.sqlite)", loginsSel)),
      h("div", { class: "row left" }, h("label", { class: "grow" }, "Primary Password", pwInput), go, crackBtn),
      pwHint, resultBox);
  }

  load();
  return h("div", { class: "panel" }, h("h3", {}, "Déchiffrer un profil Firefox"),
    h("p", { class: "hint small" }, "Déchiffre directement ici un profil Firefox rapatrié dans le butin (key4.db récent "
      + "ou key3.db ancien) : plus besoin d'un autre shell ni d'outils comme firefox_decrypt. Identifiants trouvés ajoutés tout seuls."),
    body);
}

// ── KeePass : ouvrir une base .kdbx (mot de passe déjà cassé par crack-file, ou connu) ────────
const KP = { ws: "", file: "", password: "", result: null, authError: null, show: new Set() };

function keepassBlock() {
  if (KP.ws !== S.ws) Object.assign(KP, { ws: S.ws, file: "", password: "", result: null, authError: null, show: new Set() });
  const body = h("div", { class: "muted small" }, "Recherche de bases KeePass dans le butin…");

  const load = async () => {
    try {
      const { files } = await api(`/api/workspaces/${S.ws}/keepass/files`);
      if (!files.length) {
        body.replaceChildren(h("p", { class: "muted small" },
          "Aucune base KeePass (.kdbx) détectée dans le butin pour l'instant. Rapatrie-la via « Rapatrier un fichier » ci-dessus, "
          + "puis si besoin casse son mot de passe maître dans Rapatrier un fichier (keepass2john + john)."));
        return;
      }
      if (!files.some((f) => f.name === KP.file)) KP.file = files[0].name;
      body.replaceChildren(form(files));
    } catch (e) { body.replaceChildren(h("p", { class: "error" }, e.message)); }
  };

  function form(files) {
    const fileSel = h("select", {}, files.map((f) => h("option", { value: f.name, selected: f.name === KP.file }, f.name)));
    const pwInput = h("input", { type: "password", placeholder: "Mot de passe maître" });
    fileSel.onchange = () => { KP.file = fileSel.value; KP.password = ""; fillPw(); };
    const fillPw = () => {
      const known = (S.state.creds || []).find((c) => c.service === KP.file && c.kind === "mot de passe");
      if (!KP.password && known) KP.password = known.secret;
      pwInput.value = KP.password;
    };
    fillPw();
    pwInput.oninput = () => { KP.password = pwInput.value; };
    const pwHint = h("div");
    const resultBox = h("div");

    const showHint = () => {
      const msg = KP.authError === "wrong" ? h("p", { class: "error small" }, "Mot de passe maître incorrect.")
        : KP.authError === "needs" ? h("p", { class: "hint small" }, "Cette base est protégée par un mot de passe maître. Saisis-le, "
            + "ou casse-le avec une wordlist dans Rapatrier un fichier (keepass2john + john).")
        : null;
      pwHint.replaceChildren(...(msg ? [msg] : []));
    };
    showHint();

    const toggleShow = (i) => { KP.show.has(i) ? KP.show.delete(i) : KP.show.add(i); showResult(); };
    const rowFor = (e, i) => h("tr", {},
      h("td", {}, e.title || h("span", { class: "muted" }, "(sans titre)")),
      h("td", {}, e.user || h("span", { class: "muted" }, "(vide)")),
      h("td", { class: "secret" },
        h("code", { onclick: () => toggleShow(i), title: "Afficher / masquer" },
          KP.show.has(i) ? e.password : "•".repeat(8))),
      h("td", { class: "muted small" }, e.url || ""));

    const showResult = () => {
      if (!KP.result) { resultBox.replaceChildren(); return; }
      resultBox.replaceChildren(KP.result.length
        ? h("table", { class: "creds" }, h("tbody", {}, ...KP.result.map(rowFor)))
        : h("p", { class: "muted small" }, "Base ouverte, mais aucune entrée dedans."));
    };
    showResult();

    const go = h("button", { onclick: async () => {
      go.disabled = true;
      try {
        const r = await api(`/api/workspaces/${S.ws}/keepass/open`, { method: "POST",
          body: { file: KP.file, password: KP.password } });
        KP.authError = null; KP.result = r.entries; KP.show = new Set();
        toast(`${r.added} identifiant(s) ajouté(s) aux identifiants, résultat rangé dans butin/${r.saved_as}`);
      } catch (e) {
        KP.authError = /cette base KeePass/.test(e.message) ? (KP.password.trim() ? "wrong" : "needs") : null;
        if (!KP.authError) toast(e.message, true);
      }
      go.disabled = false; showHint(); showResult();
    } }, "Ouvrir");

    return h("div", {},
      h("div", { class: "row left" }, h("label", {}, "Base (.kdbx)", fileSel)),
      h("div", { class: "row left" }, h("label", { class: "grow" }, "Mot de passe maître", pwInput), go),
      pwHint, resultBox);
  }

  load();
  return h("div", { class: "panel" }, h("h3", {}, "Ouvrir une base KeePass"),
    h("p", { class: "hint small" }, "Ouvre directement ici une base KeePass (.kdbx, formats 3.1 et 4) rapatriée dans le butin, une fois son "
      + "mot de passe maître connu ou cassé : plus besoin de réinstaller KeePass. Identifiants trouvés ajoutés tout seuls. "
      + "Fichier de clé, compte Windows et chiffrement Twofish ne sont pas gérés."),
    body);
}

// ── Chrome/Chromium/Edge/Brave : « Login Data », cas Linux sans trousseau, hors ligne ─────────
const CH = { ws: "", file: "", result: null, show: new Set() };

function chromeBlock() {
  if (CH.ws !== S.ws) Object.assign(CH, { ws: S.ws, file: "", result: null, show: new Set() });
  const body = h("div", { class: "muted small" }, "Recherche de fichiers « Login Data » dans le butin…");

  const load = async () => {
    try {
      const { files } = await api(`/api/workspaces/${S.ws}/chrome/files`);
      if (!files.length) {
        body.replaceChildren(h("p", { class: "muted small" },
          "Aucun fichier « Login Data » détecté dans le butin pour l'instant. Rapatrie-le (profil Chrome/Chromium/Edge/Brave, "
          + "fichier « Default/Login Data ») via « Rapatrier un fichier » ci-dessus."));
        return;
      }
      if (!files.some((f) => f.name === CH.file)) CH.file = files[0].name;
      body.replaceChildren(form(files));
    } catch (e) { body.replaceChildren(h("p", { class: "error" }, e.message)); }
  };

  function form(files) {
    const fileSel = h("select", {}, files.map((f) => h("option", { value: f.name, selected: f.name === CH.file }, f.name)));
    fileSel.onchange = () => { CH.file = fileSel.value; };
    const resultBox = h("div");

    const toggleShow = (i) => { CH.show.has(i) ? CH.show.delete(i) : CH.show.add(i); showResult(); };
    const rowFor = (l, i) => h("tr", {},
      h("td", {}, h("code", {}, l.url || "—")),
      ...(l.error
        ? [h("td", { class: "error small", colspan: "2" }, l.error)]
        : [h("td", {}, l.user || h("span", { class: "muted" }, "(vide)")),
           h("td", { class: "secret" },
             h("code", { onclick: () => toggleShow(i), title: "Afficher / masquer" },
               CH.show.has(i) ? l.password : "•".repeat(8)))]));

    const showResult = () => {
      if (!CH.result) { resultBox.replaceChildren(); return; }
      resultBox.replaceChildren(CH.result.length
        ? h("table", { class: "creds" }, h("tbody", {}, ...CH.result.map(rowFor)))
        : h("p", { class: "muted small" }, "Aucun identifiant dans ce fichier."));
    };
    showResult();

    const go = h("button", { onclick: async () => {
      go.disabled = true;
      try {
        const r = await api(`/api/workspaces/${S.ws}/chrome/decrypt`, { method: "POST", body: { file: CH.file } });
        CH.result = r.logins; CH.show = new Set();
        toast(`${r.added} identifiant(s) ajouté(s) aux identifiants, résultat rangé dans butin/${r.saved_as}`);
      } catch (e) { toast(e.message, true); }
      go.disabled = false; showResult();
    } }, "Déchiffrer");

    return h("div", {},
      h("div", { class: "row left" }, h("label", { class: "grow" }, "Fichier (Login Data)", fileSel), go),
      resultBox);
  }

  load();
  return h("div", { class: "panel" }, h("h3", {}, "Déchiffrer des mots de passe Chrome/Chromium"),
    h("p", { class: "hint small" }, "Déchiffre directement ici un fichier « Login Data » Chrome/Chromium/Edge/Brave rapatrié dans le "
      + "butin — seulement si le navigateur tournait sous Linux SANS trousseau de bureau déverrouillé (cas fréquent sur une machine "
      + "HTB/CTF) : la clé est alors fixe, pas de mot de passe à fournir. Windows (DPAPI), macOS (Keychain) et Linux avec un trousseau "
      + "déverrouillé ne sont pas gérés (accès direct à la machine cible nécessaire, hors sujet ici). Identifiants trouvés ajoutés tout seuls."),
    body);
}
