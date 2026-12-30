// Fenêtre de lancement d'un outil.
"use strict";

// ── Lancement d'un outil ──────────────────────────────────────────────────────
const LABELS = { hash_mode: "Mode hashcat (-m)", hashfile: "Fichier de hashes", wordlist_passwords: "Wordlist",
  wordlist_users: "Liste d'utilisateurs", wordlist_dirs: "Wordlist", wordlist_vhosts: "Wordlist", target: "Cible", url: "URL", domain: "Domaine", query: "Recherche", user: "Utilisateur",
  pseudo: "Pseudo à chercher", jwt: "Jeton JWT (eyJ…)", relay_port: "Port d'écoute chez toi", relay_to: "Vers (hôte:port)",
  fwd_port: "Port local", fwd_to: "Service visé depuis la cible (hôte:port)", remote_port: "Port ouvert sur la cible",
  back_to: "Renvoyé chez toi vers (hôte:port)", sam_file: "Fichier SAM", system_file: "Fichier SYSTEM",
  shadow_file: "Fichier shadow", systeminfo_file: "Sortie de systeminfo (fichier)",
  password: "Mot de passe", share: "Partage (vide = tous les partages lisibles)", community: "Communauté SNMP", lhost: "LHOST", lport: "LPORT", http_port: "Port HTTP",
  chisel_port: "Port chisel", ligolo_port: "Port d'écoute ligolo", socks_port: "Port SOCKS local", pivot_subnet: "Sous-réseau interne",
  wifi_iface: "Carte Wi-Fi", mon_iface: "Interface moniteur", bssid: "BSSID", channel: "Canal", essid: "ESSID",
  client: "Client (MAC)", capture: "Capture (.cap / .pcapng)", deauth_count: "Paquets de désauthentification",
  aws_profile: "Profil AWS", pacu_session: "Session Pacu", cloud_domain: "Domaine du client", cloud_keyword: "Mot-clé",
  cloud_tenant: "Tenant (ID ou domaine)", bucket: "Bucket S3",
  docker_port: "Port de l'API Docker", k8s_port: "Port de l'API Kubernetes", k8s_token: "Jeton de compte de service (vide = anonyme)",
  registry_port: "Port du registre Docker", tunnel_key: "Clé du tunnel reGeorg / Neo-reGeorg",
  osint_domain: "Domaine de l'organisation", github_org: "Organisation GitHub", email: "Adresse professionnelle",
  osint_hosts: "IP et noms du client (séparés par des virgules)", docs_dir: "Dossier des documents", company: "Entreprise (nom sur LinkedIn)",
  xl_format: "Format des comptes (CrossLinked)", loot_file: "Fichier (chemin sur ta machine)", page: "Page précise, avec ses paramètres (facultatif)", data: "Corps POST de la page (ip=127.0.0.1, facultatif)",
  kind: "Forcer le type (vide = détecter automatiquement ; nécessaire pour veracrypt)",
  net_iface: "Interface réseau (eth0, tun0…)", hash: "Hash NTLM (pass-the-hash : LM:NT, ou juste NT)",
  ad_group: "Groupe (ex. Exchange Windows Permissions)", ad_member: "Membre (utilisateur ou ordinateur)",
  smtp_port: "Port SMTP", mail_to: "Destinataire (une adresse de la cible)", mail_from: "Expéditeur", mail_subject: "Objet",
  mail_body: "Message (\\n pour aller à la ligne)", mail_file: "Fichier à joindre (chemin sur ta machine)",
  ssh_port: "Port SSH", ftp_port: "Port FTP", db_port: "Port MySQL", pg_port: "Port PostgreSQL", mssql_port: "Port MSSQL", vnc_port: "Port VNC",
  redis_port: "Port Redis", mongo_port: "Port MongoDB", rsync_port: "Port rsync", ssrf_port: "Port d'écoute chez toi", burp_proxy: "Proxy Burp",
  module: "Module rsync (« rsync (modules exposés) » les liste)", ssh_key: "Clé privée SSH (chemin sur ta machine)", peas_dir: "Dossier de linpeas et winPEAS",
  peas_file: "Sortie de linpeas (fichier)", war_path: "Fichier .war (chemin sur ta machine)", app_path: "Nom de l'application déployée",
  ca_name: "Autorité de certification (CA)", template: "Modèle de certificat", pfx_file: "Certificat .pfx (chemin sur ta machine)",
  form_url: "URL du formulaire d'envoi", field: "Nom du champ fichier", upload_dir: "Dossier des fichiers envoyés, si tu le connais (ex. uploads/)",
  fields: "Autres champs du formulaire (a=1&b=2, facultatif)" };

function defaultValue(v, tool = null) {
  const st = S.state;
  if (v === "wordlist_users" && st.user_count && !(tool && tool.id === "kerbrute-users")) return st.users_file;
  if (v === "wordlist_passwords" && st.osint_password_count) return st.osint_passwords_file;
  if (v === "target") return st.target;
  if (v === "domain") return st.domain;
  if (v === "url") return st.urls[0] || `http://${st.domain || st.target}`;
  if (v === "lhost") return st.lhost || S.lhost;
  if (v === "net_iface") return (((NET.info || {}).addresses || []).find((a) => a.ip === myIp()) || {}).iface || "";
  if (["bssid", "channel", "essid"].includes(v) && st.wifi_target) return st.wifi_target[v] || "";
  if (v === "capture" && (st.wifi_captures || []).length) return st.wifi_captures[st.wifi_captures.length - 1];
  if (["cloud_domain", "cloud_keyword", "cloud_tenant", "bucket", "pacu_session"].includes(v)) return cloudDefault(v, st);
  if (v === "osint_domain") return (st.osint_scope || []).find((e) => !e.startsWith("github.com/")) || st.domain || "";
  if (v === "docs_dir" || v === "osint_hosts" || v === "company") return S.osintDefaults ? S.osintDefaults[v] || "" : "";
  if (v === "github_org") { const g = (st.osint_scope || []).find((e) => e.startsWith("github.com/")); return g ? g.split("/")[1] : ""; }
  if (v === "email") {           // une adresse de personne (prenom.nom) plutôt que contact@
    const all = st.osint_emails || [];
    return (all.find((e) => /[._-]/.test(e.email.split("@")[0])) || all[0] || {}).email || "";
  }
  if (v === "mail_to") {         // une adresse trouvée, sinon un utilisateur connu chez lui
    const known = (st.osint_emails || [])[0], who = (st.users || [])[0];
    return known ? known.email : `${who ? who.name : "root"}@${st.domain || "localhost"}`;
  }
  if (v === "user" || v === "password") {     // le meilleur identifiant de l'onglet Identifiants
    const pw = st.creds.filter((c) => c.kind === "mot de passe" && c.user);
    const c = pw.find((x) => x.valid) || pw.find((x) => x.valid == null);
    if (c) return v === "user" ? c.user : c.secret;
  }
  return S.reg.defaults[v] ?? "";
}

// La commande morceau par morceau, pour apprendre ce qu'on lance. Replié ou déplié : on s'en souvient.
function drawExplain(parts) {
  const box = $("#run-explain");
  box.hidden = !(parts || []).length;
  box.open = localStorage.getItem("chocoexplain") === "1";
  box.querySelector("summary").onclick = () => localStorage.setItem("chocoexplain", box.open ? "0" : "1");
  box.querySelector("table").replaceChildren(...(parts || []).map((e) => h("tr", {},
    h("td", {}, h("code", {}, e.part)),
    h("td", {}, e.text || h("span", { class: "muted" }, "—")))));
}

const RUN_PREVIEW = { seq: 0 };     // aperçus de la fenêtre Lancer : numéro de la dernière demande
function runDialog(tool, prefill = {}) {
  const dlg = $("#dlg-run");
  $("#run-title").textContent = tool.name;
  $("#run-help").textContent = fillIp(tool.help);
  $("#run-error").textContent = "";
  $("#run-preview").textContent = ""; $("#run-go").disabled = true;   // pas la commande de l'outil précédent
  drawExplain([]); drawGuide(tool);
  const fields = tool.variables.map((v) => {
    const listId = `dl-${v}`;
    const input = h("input", { name: v, value: prefill[v] ?? defaultValue(v, tool), list: v === "url" ? listId : null,
      type: v === "password" ? "password" : "text", autocomplete: "off" });
    if (WL_VARS[v] && WL.data) return h("label", {}, LABELS[v] || v, wordlistField(v, input, () => preview()));
    return h("label", {}, LABELS[v] || v, input,
      v === "url" ? h("datalist", { id: listId }, S.state.urls.map((u) => h("option", { value: u }))) : null);
  });
  $("#run-fields").replaceChildren(...fields);
  const usable = S.state.creds.filter((c) => c.valid !== false && c.kind === "mot de passe");
  if (tool.variables.includes("user") && usable.length) {
    const pick = h("select", {}, h("option", { value: "" }, "— choisir —"),
      usable.map((c, i) => h("option", { value: i }, `${c.user || "(vide)"}${c.service ? " · " + c.service : ""}${c.valid ? " ✓" : ""}`)));
    pick.onchange = () => {
      const c = usable[pick.value]; if (!c) return;
      const f = $("#form-run").elements;
      if (f.user) f.user.value = c.user;
      if (f.password) f.password.value = c.secret;
      preview();
    };
    $("#run-fields").prepend(h("label", {}, "Utiliser un identifiant trouvé", pick));
  }
  // Pass-the-hash : un hash NTLM trouvé (secretsdump, DCSync…) se réutilise comme le mot de passe
  const usableHash = S.state.creds.filter((c) => c.valid !== false && c.kind === "hash NTLM");
  if (tool.variables.includes("hash") && usableHash.length) {
    const pickH = h("select", {}, h("option", { value: "" }, "— choisir —"),
      usableHash.map((c, i) => h("option", { value: i }, `${c.user || "(vide)"}${c.service ? " · " + c.service : ""}`)));
    pickH.onchange = () => {
      const c = usableHash[pickH.value]; if (!c) return;
      const f = $("#form-run").elements;
      if (f.user) f.user.value = c.user;
      if (f.hash) f.hash.value = c.secret;
      preview();
    };
    $("#run-fields").prepend(h("label", {}, "Utiliser un hash NTLM trouvé", pickH));
  }

  // Options cochables, mode CTF / réel, confirmation des outils bruyants
  const run = { opts: new Set(tool.options.filter((o) => o.default).map((o) => o.id)), mode: S.state.mode || "ctf", ok: false, force: false, tooFast: "" };
  const boxes = {};
  const optList = tool.options.map((o) => {
    const cb = h("input", { type: "checkbox", checked: run.opts.has(o.id) });
    boxes[o.id] = cb;
    cb.onchange = () => {
      if (o.group === "ext") run.extTouched = true;      // choix à la main : plus de case cochée d'office
      if (cb.checked) {
        for (const x of tool.options) if (o.group && x.group === o.group && x.id !== o.id) { run.opts.delete(x.id); boxes[x.id].checked = false; }
        run.opts.add(o.id);
      } else run.opts.delete(o.id);
      preview();
    };
    return h("label", { class: "chk opt", title: o.group ? "Une seule option de ce groupe à la fois" : "" }, cb,
      h("span", { class: "grow" }, o.label), o.root ? h("span", { class: "badge warn" }, "root") : null,
      h("code", { class: "small" }, o.args));
  });
  const extHint = h("p", { class: "muted small" });   // « Techno détectée : Microsoft IIS → extensions ASP.NET »
  const modeBox = h("div", { class: "seg" });
  const confirm = h("label", { class: "chk noisy-confirm" }, h("input", { type: "checkbox", onchange: (e) => { run.force = e.target.checked; updateGo(); } }), h("span", {}));
  const mustConfirm = () => (tool.noisy && QUIET.has(run.mode)) || !!run.tooFast;   // bruyant, ou débit du programme non tenu
  const drawConfirm = () => {
    confirm.hidden = !mustConfirm();
    confirm.lastChild.textContent = [tool.noisy && QUIET.has(run.mode) ? `${tool.name} est bruyant (IDS, logs, blocage possible).` : "",
      run.tooFast, "Je confirme le lancer dans ce mode."].filter(Boolean).join(" ");
  };
  const drawMode = () => {
    modeBox.replaceChildren(...Object.keys(MODE_BTN).map((m) => h("button", { type: "button", class: `seg-btn${m === run.mode ? " active " + m : ""}`,
      title: MODE_HELP[m], onclick: () => { run.mode = m; drawMode(); preview(); } }, MODE_BTN[m])));
    drawConfirm();
    updateGo();
  };
  $("#run-opts").replaceChildren(
    tool.options.length ? h("fieldset", { class: "opts" }, h("legend", {}, "Options"), optList, extHint) : "",
    h("div", { class: "row left mode-row" }, h("span", { class: "muted small" }, "Mode"), modeBox,
      h("span", { class: "muted small grow" }, Object.keys(tool.modes).length ? "" : "(aucun réglage de vitesse pour cet outil)")),
    confirm);

  function updateGo() {
    $("#run-go").disabled = !run.ok || (mustConfirm() && !run.force)
      || !!$("#dlg-run .wl-busy");         // wordlist en cours de téléchargement
  }
  const values = () => Object.fromEntries(new FormData($("#form-run")).entries());
  const body = (extra = {}) => ({ tool: tool.id, values: values(), options: [...run.opts], mode: run.mode, force: run.force, ...extra });
  let timer;
  async function preview() {
    // Seule la dernière demande compte : une réponse en retard (outil précédent, ou frappe
    // précédente) écrasait sinon la commande, l'erreur et le bouton Lancer de la fenêtre ouverte.
    const seq = ++RUN_PREVIEW.seq;
    try {
      const r = await api(`/api/workspaces/${S.ws}/jobs`, { method: "POST", body: body({ preview: true }) });
      if (seq !== RUN_PREVIEW.seq) return;
      const sg = r.suggest;
      if (sg && !run.extTouched && boxes[sg.option] && !run.opts.has(sg.option)) {
        for (const x of tool.options) if (x.group === sg.group) { run.opts.delete(x.id); boxes[x.id].checked = false; }
        run.opts.add(sg.option); boxes[sg.option].checked = true;
        extHint.textContent = sg.reason;
        return preview();                 // la commande affichée doit avoir les bonnes extensions
      }
      extHint.textContent = sg && run.opts.has(sg.option) ? sg.reason : "";
      const empty = r.empty.map((v) => LABELS[v] || v);
      $("#run-preview").textContent = r.command; run.ok = !empty.length;
      drawExplain(r.explain);
      if ((r.too_fast || "") !== run.tooFast) {      // nouvelle raison : il faut reconfirmer
        run.tooFast = r.too_fast || ""; run.force = false; confirm.firstChild.checked = false;
      }
      drawConfirm();
      // une wordlist connue absente est déjà signalée sous son champ, avec le bouton ⬇
      $("#run-error").textContent = empty.length ? `À remplir : ${empty.join(", ")}`
        : $("#dlg-run .wl-hint.warn-text, #dlg-run .wl-busy") ? "" : (r.warnings || []).join(" ");
    } catch (e) {
      if (seq !== RUN_PREVIEW.seq) return;
      $("#run-preview").textContent = ""; $("#run-error").textContent = e.message; run.ok = false;
      drawExplain([]);
    }
    updateGo();
  }
  $("#run-fields").oninput = () => { clearTimeout(timer); timer = setTimeout(preview, 250); };
  const query = $("#run-fields input[name=query]");
  if (query) {                          // les logiciels trouvés, avec leur nom dans Exploit-DB (« Samba », pas « Samba smbd »)
    query.setAttribute("list", "dl-query");
    api(`/api/workspaces/${S.ws}/exploit-queries`).then(({ queries }) => {
      if (!query.isConnected) return;   // fenêtre déjà rouverte pour un autre outil
      query.after(h("datalist", { id: "dl-query" }, queries.map((q) => h("option", { value: q }))));
      if (queries.length && !query.value) { query.value = queries[0]; preview(); }
    }).catch(() => {});                 // champ vide : à remplir soi-même
  }
  drawMode();
  preview();
  dlg.returnValue = "";
  dlg.showModal();
  dlg.onclose = async () => {
    if (dlg.returnValue !== "ok") return;
    const ws = S.ws;
    try {
      const job = await api(`/api/workspaces/${ws}/jobs`, { method: "POST", body: body() });
      if (S.ws !== ws) return;
      await refreshJobs(); selectJob(job.id);
    } catch (e) { toast(e.message, true); }
  };
}
