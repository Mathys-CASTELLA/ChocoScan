// Identifiants et utilisateurs trouvés.
"use strict";

// Service nmap -> outil de mots de passe par défaut (variable de port à préremplir).
const DEFAULTCREDS_BY_SERVICE = {
  ssh: { tool: "defaultcreds-ssh", port: "ssh_port" },
  ftp: { tool: "defaultcreds-ftp", port: "ftp_port" }, "ftp-data": { tool: "defaultcreds-ftp", port: "ftp_port" },
  mysql: { tool: "defaultcreds-mysql", port: "db_port" },
  postgresql: { tool: "defaultcreds-postgres", port: "pg_port" },
  "ms-sql-s": { tool: "defaultcreds-mssql", port: "mssql_port" }, "ms-sql2000": { tool: "defaultcreds-mssql", port: "mssql_port" },
  vnc: { tool: "defaultcreds-vnc", port: "vnc_port" },
  redis: { tool: "defaultcreds-redis", port: "redis_port" },
};

// Bouton « mots de passe par défaut », si ce service en a une liste connue (pas une
// attaque par force brute : une petite liste de classiques, cf. chocoscan/defaultcreds.py).
function defaultCredsButton(s) {
  const prod = `${s.product || ""} ${s.name || ""}`.toLowerCase();
  if (prod.includes("tomcat") || prod.includes("coyote")) {
    const tool = S.reg.tools.find((t) => t.id === "defaultcreds-tomcat");
    if (!tool) return null;
    return h("button", { class: "ghost small", title: "Essayer les identifiants par défaut du Tomcat Manager (tomcat:s3cret, admin:admin…)",
      onclick: () => runDialog(tool, { url: `http://${s.host}:${s.port}/manager/html` }) }, "🔑 Défaut");
  }
  const kind = DEFAULTCREDS_BY_SERVICE[(s.name || "").toLowerCase()];
  if (!kind) return null;
  const tool = S.reg.tools.find((t) => t.id === kind.tool);
  if (!tool) return null;
  return h("button", { class: "ghost small", title: "Essayer une petite liste de mots de passe par défaut connus pour ce service",
    onclick: () => runDialog(tool, { target: s.host, [kind.port]: String(s.port) }) }, "🔑 Défaut");
}

// ── Identifiants ──────────────────────────────────────────────────────────────
const KINDS = ["mot de passe", "hash NTLM", "hash AS-REP", "hash Kerberoast", "hash NetNTLMv2", "hash", "clé SSH", "clé AWS", "token", "autre"];

const ACCESS_LABEL = { admin: "administrateur", ok: "ouvert", partial: "mdp bon, refusé", change: "à changer", no: "refusé", locked: "verrouillé" };
function accessBadges(c) {
  const entries = Object.entries(c.access || {});
  if (!entries.length) return null;
  return h("div", { class: "access-badges" }, entries.map(([where, r]) =>
    h("span", { class: `badge access-r access-r-${r}`, title: ACCESS_LABEL[r] || r }, where)));
}

async function testEverywhere(c) {
  const pb = S.reg.playbooks.find((p) => p.id === "reuse-creds");
  if (!pb) return toast("Playbook « reuse-creds » introuvable", true);
  if (running()) return toast("Un playbook tourne déjà", true);
  try {
    const run = await api(`/api/workspaces/${S.ws}/playbooks/reuse-creds?cred_id=${encodeURIComponent(c.id)}`, { method: "POST" });
    upsertRun(run); toast("Test lancé, voir l'avancement dans les playbooks"); goTab("playbooks");
  } catch (e) { toast(e.message, true); }
}

async function crackCred(c, all = false) {
  try {
    const r = await api(`/api/workspaces/${S.ws}/creds/${c.id}/hashfile`, { method: "POST", body: { all } });
    const toolId = r.mode ? "hashcat" : "john-hash";
    const tool = S.reg.tools.find((t) => t.id === toolId);
    if (!tool) return toast(`Outil ${toolId} introuvable`, true);
    toast(r.mode ? `${r.label} : hashcat -m ${r.mode}${r.count > 1 ? ` (${r.count} hashes)` : ""}`
                 : `${r.label} : pas de mode hashcat pour ce hash, john avec une wordlist`);
    if (!tool.installed) toast(`${tool.needs} n'est pas installé : la commande reste copiable`, true);
    runDialog(tool, r.mode ? { hash_mode: r.mode, hashfile: r.path } : { hashfile: r.path });
  } catch (e) { toast(e.message, true); }
}

function crackLoot(f) {
  const tool = S.reg.tools.find((t) => t.id === "crack-file");
  if (!tool) return toast("Outil crack-file introuvable", true);
  if (!tool.installed) toast("john n'est pas installé : la commande reste copiable", true);
  runDialog(tool, { loot_file: f.path });
}

function scanLoot(f) {
  const tool = S.reg.tools.find((t) => t.id === "file-scan");
  if (!tool) return toast("Outil file-scan introuvable", true);
  runDialog(tool, { loot_file: f.path });
}
const CR = { edit: null, show: new Set() };

async function saveCred(body) {
  try { await api(`/api/workspaces/${S.ws}/creds`, { method: "POST", body }); CR.edit = null; await refreshState(); }
  catch (e) { toast(e.message, true); }
}

async function download(path, filename) {
  try {
    const data = await api(path);
    const txt = typeof data === "string" ? data : JSON.stringify(data, null, 2);
    triggerBlobDownload(new Blob([txt], { type: typeof data === "string" ? "text/plain" : "application/json" }), filename);
  } catch (e) { toast(e.message, true); }
}

function credForm(c = {}) {
  const makeSecret = (isKey, val) => isKey
    ? h("textarea", { rows: 4, class: "mono", placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----\n…", spellcheck: "false" }, val)
    : h("input", { value: val, placeholder: "mot de passe, hash, clé…", autocomplete: "off", spellcheck: "false" });
  const kindSel = h("select", {}, KINDS.map((k) => h("option", { value: k, selected: k === (c.kind || "mot de passe") }, k)));
  const f = {
    user: h("input", { value: c.user || "", placeholder: "admin, CORP\\jdoe", autocomplete: "off" }),
    secret: makeSecret((c.kind || "") === "clé SSH", c.secret || ""),
    kind: kindSel,
    service: h("input", { value: c.service || "", placeholder: "ssh, smb, web…" }),
    source: h("input", { value: c.source || "", placeholder: "config.php, kerberoast…" }),
  };
  const secretWrap = h("label", { class: "grow" }, "Secret", f.secret);
  kindSel.oninput = () => {
    const wantKey = kindSel.value === "clé SSH";
    const isArea = f.secret.tagName === "TEXTAREA";
    if (wantKey !== isArea) {
      const next = makeSecret(wantKey, f.secret.value);
      next._base = f.secret._base;               // un secret déjà tapé reste une saisie non enregistrée
      f.secret.replaceWith(next);
      f.secret = next;
    }
  };
  const submit = (e) => {
    e.preventDefault();
    saveCred({ id: c.id || "", user: f.user.value.trim(), secret: f.secret.value, kind: f.kind.value,
      service: f.service.value.trim(), source: f.source.value.trim(), valid: c.valid ?? null, note: c.note || "" });
  };
  return h("form", { class: "cred-form", onsubmit: submit },
    h("label", {}, "Utilisateur", f.user), secretWrap,
    h("label", {}, "Type", f.kind), h("label", {}, "Service", f.service), h("label", {}, "Trouvé dans", f.source),
    h("button", { type: "submit" }, c.id ? "Enregistrer" : "Ajouter"),
    c.id ? h("button", { type: "button", class: "ghost", onclick: () => { CR.edit = null; render(); } }, "Annuler") : null);
}

async function openSshKey(c) {
  const tool = S.reg.tools.find((t) => t.id === "ssh-key");
  if (!tool) return toast("Outil « ssh-key » introuvable", true);
  try {
    const r = await api(`/api/workspaces/${S.ws}/creds/${c.id}/keyfile`, { method: "POST" });
    runDialog(tool, { user: c.user || "", ssh_key: r.path });
  } catch (e) { toast(e.message, true); }
}

function openCredTool(toolId, extra) {
  const tool = S.reg.tools.find((t) => t.id === toolId);
  if (!tool) return toast(`Outil « ${toolId} » introuvable`, true);
  runDialog(tool, extra);
}

function credsBlock() {
  const st = S.state;
  const creds = st.creds;
  const setValid = (c, v) => saveCred({ ...c, valid: v });
  const del = async (c) => {
    if (!confirmInline(c)) return;
    await api(`/api/workspaces/${S.ws}/creds/${c.id}`, { method: "DELETE" }); await refreshState();
  };
  const masked = (c) => (!c.secret ? "" : (CR.show.has(c.id) || c.kind === "autre" ? c.secret : "•".repeat(8)));
  const rows = creds.map((c) => CR.edit === c.id
    ? h("tr", {}, h("td", { colspan: 7 }, credForm(c)))
    : h("tr", { class: c.valid === false ? "cred-bad" : "" },
        h("td", {}, h("code", {}, c.user || "—"), c.user ? h("button", { class: "ghost small", title: "Copier l'utilisateur", onclick: () => copy(c.user) }, "⧉") : null),
        h("td", { class: "secret" }, h("code", { onclick: () => { CR.show.has(c.id) ? CR.show.delete(c.id) : CR.show.add(c.id); render(); }, title: "Afficher / masquer" }, masked(c) || "—"),
          c.secret ? h("button", { class: "ghost small", title: "Copier le secret", onclick: () => copy(c.secret) }, "⧉") : null),
        h("td", {}, h("span", { class: "badge" }, c.kind)),
        h("td", {}, c.service, accessBadges(c)), h("td", { class: "muted small" }, c.source,
          c.note ? h("div", { class: c.note.includes("cassé") ? "cracked" : "" }, c.note) : null),
        h("td", {}, h("select", { class: `valid v-${String(c.valid)}`, onchange: (e) => setValid(c, { "true": true, "false": false }[e.target.value] ?? null) },
          [[null, "pas testé"], [true, "valide"], [false, "invalide"]].map(([v, l]) => h("option", { value: String(v), selected: v === c.valid }, l)))),
        h("td", { class: "nowrap" },
          c.kind === "clé SSH" && c.secret ? h("button", { class: "small", title: "Écrire la clé (chmod 600) et ouvrir SSH", onclick: () => openSshKey(c) }, "SSH 🔑") : null,
          c.kind === "mot de passe" && c.valid !== false && c.user ? h("button", { class: "ghost small", title: "Ouvrir une session SSH interactive", onclick: () => openCredTool("ssh-client", { user: c.user }) }, "SSH") : null,
          c.kind === "mot de passe" && c.valid !== false && c.user ? h("button", { class: "ghost small", title: "Ouvrir une session Evil-WinRM", onclick: () => openCredTool("evil-winrm", { user: c.user, password: c.secret }) }, "WinRM") : null,
          (c.kind === "mot de passe" || c.kind === "hash NTLM") && c.user && c.valid !== false ? h("button", { class: "ghost small", title: "Tester cet identifiant sur chaque service ouvert (SMB, WinRM, LDAP, MSSQL, RDP, SSH, FTP)", onclick: () => testEverywhere(c) }, "Tester partout") : null,
          c.kind === "mot de passe" && c.user ? h("button", { class: "ghost small", title: "Ouvrir le Repeater avec cet identifiant en Basic Auth",
            onclick: () => repeaterDialog({ ...(REP.ws === S.ws ? REP.cur : null), basicAuthUser: c.user, basicAuthPassword: c.secret }) }, "Basic Auth") : null,
          c.kind.includes("hash") ? h("button", { class: "small crack", title: "Casser avec hashcat (mode détecté)", onclick: () => crackCred(c) }, "Casser") : null,
          h("button", { class: "ghost small", title: "Copier utilisateur:secret", onclick: () => copy(`${c.user}:${c.secret}`) }, "u:s"),
          h("button", { class: "ghost small", title: "Modifier", onclick: () => { CR.edit = c.id; render(); } }, "✎"),
          h("button", { class: "ghost small danger-text", title: "Supprimer (2 clics)", onclick: () => del(c) }, "✕"))));

  const hashes = creds.some((c) => c.kind.includes("hash"));
  const exportBar = h("div", { class: "row left" },
    h("button", { class: "ghost small", onclick: () => download(`/api/workspaces/${S.ws}/creds/users.txt`, "users.txt") }, "users.txt"),
    h("button", { class: "ghost small", onclick: () => download(`/api/workspaces/${S.ws}/creds/passwords.txt`, "passwords.txt") }, "passwords.txt"),
    hashes ? h("button", { class: "ghost small", onclick: () => download(`/api/workspaces/${S.ws}/creds/hashes.txt`, "hashes.txt") }, "hashes.txt") : null,
    ...[...new Set(creds.filter((c) => c.kind.includes("hash") && !c.note.includes("cassé")).map((c) => c.kind))]
      .filter((k) => creds.filter((c) => c.kind === k).length > 1)
      .map((k) => h("button", { class: "small crack", onclick: () => crackCred(creds.find((c) => c.kind === k), true) }, `Casser tous les ${k}`)),
    h("span", { class: "muted small" }, "Les deux premiers sont alignés ligne à ligne (mots de passe pas marqués invalides)."));

  const t = S.state.target;
  const tips = [
    `nxc smb ${t} -u users.txt -p passwords.txt --no-bruteforce --continue-on-success`,
    `nxc ssh ${t} -u users.txt -p passwords.txt --no-bruteforce --continue-on-success`,
    `nxc winrm ${t} -u users.txt -p passwords.txt --no-bruteforce`,
    `nxc smb ${t} -u users.txt -p passwords.txt --continue-on-success   # spray croisé`,
  ];
  if (S.state.user_count) tips.push(`nxc smb ${t} -u ${S.state.users_file} -p 'MOT_DE_PASSE' --continue-on-success   # spray sur les ${S.state.user_count} utilisateurs trouvés`);
  return h("div", {},
    h("div", { class: "panel" }, h("h3", {}, "Ajouter un identifiant"), credForm()),
    st.mission ? vaultPanel() : null,
    usersPanel(),
    h("div", { class: "panel" }, h("h3", {}, `Identifiants (${creds.length})`),
      creds.length ? h("div", { class: "res-wrap" }, h("table", { class: "creds" },
        h("tr", {}, ["Utilisateur", "Secret", "Type", "Service", "Trouvé dans", "État", ""].map((x) => h("th", {}, x))), rows))
        : h("p", { class: "muted" }, "Rien pour l'instant. Note ici chaque identifiant trouvé (fichier de config, dump, crack…) : ils seront proposés dans les outils qui demandent un utilisateur et un mot de passe."),
      creds.length ? exportBar : null),
    creds.length ? h("div", { class: "panel" }, h("h3", {}, "Tester la réutilisation"),
      h("ul", { class: "cmds" }, tips.map((c) => h("li", {}, h("code", {}, c), h("button", { class: "ghost small", onclick: () => copy(c.split("   #")[0]) }, "Copier"))))) : null);
}

// ── Utilisateurs trouvés (kerbrute, rpcclient, nxc, enum4linux…) ─────────────
const SUSPICIOUS = /pass|pwd|mdp|mot de passe|temp|initial|default|\bpw\b/i;

function usersPanel() {
  const users = S.state.users;
  const add = h("input", { placeholder: "Ajouter : jdoe, asmith…", autocomplete: "off" });
  const submit = async (e) => {
    e.preventDefault();
    const names = add.value.split(/[\s,;]+/).filter(Boolean);
    if (!names.length) return;
    try { const r = await api(`/api/workspaces/${S.ws}/users`, { method: "POST", body: { names } }); toast(`${r.added} utilisateur(s) ajouté(s)`); await refreshState(); }
    catch (err) { toast(err.message, true); }
  };
  const del = async (u) => { await api(`/api/workspaces/${S.ws}/users/${encodeURIComponent(u.name)}`, { method: "DELETE" }); await refreshState(); };
  const sus = users.filter((u) => u.desc && SUSPICIOUS.test(u.desc));
  return h("div", { class: "panel" },
    h("h3", {}, `Utilisateurs trouvés (${users.length})`),
    sus.length ? h("p", { class: "hint warn-hint" }, `⚠ ${sus.length} description(s) qui parlent de mot de passe : `,
      ...sus.slice(0, 3).map((u) => h("span", {}, h("b", {}, u.name), ` « ${u.desc} » `))) : null,
    users.length ? h("div", { class: "chips" }, users.map((u) => h("span", {
        class: "chip" + (u.desc && SUSPICIOUS.test(u.desc) ? " sus" : ""), title: `${u.source}${u.desc ? " · " + u.desc : ""}` },
        u.name, u.desc ? h("span", { class: "muted small" }, " ✎") : null,
        h("button", { class: "chip-x", title: "Retirer", onclick: () => del(u) }, "×"))))
      : h("p", { class: "muted" }, "Remplie automatiquement par kerbrute, rpcclient, nxc --users / --rid-brute, enum4linux-ng et l'AS-REP roasting. Utilisée par défaut comme liste d'utilisateurs (AS-REP roasting, sprays…)."),
    h("form", { class: "row left", onsubmit: submit }, add, h("button", { type: "submit", class: "small" }, "Ajouter"),
      S.state.user_count ? h("button", { type: "button", class: "ghost small", onclick: () => download(`/api/workspaces/${S.ws}/creds/userlist.txt`, "users.txt") }, `users.txt (${S.state.user_count})`) : null,
      S.state.user_count ? h("button", { type: "button", class: "ghost small", title: S.state.users_file, onclick: () => copy(S.state.users_file) }, "Copier le chemin") : null));
}

function confirmInline(c) {
  // Double-clic de sécurité sans boîte de dialogue : 1er clic arme, 2e (dans les 3 s) supprime.
  if (confirmInline.armed === c.id) { confirmInline.armed = null; return true; }
  confirmInline.armed = c.id; toast(`Clique encore sur ✕ pour effacer ${c.user || "cet identifiant"}`);
  setTimeout(() => { if (confirmInline.armed === c.id) confirmInline.armed = null; }, 3000);
  return false;
}
