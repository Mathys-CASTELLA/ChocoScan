// « Rechercher » : chaque onglet lance sa recherche, et ce qu'elle apporte remonte en haut de l'onglet.
"use strict";

const FOUND_SHOWN = 12;
const foundKey = (phase) => `chocofound:${S.ws}:${phase}`;

// Ce que la cible connaît, sous des clés stables : l'écart avant / après dit ce qu'une recherche a apporté
function knownThings(st) {
  const out = new Map();
  for (const s of st.services || []) out.set(`s ${s.host} ${s.port}/${s.protocol}`,
    `🔌 ${s.port}/${s.protocol} ${[s.name, s.product, s.version].filter(Boolean).join(" ")}`);
  for (const u of st.urls || []) out.set(`u ${u}`, `🌐 ${u}`);
  for (const d of st.subdomains || []) out.set(`d ${d}`, `🌍 ${d}`);
  for (const u of st.users || []) out.set(`n ${u.name}`, `👤 ${u.name}`);
  for (const c of st.creds || []) out.set(`c ${c.user} ${c.kind} ${c.secret}`, `🔑 ${c.user} (${c.kind})`);
  for (const e of st.osint_emails || []) out.set(`e ${e.email}`, `✉ ${e.email}`);
  for (const t of st.cloud_tenants || []) out.set(`t ${t.tenant_id}`, `☁ Tenant ${t.domain || t.tenant_id}`);
  for (const a of st.cloud_assets || []) out.set(`a ${a.name}`, `🪣 ${a.name}`);
  for (const f of st.findings || []) out.set(`f ${f.source} ${f.title} ${f.url} ${f.port}`, `• ${f.title}`);
  return out;
}

function markSearch(phase, run, before) {
  try { sessionStorage.setItem(foundKey(phase), JSON.stringify({ run: run.id, name: run.name, before })); }
  catch { /* trop gros pour le navigateur : les résultats restent visibles dans l'onglet */ }
}

/** Le panneau « Trouvé par la recherche » de l'onglet ouvert, ou rien. */
function foundPanel() {
  const mark = JSON.parse(sessionStorage.getItem(foundKey(S.phase)) || "null");
  if (!mark) return null;
  const before = new Set(mark.before);
  const fresh = [...knownThings(S.state)].filter(([k]) => !before.has(k)).map(([, label]) => label);
  const busy = S.runs.some((r) => r.id === mark.run && r.status === "running");
  return h("div", { class: "panel found" },
    h("div", { class: "row left" },
      h("strong", {}, `${busy ? "⏳ Recherche en cours" : "🔍 Trouvé par la recherche"} : ${mark.name}`),
      h("button", { class: "ghost small", onclick: () => { sessionStorage.removeItem(foundKey(S.phase)); render({ keep: true }); } }, "Masquer")),
    fresh.length ? h("ul", {}, ...fresh.slice(0, FOUND_SHOWN).map((label) => h("li", {}, label)))
      : h("p", { class: "muted small" }, busy ? "Les résultats s'affichent ici dès qu'ils arrivent."
        : "Rien de nouveau. La console des jobs garde le détail de chaque outil."),
    fresh.length > FOUND_SHOWN ? h("p", { class: "muted small" }, `+ ${fresh.length - FOUND_SHOWN} autre(s)`) : null);
}

// Onglets sans playbook : un bouton qui travaille dans le shell actif (grisé tant qu'il n'y en a pas)
function shellSearch(label, about, search) {
  const button = h("button", {}, label);
  const why = h("span", { class: "muted small" });
  const sync = () => {
    button.disabled = !activeShell();
    why.textContent = activeShell() ? about : "Il faut d'abord un shell sur la machine (onglet Accès initial).";
  };
  button.onclick = async () => {
    button.disabled = true; button.textContent = "Recherche…";
    try { await search(); }
    catch (e) { toast(e.message, true); }
    finally { button.textContent = label; sync(); }
  };
  sync();
  const box = h("div", { class: "row left search-bar" }, button, why);
  onShells(box, sync);
  return box;
}

// Le tunnel le plus simple avec ce qu'on a déjà : un accès SSH évite de poser un binaire sur la cible
function tunnelAdvice(m) {
  const nets = m.pivot_subnets || [];
  if (!nets.length) return h("p", { class: "muted small" }, "Aucun réseau caché repéré : ta machine voit déjà tout ce que voit la cible.");
  const shell = activeShell();
  const cred = S.state.creds.find((c) => c.kind === "mot de passe" && c.user && c.valid !== false
    && (/ssh/i.test(c.service) || ["ok", "admin"].includes((c.access || {}).ssh)));
  const ssh = !!cred || !!(shell && shell.tool.startsWith("ssh-"));
  const open = (id) => {
    const tool = S.reg.tools.find((t) => t.id === id);
    const values = { pivot_subnet: nets[0], ...(cred ? { user: cred.user } : {}) };
    return tool ? h("button", { class: "small", onclick: () => runDialog(tool, values) }, `▶ ${tool.name}`) : null;
  };
  return h("div", { class: "advice" },
    h("p", {}, h("strong", {}, `🧭 Tunnel conseillé vers ${nets.join(", ")} : `), ssh
      ? "sshuttle. Tu as un accès SSH, rien à poser sur la cible."
      : "ligolo-ng, ou chisel. Envoie l'agent sur la cible avec le Hub de transfert (onglet Post-exploitation)."),
    h("div", { class: "row left wrap" }, ...(ssh ? ["sshuttle", "ssh-socks"] : ["ligolo-proxy", "chisel-server"]).map(open).filter(Boolean)));
}

// Le bouton, puis juste dessous ce que la dernière recherche a trouvé (la carte détaillée reste en bas)
function pivotSearch() {
  const result = h("div");
  api(`/api/workspaces/${S.ws}/pivot`).then(({ map }) => {
    if (result.isConnected && map && map.summary)
      result.replaceChildren(h("p", { class: "muted small" }, `Dernière recherche : ${map.summary}`), tunnelAdvice(map));
  }).catch(() => {});
  return h("div", {}, pivotButton(), result);
}

const pivotButton = () => shellSearch("🔍 Rechercher un pivot",
  "Lit les réseaux, voisins et ports vus par la machine, sans rien modifier.",
  async () => {
    const map = await api(`/api/workspaces/${S.ws}/pivot/search`, { method: "POST" });
    const n = (map.pivot_subnets || []).length;
    toast(n ? `🌐 ${n} réseau(x) à atteindre par pivot` : "Aucun réseau caché repéré");
    render({ keep: true }); drawPath();
  });

const privescSearch = () => shellSearch("🔍 Rechercher une élévation de privilèges",
  "Lit sudo, SUID, tâches planifiées… dans le shell actif, puis liste les pistes.",
  async () => {
    const out = await probeActiveShell(shellOs());
    if (!out.trim()) return toast("Le shell n'a rien renvoyé : vérifie la console", true);
    await refreshState({ keep: true });
    if (!questsOn()) toast("Active « Quêtes » en haut pour voir les pistes");
  });
