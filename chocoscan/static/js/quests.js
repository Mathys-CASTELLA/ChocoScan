// Quêtes : les prochaines pistes, et la sonde du shell.
"use strict";

// ── Triage PrivEsc (Linux & Windows) ──────────────────────────────────────────
const QUEST = { render: null, all: false };

// Sonde lecture seule dans le shell actif, puis mémorisée pour alimenter les quêtes.
async function probeActiveShell(os) {
  const s = activeShell();
  if (!s) throw new Error("Aucun shell actif : ouvre un listener, SSH ou WinRM");
  const probe = await api(`/api/postexploit/privesc-probe?os=${os}`);
  const res = await api(`/api/workspaces/${S.ws}/shells/${s.id}/exec`, { method: "POST", body: { cmd: probe.cmd, timeout: 30 } });
  const out = res.stdout || "";
  if (out.trim()) {
    try { await api(`/api/workspaces/${S.ws}/quests/probe`, { method: "POST", body: { text: out, os } }); if (QUEST.render) QUEST.render(); }
    catch (e) { toast(e.message, true); }
  }
  return out;
}

const QUEST_CAT = { enum: "🔎", foothold: "🚪", stabilize: "⌨️", user: "🚩", privesc: "🪜", root: "👑", loot: "💰", pivot: "🌐", creds: "🔑", exploit: "💥", ad: "🏰" };

// Pistes montrées d'office ; les autres sont derrière « Voir tout »
const QUEST_TOP = 5;
// Hors tableau de bord, un onglet ne montre que les pistes qui le concernent
const QUEST_TAB = {
  enum: ["enum"], ad: ["ad"],
  post: ["foothold", "stabilize", "user", "privesc", "root", "loot", "pivot", "creds"],
};

/** Regroupe ce qui se joue au même endroit : les CVE d'un même service, et les PoC de searchsploit. */
function questGroups(side) {
  const groups = new Map();
  for (const q of side) {
    const same = q.cat !== "exploit" ? q.id : q.cve ? `cve ${q.host}:${q.port}` : "poc";
    const key = `${q.status} ${same}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(q);
  }
  return [...groups.values()];
}

// Journal de quêtes : chaque piste devient une mission à valider, façon RPG.
function questsBlock() {
  const box = h("div", { class: "panel quests" });
  const body = h("div", {});

  const sendCmd = (cmd) => {
    const line = cmd.split("  #")[0].trim();
    if (!line) return;
    if (sendToShell(line + "\n")) toast(`Envoyé au shell : ${line.slice(0, 50)}`);
  };

  const testCred = async (q, btn) => {
    btn.disabled = true; btn.textContent = "Test…";
    try {
      const r = await api(`/api/workspaces/${S.ws}/quests/creds/${encodeURIComponent(q.cred_id)}/test`, { method: "POST", body: {} });
      toast(r.ok && r.ok.length ? `Marche sur : ${r.ok.join(", ")}` : "Aucun compte ne fonctionne", !r.ok.length);
      QUEST.render();
    } catch (e) { toast(e.message, true); }
    finally { btn.disabled = false; btn.textContent = "🔑 Tester"; }
  };

  const tunnelCred = async (q, btn) => {
    const cred = S.state.creds.find((c) => c.valid !== false && c.kind === "mot de passe" && c.user);
    if (!cred) { toast("Aucun mot de passe valide pour monter un tunnel", true); return; }
    btn.disabled = true; btn.textContent = "Tunnel…";
    try {
      const r = await api(`/api/workspaces/${S.ws}/quests/tunnel`, { method: "POST", body: { cred_id: cred.id, port: q.port || 0 } });
      toast(`Tunnel actif sur 127.0.0.1:${r.port}, routé`);
    } catch (e) { toast(e.message, true); }
    finally { btn.disabled = false; btn.textContent = "🔌 Tunnel direct"; }
  };

  const runPoc = async (path, argsInput, btn) => {
    btn.disabled = true; btn.textContent = "Lancement…";
    try {
      const job = await launchScript(`/api/workspaces/${S.ws}/quests/exploit`, { path, args: argsInput.value }, () => argsInput);
      if (job) toast("PoC lancé — regarde la console du job");
    } catch (e) { toast(e.message, true); }
    finally { btn.disabled = false; btn.textContent = "▶ Lancer"; }
  };

  const fetchPoc = async (q, btn, box) => {
    btn.disabled = true; btn.textContent = "Récupération…";
    try {
      const r = await api(`/api/workspaces/${S.ws}/quests/poc`, { method: "POST", body: { edb_id: q.edb_id } });
      const args = h("input", { class: "mono grow", value: S.state.target || "", placeholder: "arguments du PoC" });
      let launch = h("span", { class: "muted small" }, "À compiler ou éditer à la main");
      if (r.interpreter) { launch = h("button", { class: "small" }, "▶ Lancer"); launch.onclick = () => runPoc(r.path, args, launch); }
      box.replaceChildren(
        h("div", { class: "muted small" }, `${r.name}${r.interpreter ? " · " + r.interpreter : ""} — lis le code avant de lancer`),
        h("pre", { class: "mono poc-code" }, r.content),
        h("div", { class: "row left" }, h("span", { class: "muted small" }, "Args :"), args, launch));
    } catch (e) { toast(e.message, true); box.replaceChildren(); }
    finally { btn.disabled = false; btn.textContent = "⬇ Récupérer le PoC"; }
  };

  // Quêtes d'énumération : ouvrir l'outil, le Repeater ou l'onglet. Rien ne part sans ton clic.
  const enumActions = (q) => {
    if (q.cat !== "enum" && q.cat !== "ad") return null;
    const tool = q.tool && S.reg.tools.find((t) => t.id === q.tool);
    return h("div", { class: "row left" },
      tool ? h("button", { class: "small", onclick: () => runDialog(tool, q.values) }, `▶ ${tool.name}`) : null,
      q.request ? h("button", { class: "small", onclick: () => repeaterDialog({ ...q.request }) }, "🔁 Repeater") : null,
      q.goto ? h("button", { class: "small", onclick: () => goTab(q.goto) }, "Ouvrir l'onglet") : null);
  };

  const questItem = (q) => {
    const done = q.status === "done";
    const pocBox = h("div", { class: "poc-box" });
    const extras = [];
    if (q.cat === "creds" && q.cred_id) {
      const b = h("button", { class: "small", title: "Teste ce mot de passe sur les comptes de la machine (su, shell actif)" }, "🔑 Tester");
      b.onclick = () => testCred(q, b); extras.push(b);
    }
    if (q.cat === "pivot" && q.port) {
      const b = h("button", { class: "small", title: "Monte un tunnel SSH avec un mot de passe valide et route dessus" }, "🔌 Tunnel direct");
      b.onclick = () => tunnelCred(q, b); extras.push(b);
    }
    if (q.cat === "exploit" && q.edb_id) {
      const b = h("button", { class: "small", title: "Télécharge le PoC depuis Exploit-DB, à lire puis lancer" }, "⬇ Récupérer le PoC");
      b.onclick = () => fetchPoc(q, b, pocBox); extras.push(b);
    }
    const row = h("div", { class: `quest sev-${q.severity}${done ? " done" : ""}${q.current ? " current" : ""}` },
      h("div", { class: "row left" },
        h("span", { class: "quest-icon" }, done ? "✓" : (QUEST_CAT[q.cat] || "•")),
        h("strong", { class: "grow" }, q.title),
        q.ref ? h("a", { href: q.ref, target: "_blank", rel: "noreferrer", class: "small" }, q.cat === "exploit" ? "Exploit-DB ↗" : q.ref.includes("gtfobins") ? "GTFOBins ↗" : "Documentation ↗") : null,
        !q.auto ? h("label", { class: "chk small", title: "Marquer cette quête comme faite" },
          h("input", { type: "checkbox", checked: done, onchange: (e) => toggleQuest(q, e.target.checked) }), "fait") : null,
        !q.auto ? h("button", { class: "ghost small", title: "Masquer cette quête", onclick: () => hideQuest(q) }, "✕") : null),
      q.why ? h("p", { class: "muted small" }, q.why) : null,
      q.command ? h("div", { class: "row left quest-cmd" },
        h("code", { class: "grow mono" }, q.command),
        // Les commandes AD partent de ta machine, pas du shell de la cible
        q.cat === "ad" || q.local ? null : h("button", { class: "small", onclick: () => sendCmd(q.command), title: "Envoyer au shell actif (tu valides en cliquant)" }, "▶ Shell"),
        h("button", { class: "ghost small", onclick: () => copyText(q.command, "Commande copiée") }, "Copier"),
        ...extras) : (extras.length ? h("div", { class: "row left" }, ...extras) : null),
      enumActions(q),
      pocBox);
    return row;
  };

  // L'étape en cours est détaillée ; les autres tiennent sur une ligne, à déplier au besoin
  const mainItem = (q) => {
    if (q.current) return questItem(q);
    const done = q.status === "done";
    return fold(`${S.ws} ${q.id}`, [h("span", { class: "quest-icon" }, done ? "✓" : (QUEST_CAT[q.cat] || "•")), h("strong", {}, q.title)],
      () => [...questItem(q).querySelectorAll(":scope > p, :scope > .quest-cmd")], { session: true, cls: `quest mini${done ? " done" : ""}` });
  };

  const questGroup = (list) => {
    const [first, ...rest] = list;
    const item = questItem(first);
    if (rest.length) item.append(fold(`${S.ws} ${first.id}`,
      first.cve ? `+ ${rest.length} autre(s) CVE sur ${first.host}:${first.port}` : `+ ${rest.length} autre(s) PoC`,
      // La même recherche searchsploit vaut pour tout le service : inutile de la répéter
      () => rest.map((q) => questItem(q.command === first.command ? { ...q, command: "" } : q)), { session: true }));
    return item;
  };

  const toggleQuest = async (q, done) => {
    try { draw(await api(`/api/workspaces/${S.ws}/quests/${encodeURIComponent(q.id)}`, { method: "POST", body: { done } })); }
    catch (e) { toast(e.message, true); }
  };
  const hideQuest = async (q) => {
    try { draw(await api(`/api/workspaces/${S.ws}/quests/${encodeURIComponent(q.id)}`, { method: "DELETE" })); }
    catch (e) { toast(e.message, true); }
  };

  const draw = (d) => {
    const main = d.quests.filter((q) => q.line === "main");
    const side = d.quests.filter((q) => q.line === "side");
    const pct = d.main_total ? Math.round((d.main_done / d.main_total) * 100) : 0;
    const probeBtn = h("button", { class: "small", onclick: async () => {
      probeBtn.disabled = true; probeBtn.textContent = "Sondage…";
      try { await probeActiveShell(d.os); if (!activeShell()) toast("Aucun shell actif", true); }
      catch (e) { toast(e.message, true); }
      finally { probeBtn.textContent = "🔍 Sonder le shell actif"; probeBtn.disabled = false; }
    } }, "🔍 Sonder le shell actif");
    // Envoie direct la meilleure piste d'élévation repérée — même geste que son bouton « ▶ Shell »,
    // mais toujours le même bouton, quelle que soit la piste trouvée (GTFOBins, sudo, cron…).
    const attemptBtn = h("button", { class: "small",
      title: "Envoie direct la meilleure piste d'élévation repérée dans le shell actif" }, "▶ Tenter l'élévation");
    attemptBtn.onclick = () => {
      if (!activeShell()) { toast("Aucun shell actif : ouvre d'abord un shell", true); return; }
      const next = side.find((q) => q.status !== "done" && q.command && q.cat !== "ad" && !q.local
        && (q.cat === "privesc" || q.cat === "root"));
      if (!next) { toast("Aucune piste d'élévation prête : sonde le shell actif", true); return; }
      sendCmd(next.command);
    };
    const cats = QUEST_TAB[S.phase];
    const here = cats ? side.filter((q) => cats.includes(q.cat)) : side;
    const todo = (list) => list.filter((q) => q.status !== "done").length;
    const elsewhere = todo(side) - todo(here);
    const groups = questGroups(here);
    const shown = QUEST.all || groups.length <= QUEST_TOP ? groups : groups.slice(0, QUEST_TOP);
    const more = groups.length > QUEST_TOP ? h("button", { class: "ghost small", onclick: () => { QUEST.all = !QUEST.all; draw(d); } },
      QUEST.all ? "Réduire" : `Voir tout (${here.length} pistes)`) : null;
    const leads = [
      here.length ? h("h4", {}, `Pistes (${todo(here)})`) : null,
      ...shown.map(questGroup), more,
      elsewhere ? h("p", { class: "muted small" }, `${elsewhere} autre(s) piste(s) hors de cet onglet. `,
        h("a", { href: "#", onclick: (e) => { e.preventDefault(); goTab("dashboard"); } }, "Voir dans le Tableau de bord")) : null].filter(Boolean);
    const mainLine = main.map(mainItem);
    body.replaceChildren(
      h("div", { class: "quest-head" },
        h("div", { class: "grow" }, h("strong", {}, `Objectif : ${d.current}`),
          h("div", { class: "quest-bar" }, h("span", { style: `width:${pct}%` }))),
        h("span", { class: "muted small" }, `${d.main_done}/${d.main_total}`)),
      // Avant le shell, les pistes d'énumération sont ce qu'il y a à faire : en premier
      ...(side.some((q) => q.cat === "enum") ? [...leads, ...mainLine] : [...mainLine, ...leads]),
      ...(!d.probed && !side.length ? [h("p", { class: "muted small" }, "Une fois ton shell reçu, clique sur « Sonder le shell actif » : ChocoScan liste les pistes d'élévation et la prochaine commande à tenter.")] : []),
      ...(S.phase === "enum" || S.phase === "ad" ? [] : [h("div", { class: "row left" }, probeBtn, attemptBtn)]));
  };

  QUEST.render = async () => {
    try { draw(await api(`/api/workspaces/${S.ws}/quests`)); } catch (e) { body.replaceChildren(h("p", { class: "muted" }, e.message)); }
  };
  box.append(h("div", { class: "row left" }, h("h3", { class: "grow" }, "🗺️ Quêtes"),
    h("button", { class: "ghost small", onclick: () => QUEST.render() }, "↻")), body);
  QUEST.render();
  return box;
}
