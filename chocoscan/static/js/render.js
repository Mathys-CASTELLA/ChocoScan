// Onglets et redessin : ce que chaque phase affiche, saisie en cours gardée.
"use strict";

// ── Mascotte Noctali shiny (une pose dédiée par onglet) ───────────────────────
const NOCTALI = {
  dashboard: { img: "/static/noctali/dashboard.webp" },
  osint: { img: "/static/noctali/osint.webp" },
  recon: { img: "/static/noctali/recon.webp" },
  enum: { img: "/static/noctali/enum.webp" },
  ad: { img: "/static/noctali/ad.webp" },
  exploits: { img: "/static/noctali/exploits.webp" },
  access: { img: "/static/noctali/access.webp" },
  pivot: { img: "/static/noctali/pivot.webp" },
  post: { img: "/static/noctali/post.webp" },
  wifi: { img: "/static/noctali/wifi.webp" },
  cloud: { img: "/static/noctali/cloud.webp" },
  creds: { img: "/static/noctali/creds.webp" },
  notes: { img: "/static/noctali/notes.webp" },
  journal: { img: "/static/noctali/journal.webp" },
  workspace: { img: "/static/noctali/workspace.webp" },
};

function noctaliFor(phaseId) {
  return NOCTALI[phaseId] || NOCTALI.dashboard;
}

function visiblePhases() {
  const shown = S.reg
    ? Object.fromEntries(Object.entries(S.reg.phases).filter(([id]) => !["ad", "wifi"].includes(id) || (S.state && S.state.mode !== "bounty")))
    : {};
  const credsCount = S.state && S.state.creds && S.state.creds.length ? ` (${S.state.creds.length})` : "";
  const hasFlag = S.state && (S.state.journal || []).some((e) => e.kind === "flag") ? " 🏁" : "";
  return {
    dashboard: "Tableau de bord",
    ...shown,
    creds: `Identifiants${credsCount}`,
    notes: "Pense-bête",
    journal: `Journal & writeup${hasFlag}`,
    workspace: "Workspace & rapport",
  };
}

function noctaliGalleryDialog() {
  const phases = S.state ? visiblePhases() : {
    dashboard: "Tableau de bord",
    ...(S.reg ? S.reg.phases : {}),
    creds: "Identifiants",
    notes: "Pense-bête",
    journal: "Journal & writeup",
    workspace: "Workspace & rapport",
  };
  $("#noctali-body").replaceChildren(
    h("div", { class: "noctali-gallery" }, Object.entries(phases).map(([id, label]) => {
      const m = noctaliFor(id);
      return h("button", {
        type: "button",
        class: "noctali-card" + (S.state && id === S.phase ? " active" : ""),
        onclick: () => {
          $("#dlg-noctali").close();
          if (S.state) { S.phase = id; render(); }
        },
      },
        h("img", { src: m.img, alt: `Noctali shiny — ${label}`, loading: "lazy" }),
        h("strong", {}, label));
    })));
  if (!$("#dlg-noctali").open) $("#dlg-noctali").showModal();
}

// ── Saisie en cours ───────────────────────────────────────────────────────────
// Un onglet est redessiné en entier quand le serveur annonce du nouveau (job fini…). Les champs que
// l'utilisateur a modifiés sans les enregistrer sont relevés avant, puis remis dans les nouveaux.
// Un redessin demandé par l'utilisateur (enregistrer, ajouter, annuler) ne garde rien.
const DRAFT = { pending: [], focus: null };
const FIELDS = "textarea, select, input:not([type=checkbox], [type=radio], [type=file])";

// De quoi retrouver un champ après le redessin : son panneau, sa ligne et son libellé, sans les compteurs
function keyedFields() {
  const seen = new Map();
  return [...$("#extra").querySelectorAll(FIELDS)].map((el) => {
    const text = (sel) => (el.closest(sel)?.textContent || "");
    const title = (el.closest(".panel")?.querySelector("h3")?.textContent || "").replace(/\d+/g, "");
    const base = [title, text("tr, li"), text("label"), el.tagName, el.type, el.placeholder || ""].join("|");
    const n = seen.get(base) || 0;
    seen.set(base, n + 1);
    return { el, key: `${base}|${n}` };
  });
}

function captureDrafts() {
  const found = keyedFields();
  // Un champ pas encore réaffiché (panneau en cours de chargement) reste en attente
  const kept = DRAFT.pending.filter((d) => !found.some((f) => f.key === d.key));
  DRAFT.pending = [...kept, ...found.filter(({ el }) => el._base !== undefined && el.value !== el._base && !("kept" in el.dataset))
    .map(({ el, key }) => ({ key, value: el.value }))];
  const cur = found.find(({ el }) => el === document.activeElement);
  if (cur) DRAFT.focus = { key: cur.key, start: cur.el.selectionStart, end: cur.el.selectionEnd };
}

// Note la valeur d'origine des nouveaux champs, et leur rend la saisie en attente
function settleFields() {
  if (!DRAFT.pending.length && !DRAFT.focus && [...$("#extra").querySelectorAll(FIELDS)].every((el) => el._base !== undefined)) return;
  const restore = (wanted) => {
    for (const { el, key } of keyedFields()) {
      if (el._base === undefined) el._base = el.value;
      const i = DRAFT.pending.findIndex((d) => d.key === key);
      if (i < 0 || (el.tagName === "SELECT") !== wanted) continue;
      const [d] = DRAFT.pending.splice(i, 1);
      if (el.value === d.value) continue;
      el.value = d.value;
      el.dispatchEvent(new Event("input", { bubbles: true }));
    }
  };
  restore(true);                                 // les listes d'abord : leur choix peut changer un autre champ
  restore(false);
  const f = DRAFT.focus && keyedFields().find(({ key }) => key === DRAFT.focus.key);
  if (!f) return;
  if (document.activeElement === document.body) {
    f.el.focus({ preventScroll: true });
    if (DRAFT.focus.start != null) f.el.setSelectionRange(DRAFT.focus.start, DRAFT.focus.end);
  }
  DRAFT.focus = null;
}
// Plusieurs panneaux n'affichent leurs champs qu'après une requête
new MutationObserver(settleFields).observe($("#extra"), { childList: true, subtree: true });

// ── Rendu des phases ──────────────────────────────────────────────────────────
function render({ keep = false } = {}) {
  if (!S.state) return;                          // cible en cours de chargement
  if (keep) captureDrafts(); else { DRAFT.pending = []; DRAFT.focus = null; }
  // Les onglets Active Directory et Wi-Fi n'ont pas de sens en bug bounty (applis web publiques)
  const shown = Object.fromEntries(Object.entries(S.reg.phases).filter(([id]) => !["ad", "wifi"].includes(id) || S.state.mode !== "bounty"));
  if (!(S.phase in shown) && S.phase in S.reg.phases) S.phase = "dashboard";
  const phases = visiblePhases();
  $("#tabs").replaceChildren(...Object.entries(phases).map(([id, label]) => {
    const m = noctaliFor(id);
    return h("button", {
      class: id === S.phase ? "tab active" : "tab",
      "data-phase": id,
      onclick: () => { S.phase = id; render(); },
    },
      h("img", { class: "tab-noctali", src: m.img, alt: `Noctali shiny — ${label}` }),
      h("strong", { class: "tab-title" }, label));
  }));

  const curMascot = noctaliFor(S.phase);
  const brandImg = $("#brand-mascot");
  if (brandImg) {
    brandImg.src = curMascot.img;
    brandImg.title = "Voir toutes les poses de Noctali shiny";
  }

  // Bug bounty : dans l'onglet Cloud, seulement les outils sans identifiants (🌐)
  const tools = S.reg.tools.filter((t) => t.phase === S.phase
    && !(S.state.mode === "bounty" && ((t.access && t.access.id !== "anon") || t.nobounty)));
  $("#tool-grid").replaceChildren(...tools.filter((t) => t.installed).map(toolCard));
  $("#tool-more").replaceChildren(...(SPECIAL.has(S.phase) ? [] : [absentTools(tools),
    h("button", { class: "ghost small add-tool", onclick: () => toolDialog({ phase: S.phase }) }, "+ Ajouter un outil")].filter(Boolean)));
  $("#phase-actions").replaceChildren();
  $("#extra").replaceChildren();

  if (S.phase === "recon" && S.state.mode === "bounty" && !S.state.subdomains.length)
    $("#phase-actions").append(h("p", { class: "hint" }, "Bug bounty : commence par « Recon bug bounty » (subfinder, httpx, gau, katana). Elle ne scanne pas les ports et ne lance aucun test de vulnérabilité."));
  else if (S.phase === "recon" && S.state.mode !== "bounty" && !S.state.services.length)
    $("#phase-actions").append(h("p", { class: "hint" }, "Commence par « Recon complète » : nmap, puis ffuf et WhatWeb sur chaque URL trouvée, puis searchsploit. Ou lance les outils un par un en dessous."));
  const wlMissing = !SPECIAL.has(S.phase) ? phaseMissingWordlists(S.phase) : [];
  if (wlMissing.length)
    $("#phase-actions").append(h("p", { class: "hint inst-hint" },
      `Wordlist absente de ta machine : ${wlMissing.map((w) => w.label).join(", ")} (utilisée par ${[...new Set(wlMissing.flatMap((w) => w.tools))].join(", ")}). `,
      h("button", { class: "small", onclick: () => wordlistDialog(wlMissing.map((w) => w.id)) }, "⬇ Télécharger")));
  const pbs = S.reg.playbooks.filter((p) => p.phase === S.phase)
    .sort((x, y) => S.state.mode === "bounty" ? (y.id === "recon-bugbounty") - (x.id === "recon-bugbounty") : 0);
  if (pbs.length) $("#phase-actions").append(h("div", { class: "pb-grid" }, pbs.map(playbookCard)));
  if (pbs.length && QUIET.has(S.state.mode))
    $("#phase-actions").append(h("p", { class: "muted small" }, `${MODE_BTN[S.state.mode]} : les playbooks tournent lentement et sautent les outils bruyants (nmap vuln, nikto, hydra…).`));
  if (S.phase === "exploits") $("#extra").append(findingsBlock(["manuel", "nuclei", "dalfox", "cve", "searchsploit", "nmap"]), accessPlanPanel(), exploitsPanel(),
    foldPanel("placard", "🗄️ Placard à CVE", "Chercher un PoC sur GitHub, ou ranger le tien", placardPanel),
    foldPanel("scripts", "🧪 Atelier Scripts / PoC", "Écrire, modifier et lancer un script", scriptsBlock));
  const nCve = S.state.findings.filter((f) => f.source === "cve" && (f.confidence === "probable" || f.confidence === "confirmé")).length;
  if (S.phase === "recon" && nCve)
    $("#phase-actions").append(h("p", { class: "hint" }, `${nCve} CVE probable(s) ou confirmée(s) sur les versions détectées. `,
      h("a", { href: "#", onclick: (e) => { e.preventDefault(); S.phase = "exploits"; render(); } }, "Voir dans Recherche d'exploits")));
  if (S.phase === "recon") $("#extra").append(findingsBlock(["takeover", "httpx", "urls", "ffuf", "gobuster", "feroxbuster", "nikto", "nmap"]));
  if (S.phase === "enum" && S.state.mode === "bounty") $("#extra").append(abPanel());
  if (S.phase === "enum" && S.state.findings.some((f) => ["ab", "verif", "upload", "graphql", "js", "arjun", "snmp", "nfs", "mongo", "redis", "rsync", "ssrf", "docker", "kubelet", "k8s", "etcd"].includes(f.source)))
    $("#extra").append(findingsBlock(["manuel", "ab", "verif", "upload", "graphql", "js", "arjun", "snmp", "nfs", "mongo", "redis", "rsync", "ssrf", "docker", "kubelet", "k8s", "etcd"]));
  if (S.phase === "ad") {
    $("#phase-actions").prepend(foldHint("ad", "💡 Dans quel ordre attaquer un domaine",
      "Dans l'ordre d'une attaque : d'abord sans compte (domaine, utilisateurs, AS-REP roasting, spraying), puis avec un compte "
      + "(onglet Identifiants : NetExec LDAP, BloodHound, Kerberoasting, ADCS, délégations, ACL), enfin secretsdump une fois admin du domaine."
      + (S.state.domain ? "" : " Renseigne d'abord le domaine (ex : corp.local) : « LDAP contextes » le trouve sans compte.")));
    $("#extra").append(...[questsOn() ? questsBlock() : null, clockBlock(), kerberosBlock(),
      foldPanel("ad-aussi", "Aussi utiles pour l'AD", "SMB, NetExec, Evil-WinRM et Hashcat, sans changer d'onglet", adAlsoBlock),
      findingsBlock(["adcs", "ad"])].filter(Boolean));
  }
  if (S.phase === "wifi") {
    $("#phase-actions").prepend(foldHint("wifi", "💡 Dans quel ordre s'y prendre en Wi-Fi",
      "Dans l'ordre : libère la carte et passe-la en mode moniteur, liste les réseaux, ajoute au scope ceux que tu as le droit "
      + "de tester, vise-en un, capture (handshake ou PMKID) ou teste le WPS, casse la clé, connecte-toi, puis crée une cible pour le réseau. "
      + "Les outils refusent tout réseau hors scope et toute désauthentification en broadcast."));
    $("#extra").append(wifiBlock());
  }
  if (S.phase === "osint") {
    $("#phase-actions").prepend(foldHint("osint", "💡 Dans quel ordre faire l'OSINT",
      "Avant la recon : l'organisation en sources ouvertes, sans rien envoyer au client. Déclare ses domaines et son organisation GitHub, "
      + "récolte les adresses (theHarvester), déduis le format des identifiants et remplis la liste d'utilisateurs (kerbrute, spraying), "
      + "vérifie si son domaine peut être usurpé par e-mail, puis cherche des secrets dans ses dépôts publics."));
    $("#extra").append(osintBlock());
  }
  if (S.phase === "cloud") {
    $("#phase-actions").prepend(foldHint("cloud", "💡 Dans quel ordre s'y prendre dans le cloud", S.state.mode === "bounty"
      ? "Bug bounty : seulement la recon sans identifiants (tenant Microsoft 365, buckets publics). Ajoute au scope cloud le domaine ou le mot-clé du programme, et vérifie que le programme accepte les buckets."
      : "Dans l'ordre : déclare le scope cloud, fais la recon sans compte (tenant, buckets publics), puis avec les identifiants fournis "
        + "ou trouvés : « Qui suis-je » d'abord (il vérifie que le compte est bien dans le scope), puis Prowler, Pacu, AzureHound et ROADrecon."));
    $("#extra").append(cloudBlock());
  }
  if (S.phase === "access") $("#extra").append(
    foldPanel("revshell", "Reverse shells", "Payload, listener et commande à coller", revshellBlock, true),
    foldPanel("secrets", "Secrets de l'environnement", "Variables, fichiers de config et bases SQLite, après un shell", secretsBlock),
    foldPanel("loot", "Rapatrier un fichier", "Depuis la cible ou ta machine, puis l'analyser : capture, image, programme…", lootBlock),
    foldPanel("firefox", "Déchiffrer un profil Firefox", "key4.db/logins.json ou key3.db/signons.sqlite, depuis le butin", firefoxBlock),
    foldPanel("keepass", "Ouvrir une base KeePass", "Un .kdbx dont le mot de passe maître est connu ou cassé", keepassBlock),
    foldPanel("chrome", "Déchiffrer des mots de passe Chrome", "Login Data, cas Linux sans trousseau de bureau", chromeBlock));
  if (S.phase === "post") $("#phase-actions").append(privescSearch());
  if (S.phase === "post") $("#extra").append(...(questsOn() ? [questsBlock()] : []), carnetBlock({ privesc: true }),
    foldPanel("privesc", "🪜 Triage PrivEsc (Linux & Windows)", "Classer la sortie de sudo -l, linpeas, winPEAS…", privescTriageBlock, true),
    foldPanel("filehub", "📦 Hub de transfert de fichiers", "Servir tes outils à la cible en HTTP ou SMB", fileHubBlock),
    foldPanel("loot", "Rapatrier un fichier", "Depuis la cible ou ta machine, puis l'analyser : capture, image, programme…", lootBlock),
    foldPanel("firefox", "Déchiffrer un profil Firefox", "key4.db/logins.json ou key3.db/signons.sqlite, depuis le butin", firefoxBlock),
    foldPanel("keepass", "Ouvrir une base KeePass", "Un .kdbx dont le mot de passe maître est connu ou cassé", keepassBlock),
    foldPanel("chrome", "Déchiffrer des mots de passe Chrome", "Login Data, cas Linux sans trousseau de bureau", chromeBlock));
  if (S.phase === "enum" && questsOn()) $("#extra").append(questsBlock());
  if (S.phase === "pivot") {
    $("#phase-actions").append(pivotSearch());
    $("#phase-actions").prepend(foldHint("pivot", "💡 Dans quel ordre monter un pivot",
      "Dans l'ordre : obtiens un shell sur la machine qui voit le réseau interne, clique sur « Rechercher un pivot », "
      + "monte un tunnel avec un des outils ci-dessous, choisis-le dans « Tunnel », "
      + "puis coche le routage : scan, Repeater et vérification des CVE sortiront par le pivot."));
    $("#extra").append(pivotBlock());
  }
  if (S.phase === "workspace") $("#extra").append(workspaceBlock());
  if (S.phase === "dashboard") $("#extra").append(dashboardBlock());
  if (S.phase === "creds") $("#extra").append(credsBlock());
  if (S.phase === "notes") $("#extra").append(notesBlock());
  if (S.phase === "journal") $("#extra").append(journalBlock());
  const found = foundPanel();
  if (found) $("#phase-actions").prepend(found);
  settleFields();
}
