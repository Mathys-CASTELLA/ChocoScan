// Socle : jeton, création d'éléments, appels au serveur, repli, menu, presse-papiers.
"use strict";

// ── Jeton (passé dans l'URL #t=..., jamais envoyé au serveur par le navigateur) ──
const m = location.hash.match(/t=([\w-]+)/);
// Un QR code de « Suivre ailleurs » donne aussi la cible suivie (&ws=) et peut rouvrir cette fenêtre (&qr)
const LINK = { ws: (location.hash.match(/&ws=([\w.-]+)/) || [])[1], qr: /&qr\b/.test(location.hash) };
if (m) { sessionStorage.setItem("chocotoken", m[1]); history.replaceState(null, "", "/"); }
const TOKEN = sessionStorage.getItem("chocotoken") || "";

const $ = (s) => document.querySelector(s);
const ANSI = /\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\r(?!\n)/g;

// Les liens viennent parfois de la cible ou du web : jamais de « javascript: », « data: »…
const BAD_LINK = /^(javascript|data|vbscript):/i;

// Petit créateur d'éléments. Tout texte passe par textContent : une sortie
// d'outil contenant du HTML ne sera jamais interprétée.
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k === "href" && BAD_LINK.test(String(v).replace(/[\x00-\x20]/g, ""))) continue;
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

/** Un champ mal rempli (422) revient en liste, un objet par champ : on nomme les champs. */
const errorText = (detail) => (Array.isArray(detail) ? `Valeur refusée : ${detail.map((d) => d.loc.at(-1)).join(", ")}` : detail);

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: { "Content-Type": "application/json", "X-Token": TOKEN, ...(opts.headers || {}) },
    body: opts.body && typeof opts.body !== "string" && !(opts.body instanceof Blob) ? JSON.stringify(opts.body) : opts.body,
  });
  const type = res.headers.get("content-type") || "";
  const data = type.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error(errorText(data && data.detail) || data || res.statusText);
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

// Boutons « Fermer » des fenêtres : pas de onclick dans la page, la règle de sécurité du serveur les refuse
document.addEventListener("click", (e) => { if (e.target.closest?.("[data-close]")) e.target.closest("dialog").close(); });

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
