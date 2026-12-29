// Jobs et console : couleurs ANSI, filtre, affichage au fil de l'eau.
"use strict";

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
    S.ws ? h("button", { class: "ghost small", title: "Ranger le résultat d'une commande lancée ailleurs : fichier ou sortie de terminal", onclick: importDialog }, "📥 Importer") : null,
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

// Fin du texte d'une ligne : les \r du bout ramènent le curseur sans rien effacer (« \r\r\n » d'un terminal)
function textEnd(line) {
  let end = line.length;
  while (end && line[end - 1] === "\r") end -= 1;
  return end;
}

// Une ligne brute -> { plain, segs: [[texte, style]], level } ; level 2 = rouge sur
// jaune (linpeas « 95 % »), 1 = rouge gras (piste intéressante chez linpeas/winPEAS).
function parseLine(raw, st) {
  let line = raw.replace(OTHER_ESC, "");
  const end = textEnd(line);
  line = line.slice(line.lastIndexOf("\r", end - 1) + 1, end);      // barre de progression : seule la dernière version compte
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
  const end = textEnd(C.tail);
  if (end < C.tail.length) C.tail = C.tail.slice(0, end) + "\r";
  if (end) C.tail = C.tail.slice(C.tail.lastIndexOf("\r", end - 1) + 1);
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
