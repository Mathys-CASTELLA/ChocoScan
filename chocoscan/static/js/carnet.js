// Carnet : ce qui a marché sur les anciennes boxes, quand la cible en cours leur ressemble.
"use strict";

// data : dernière réponse pour `ws` ; draft : phrase « À retenir » pas encore gardée ; q : recherche
// skip : boxes où la question « qu'est-ce que tu en retiens ? » a été fermée
const CARNET = { ws: "", data: null, draft: null, q: "", skip: new Set(JSON.parse(localStorage.getItem("chocolesson") || "[]")) };

const carnetIcon = (kind) => (kind === "root" ? "👑" : (J_KINDS[kind] || ["•"])[0]);
const carnetMark = (p) => (p.stage === "root" ? "👑" : "🚪");
const carnetHead = (p, ...more) => h("div", { class: "row left" },
  h("strong", { class: "grow" }, `${carnetMark(p)} ${p.box}`),
  p.ts ? h("span", { class: "muted small" }, new Date(p.ts * 1000).toLocaleDateString("fr-FR", { day: "numeric", month: "short", year: "numeric" })) : null,
  more);

function carnetStep(s) {
  return h("div", { class: `carnet-step${s.here ? " here" : ""}` },
    h("div", { class: "small" }, `${carnetIcon(s.kind)} ${s.text}`),
    s.detail ? h("pre", { class: "j-detail" }, s.detail) : null,
    s.command ? h("div", { class: "row left quest-cmd" },
      h("code", { class: "grow mono", title: s.original ? `Sur l'ancienne box : ${s.original}` : "" }, s.command),
      h("button", { class: "ghost small", onclick: () => copyText(s.command, s.original ? "Copié, adapté à ta cible" : "Commande copiée") }, "Copier")) : null);
}

const carnetLesson = (text) => (text ? h("p", { class: "carnet-lesson" }, `📝 ${text}`) : null);

/** La box la plus proche est dépliée ; des suivantes, on ne voit que le nom et ce qu'elles ont en commun. */
function carnetCard(c, i) {
  const common = c.common.join(", "), rest = c.steps.filter((s) => !s.top);
  const body = () => [carnetLesson(c.lesson), ...c.steps.filter((s) => s.top).sort((a, b) => a.top - b.top).map(carnetStep),
    rest.length ? fold(`carnet ${S.ws} ${c.box} suite`, `+ ${rest.length} autre(s) étape(s)`, () => rest.map(carnetStep), { session: true }) : null];
  if (i) return fold(`carnet ${S.ws} ${c.box}`, [h("strong", {}, `${carnetMark(c)} ${c.box}`), h("span", { class: "muted small" }, common)], body,
    { cls: "carnet-card", session: true });
  return h("div", { class: "carnet-card" }, carnetHead(c), common ? h("p", { class: "muted small" }, `En commun : ${common}`) : null, body());
}

async function saveLesson(text) {
  try {
    const { lesson } = await api(`/api/workspaces/${S.ws}/lesson`, { method: "PUT", body: { text } });
    CARNET.draft = null;
    if (CARNET.data && lesson) CARNET.data.ask = false;
    toast(lesson ? "Gardé dans le carnet" : "Phrase retirée du carnet");
    await refreshState();
  } catch (e) { toast(e.message, true); }
}

/** Le champ de la phrase : ce qui est tapé et pas encore gardé survit au changement d'onglet. */
function lessonField(tag, attrs) {
  const el = h(tag, { maxlength: 2000, "data-kept": true, ...attrs,
    oninput: (e) => { CARNET.draft = { ws: S.ws, text: e.target.value }; } });
  el.value = CARNET.draft?.ws === S.ws ? CARNET.draft.text : S.state.lesson || "";
  return el;
}

/** Rien du tout tant qu'aucune ancienne box ne ressemble à celle-ci. `privesc` : seulement les pistes d'élévation en commun. */
function carnetBlock({ privesc = false } = {}) {
  const box = h("div", {}), ws = S.ws;
  let shown = "";
  const draw = (d) => {
    shown = JSON.stringify(d);
    const cards = d.similar.filter((c) => !privesc || c.privesc);
    const note = lessonField("input", { class: "grow", placeholder: "Ex : regarder les partages SMB avant de brute-forcer",
      onkeydown: (e) => { if (e.key === "Enter" && note.value.trim()) saveLesson(note.value); } });
    box.replaceChildren(...[
      cards.length ? h("div", { class: "panel carnet" },
        h("div", { class: "row left" }, h("h3", { class: "grow" }, "📓 Déjà vu"),
          h("button", { class: "ghost small", onclick: carnetDialog }, "Tout le carnet")),
        cards.map(carnetCard)) : null,
      d.ask && !privesc && !CARNET.skip.has(ws) ? h("div", { class: "panel carnet-ask" },
        h("div", { class: "row left" }, h("strong", { class: "grow" }, "👑 Box rootée : qu'est-ce que tu en retiens ?"),
          h("button", { class: "ghost small", "aria-label": "Fermer la question", title: "Fermer : la phrase s'écrit aussi dans Journal & writeup",
            onclick: () => { CARNET.skip.add(ws); localStorage.setItem("chocolesson", JSON.stringify([...CARNET.skip])); draw(d); } }, "✕")),
        h("p", { class: "muted small" }, "Une phrase suffit. Le carnet te la ressortira sur une box qui ressemble à celle-ci."),
        h("div", { class: "row left" }, note, h("button", { class: "small", onclick: () => note.value.trim() && saveLesson(note.value) }, "Garder"))) : null,
    ].filter(Boolean));
  };
  if (CARNET.data && CARNET.ws === ws) draw(CARNET.data);      // tout de suite, sans clignoter
  api(`/api/workspaces/${ws}/carnet`).then((d) => {
    if (S.ws !== ws) return;
    CARNET.ws = ws; CARNET.data = d;
    if (box.isConnected && JSON.stringify(d) !== shown) { captureDrafts(); draw(d); }      // sans perdre une saisie en cours
  }).catch(() => {});                                          // un souvenir illisible ne gêne pas la box en cours
  return box;
}

function lessonPanel() {
  const text = lessonField("textarea", { rows: 2, placeholder: "Ce que tu referais tout de suite, en une ou deux phrases" });
  return h("div", { class: "panel" },
    h("div", { class: "row left" }, h("h3", { class: "grow" }, "📝 À retenir de cette box"),
      h("button", { class: "ghost small", onclick: carnetDialog }, "📓 Tout le carnet")),
    text,
    h("div", { class: "row left" }, h("button", { onclick: () => saveLesson(text.value) }, "Garder"),
      h("span", { class: "muted small" }, "Ressorti par « Déjà vu » sur une box qui ressemble à celle-ci, et ajouté au writeup HTB.")));
}

// ── Tout le carnet ────────────────────────────────────────────────────────────
async function carnetDialog() {
  const body = $("#carnet-body");
  body.replaceChildren(h("p", { class: "muted" }, "Chargement…"));
  if (!$("#dlg-carnet").open) $("#dlg-carnet").showModal();
  let pages;
  try { ({ pages } = await api("/api/carnet")); } catch (e) { return body.replaceChildren(h("p", { class: "error" }, e.message)); }
  const text = new Map(pages.map((p) => [p, plain([p.box, p.target, p.domain, p.lesson, ...p.techs,
    ...p.steps.flatMap((s) => [s.text, s.command, s.detail])].join(" "))]));
  const list = h("div", {});
  const draw = () => {
    const words = plain(CARNET.q).split(/\s+/).filter(Boolean);
    const found = pages.filter((p) => words.every((w) => text.get(p).includes(w)));
    list.replaceChildren(...(found.length ? found.map((p) => h("div", { class: "carnet-card" },
      carnetHead(p, h("button", { class: "ghost small", onclick: () => { $("#dlg-carnet").close(); S.phase = "dashboard"; loadWorkspaces(p.box); } }, "Ouvrir")),
      p.techs.length ? h("p", { class: "muted small" }, p.techs.slice(0, 12).join(" · ")) : null,
      carnetLesson(p.lesson),
      p.steps.length ? fold(`carnet page ${p.box} ${words.length > 0}`, `${p.steps.length} étape(s)`, () => p.steps.map(carnetStep),
        { session: true, open: words.length > 0 }) : null))
      : [h("p", { class: "muted" }, pages.length ? "Aucune page ne contient ces mots."
        : "Encore vide : une box CTF y entre toute seule dès qu'un shell, un mot de passe cassé ou une faille confirmée est noté.")]));
  };
  const search = h("input", { class: "grow", value: CARNET.q, placeholder: "Une techno, un outil, un mot : webmin, kerberoast, sudo…",
    oninput: (e) => { CARNET.q = e.target.value; draw(); } });
  body.replaceChildren(h("div", { class: "row left" }, search, h("span", { class: "muted small" }, `${pages.length} box${pages.length > 1 ? "es" : ""}`)), list);
  draw();
  search.focus();
}
