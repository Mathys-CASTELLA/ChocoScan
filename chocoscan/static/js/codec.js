// Décodeur / encodeur et atelier JWT.
"use strict";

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

  const rcKey = h("input", { class: "mono", spellcheck: "false", autocomplete: "off",
    placeholder: "des_key de config.inc.php (24 caractères)" });
  const runOp = async (op) => {
    try {
      const r = await api("/api/codec", { method: "POST",
        body: { op, text: input.value, secret: op === "roundcube" ? rcKey.value : "" } });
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
    ["roundcube", "Session Roundcube"], ["teamcity", "Mot de passe TeamCity"],
  ];

  $("#codec-body").replaceChildren(
    h("label", {}, "Entrée", input),
    h("div", { class: "codec-ops" }, ops.map(([id, label]) => h("button", { type: "button", class: "ghost small", onclick: () => runOp(id) }, label))),
    h("label", {}, "Clé (session Roundcube seulement)", rcKey),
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
