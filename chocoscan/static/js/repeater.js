// Repeater HTTP.
"use strict";

// ── Repeater HTTP : une requête à la main, dans le scope ─────────────────────
// La requête en cours d'édition survit à la fermeture de la fenêtre (par cible).
const REP = { ws: null, cur: null, items: [], sel: null };

function repDefault() {
  const st = S.state;
  const host = st.domain || st.target;
  return { method: "GET", url: `http://${host}/`, headers: "", body: "", follow: false, insecure: true, raw: false,
           basicAuthUser: "", basicAuthPassword: "", fileField: "file", fileName: "", fileContentType: "", file: null };
}

// Fichier choisi -> base64 (le navigateur l'encode lui-même, pas de découpage manuel à faire).
function readFileAsBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).split(",")[1] || "");
    r.onerror = () => reject(new Error("Fichier illisible"));
    r.readAsDataURL(file);
  });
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
  if (q.basicAuthUser) parts.push("-u", sq(`${q.basicAuthUser}:${q.basicAuthPassword || ""}`));
  if (q.method !== "GET" && !(q.file && q.method === "POST")) parts.push("-X", q.method);
  for (const l of q.headers.split("\n").map((x) => x.trim()).filter(Boolean)) parts.push("-H", sq(l));
  if (S.state.header) parts.push("-H", sq(S.state.header));
  if (q.file) {
    // --form-string et --data-raw : « <script> » ou « @bob » part tel quel, curl y verrait un fichier à lire.
    for (const l of q.body.split("\n").filter((x) => x.trim())) {
      const [name, ...rest] = l.split("=");
      if (name.trim()) parts.push("--form-string", sq(`${name.trim()}=${rest.join("=")}`));
    }
    // -F @fichier lit sur TON disque : lance curl depuis le dossier qui contient ce fichier (même nom).
    const quoted = (x) => `"${x.replace(/[\\"]/g, "\\$&")}"`;
    parts.push("-F", sq(`${q.fileField || "file"}=@${quoted(q.file.name)};filename=${
      quoted((q.fileName || q.file.name).replaceAll('"', "'"))};type=${q.fileContentType || "application/octet-stream"}`));
  } else if (q.body) parts.push("--data-raw", sq(q.body));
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

  const baUser = h("input", { class: "mono", value: q.basicAuthUser || "", placeholder: "utilisateur", spellcheck: "false" });
  const baPass = h("input", { type: "password", class: "mono", value: q.basicAuthPassword || "", placeholder: "mot de passe" });
  const fileFieldIn = h("input", { class: "mono", value: q.fileField || "file", placeholder: "file", spellcheck: "false" });
  const fileNameIn = h("input", { class: "mono", value: q.fileName || "", placeholder: "nom envoyé (ex. shell.php.jpg)", spellcheck: "false" });
  const fileTypeIn = h("input", { class: "mono", value: q.fileContentType || "", placeholder: "Content-Type (ex. image/jpeg)", spellcheck: "false" });
  let pickedFile = q.file || null;
  const fileLabel = h("span", { class: "muted small" }, pickedFile ? pickedFile.name : "aucun fichier choisi");
  const fileIn = h("input", { type: "file", title: "Envoyé en multipart/form-data, octets inchangés" });
  fileIn.onchange = (e) => {
    pickedFile = e.target.files[0] || null;
    fileLabel.textContent = pickedFile ? pickedFile.name : "aucun fichier choisi";
    if (pickedFile && !fileNameIn.value) fileNameIn.value = pickedFile.name;
    read();
  };
  const clearFile = h("button", { class: "ghost small", title: "Retirer le fichier", onclick: () => {
    pickedFile = null; fileIn.value = ""; fileLabel.textContent = "aucun fichier choisi"; read();
  } }, "✕");

  const read = () => (REP.cur = { method: method.value.trim().toUpperCase() || "GET", url: url.value.trim(),
    headers: headers.value, body: body.value, follow: follow.checked, insecure: insecure.checked, raw: rawck.checked,
    basicAuthUser: baUser.value.trim(), basicAuthPassword: baPass.value, fileField: fileFieldIn.value.trim() || "file",
    fileName: fileNameIn.value.trim(), fileContentType: fileTypeIn.value.trim(), file: pickedFile });
  [method, url, headers, body, baUser, baPass, fileFieldIn, fileNameIn, fileTypeIn].forEach((el) => el.addEventListener("input", read));
  [follow, insecure, rawck].forEach((el) => el.addEventListener("change", read));
  // En mode brut, les redirections ne sont jamais suivies : on grise la case.
  const syncRaw = () => { follow.disabled = rawck.checked; };
  rawck.addEventListener("change", syncRaw);
  syncRaw();
  const fill = (r) => {
    method.value = r.method; url.value = r.url; headers.value = r.headers || ""; body.value = r.binary ? "" : (r.body || "");
    if (r.follow != null) follow.checked = r.follow;
    if (r.insecure != null) insecure.checked = r.insecure;
    if (r.raw != null || "follow" in r) rawck.checked = Boolean(r.raw);
    baUser.value = r.basicAuthUser || ""; baPass.value = r.basicAuthPassword || "";
    fileFieldIn.value = r.fileField || "file"; fileNameIn.value = r.fileName || ""; fileTypeIn.value = r.fileContentType || "";
    pickedFile = r.file || null; fileIn.value = ""; fileLabel.textContent = pickedFile ? pickedFile.name : "aucun fichier choisi";
    if (r.binary) toast("Corps binaire précédemment envoyé : non réaffiché, réattache le fichier pour le renvoyer");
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
      const { file, basicAuthUser, basicAuthPassword, fileField, fileName, fileContentType, ...rest } = REP.cur;
      const payload = { ...rest, basic_auth_user: basicAuthUser, basic_auth_password: basicAuthPassword };
      if (file) {
        payload.file_b64 = await readFileAsBase64(file);
        payload.file_field = fileField || "file";
        payload.file_name = fileName || file.name;
        payload.file_content_type = fileContentType || file.type || "application/octet-stream";
      }
      const e = await api(`/api/workspaces/${S.ws}/repeater/send`, { method: "POST", body: payload });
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
      h("label", {}, "Basic Auth, utilisateur (optionnel)", baUser),
      h("label", {}, "Basic Auth, mot de passe", baPass)),
    h("div", { class: "rep-line" }, h("label", { class: "grow" }, "Fichier (multipart/form-data)", fileIn), fileLabel, clearFile,
      h("label", {}, "Champ", fileFieldIn), h("label", {}, "Nom envoyé", fileNameIn), h("label", {}, "Content-Type", fileTypeIn)),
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
