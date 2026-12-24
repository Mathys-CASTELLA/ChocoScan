// Suivre ailleurs : accès depuis un autre appareil.
"use strict";

// ── Suivi du scan depuis un autre appareil (réseau local) ─────────────────────
const REMOTE = { data: null, idx: 0 };

function updateRemoteBtn(st) {
  const btn = $("#remote-btn");
  if (!btn || !st) return;
  if (st.is_remote_client) {               // sur le téléphone lui-même, le bouton ne servirait à rien
    btn.hidden = matchMedia("(max-width: 700px)").matches;
    btn.textContent = "📱 QR code";
    btn.title = "QR code pour suivre cette session depuis un téléphone";
    return;
  }
  btn.hidden = false;
  btn.classList.toggle("remote-on", Boolean(st.active));
  btn.textContent = st.active ? "📱 Suivi actif" : "📱 Suivre ailleurs";
  btn.title = st.active
    ? `Accès réseau actif sur 0.0.0.0:${st.port} — cliquer pour afficher l'URL ou couper l'accès`
    : "Ouvrir un accès réseau temporaire pour suivre le scan depuis un téléphone ou un autre appareil";
}

// Avec la cible ouverte ici : le QR code ouvre la même sur l'autre appareil
const remoteStatus = () => api(`/api/remote?ws=${encodeURIComponent(S.ws || "")}`);
async function startRemote(readOnly) {
  await api("/api/remote/start", { method: "POST", body: { read_only: readOnly } });
  return remoteStatus();
}

async function refreshRemoteBtn() {
  try {
    REMOTE.data = await api("/api/remote");
    updateRemoteBtn(REMOTE.data);
  } catch (e) { /* silencieux au démarrage */ }
}

const LOOPBACK = /^(localhost|127\.|\[?::1)/;
const qrImage = (x) => h("div", { class: "remote-qr-box" }, h("img", { class: "remote-qr",
  src: `data:image/svg+xml;charset=utf-8,${encodeURIComponent(x.qr_svg)}`, alt: `QR code vers ${x.url}` }));
const shareOf = (origin) => api(`/api/remote/share?origin=${encodeURIComponent(origin)}&ws=${encodeURIComponent(S.ws || "")}`);

function qrBlock(x, text) {
  return h("div", { class: "remote-main" }, qrImage(x), h("div", { class: "remote-info" },
    h("span", { class: "muted small" }, text),
    h("div", { class: "remote-url-row" },
      h("input", { type: "text", readonly: true, value: x.url, onclick: (e) => e.target.select() }),
      h("button", { onclick: () => copy(x.url) }, "Copier l'URL"))));
}

/** VM en NAT : seul le PC qui l'héberge la voit. Il relaie le téléphone, avec une commande à coller. */
function relayBlock(host, port, st) {
  const box = h("div", { class: "remote-wrap" }, h("p", { class: "muted" }, "Chargement…"));
  const cmd = (text) => h("div", { class: "remote-cmd" }, h("code", {}, text),
    h("button", { class: "small", onclick: () => copy(text) }, "Copier"));
  const out = h("div", {});
  const other = h("input", { type: "text", class: "grow", placeholder: `192.168.1.20:${port}`, "aria-label": "Adresse à ouvrir sur le téléphone" });
  const show = async () => {
    const origin = other.value.trim();
    if (!origin) return other.focus();
    try { out.replaceChildren(qrBlock(await shareOf(origin.includes("://") ? origin : `http://${origin}`), "Scanne ce QR code avec ton téléphone.")); }
    catch (e) { out.replaceChildren(h("p", { class: "error" }, e.message)); }
  };
  other.onkeydown = (e) => { if (e.key === "Enter") show(); };
  shareOf(`http://${host}:${port}`).then((x) => {
    const guest = st.nat === "VirtualBox" && !st.is_remote_client;       // Windows ne voit même pas la VM
    box.replaceChildren(...(guest ? [
      h("p", { class: "small" }, "VirtualBox cache la VM à Windows. Ajoute d'abord une redirection de port (Configuration, Réseau, Redirection de ports) : "
        + `TCP, port hôte ${port}, port invité ${port}. Ouvre ensuite cette adresse sur Windows, puis clique sur « 📱 QR code » :`),
      cmd(`http://localhost:${port}/${new URL(x.url).hash}`),
    ] : [
      h("ol", { class: "small remote-steps" },
        h("li", {}, "Sur le PC Windows, ouvre PowerShell et colle cette commande. Windows demande une confirmation d'administrateur."),
        h("li", {}, "La session s'ouvre à la nouvelle adresse, avec le QR code à scanner. Le téléphone doit être sur le même réseau que le PC.")),
      cmd(x.relay),
      fold("relais-retrait", "Retirer le relais quand tu as fini", () => [
        h("p", { class: "muted small" }, "Le relais et la règle de pare-feu restent en place après un redémarrage de Windows."), cmd(x.unrelay)]),
    ]),
    fold("relais-adresse", "J'ai déjà une adresse que mon téléphone peut ouvrir", () => [
      h("div", { class: "remote-url-row" }, other, h("button", { class: "small", onclick: show }, "Voir le QR code")), out]));
  }).catch((e) => box.replaceChildren(h("p", { class: "error" }, e.message)));
  return box;
}

const natTitle = (st) => `💻 VM en NAT (${st.nat}) : passe par ton PC Windows`;

/** Session déjà suivie à distance : le QR code de l'adresse ouverte, si un téléphone peut la joindre. */
function renderRemoteClient(st, body) {
  const host = location.hostname, port = location.port || (location.protocol === "https:" ? 443 : 80);
  const blocked = LOOPBACK.test(host) || (st.nat && st.ips.some((i) => i.ip === host));
  const status = h("div", { class: "remote-status on" },
    h("span", { class: "remote-pill" }, h("span", { class: "dot" }), `Tu suis la session sur ${host}:${port}`),
    h("span", { class: "badge ok" }, st.read_only ? "Lecture seule" : "Contrôle complet"));
  const end = h("p", { class: "muted small" }, "Le téléphone aura les mêmes droits que cette page. L'accès se coupe depuis la machine qui fait tourner ChocoScan.");
  if (blocked) {
    body.replaceChildren(h("div", { class: "remote-wrap" }, status,
      h("p", { class: "hint warn-hint" }, `Ton téléphone ne peut pas ouvrir ${host} : seul ce PC voit la machine virtuelle. Ce PC peut lui servir de relais.`),
      relayBlock(host, port, st), end));
    return;
  }
  const qr = h("div", {}, h("p", { class: "muted" }, "Chargement…"));
  shareOf(location.origin).then((x) => qr.replaceChildren(qrBlock(x, "Scanne ce QR code avec ton téléphone, sur le même réseau que ce PC : il ouvre la même session.")))
    .catch((e) => qr.replaceChildren(h("p", { class: "error" }, e.message)));
  body.replaceChildren(h("div", { class: "remote-wrap" }, status, qr,
    fold("relais", "La page ne s'ouvre pas sur le téléphone ? (VM en NAT)", () => relayBlock(host, port, st)), end));
}

function renderRemoteDialog() {
  const st = REMOTE.data;
  const body = $("#remote-body");
  if (!st) {
    body.replaceChildren(h("p", { class: "muted" }, "Chargement…"));
    return;
  }
  updateRemoteBtn(st);

  if (st.is_remote_client) return renderRemoteClient(st, body);

  const roChk = h("input", { type: "checkbox", id: "remote-readonly" });
  roChk.checked = Boolean(st.read_only);
  roChk.onchange = async () => {
    if (!st.active) return;
    try {
      REMOTE.data = await startRemote(roChk.checked);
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
          REMOTE.data = await startRemote(roChk.checked);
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

  const qrEl = cur && cur.qr_svg && !st.nat ? qrImage(cur) : null;       // en NAT, le téléphone ne joindrait pas la VM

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
          h("span", { class: "muted small" }, st.nat
            ? `Cette machine est une VM en NAT : cette adresse s'ouvre sur le PC qui l'héberge, pas sur ton téléphone (${cur.label}).`
            : `Ouvre cette URL (ou scanne le QR code) depuis ton téléphone sur le même réseau (${cur.label}) :`),
          h("div", { class: "remote-url-row" },
            urlInput,
            h("button", { id: "remote-copy-btn", onclick: () => copy(cur.url) }, "Copier l'URL")),
          ifaceBar,
          !st.already_exposed
            ? h("label", { class: "chk opt" }, roChk, "Mode lecture seule (suivi du scan sans pouvoir lancer de commandes)")
            : null))
        : h("p", { class: "hint warn-hint" },
          `Aucune IP réseau locale détectée automatiquement. Utilise l'IP de cette machine sur le port ${st.port}.`),
      cur ? fold("relais", st.nat ? natTitle(st) : "La page ne s'ouvre pas sur le téléphone ? (VM en NAT)",
        () => relayBlock(cur.ip, st.port, st), { open: Boolean(st.nat) }) : null,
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
    let st = await remoteStatus();
    if (!st.active && !st.is_remote_client) {
      st = await startRemote(false);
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
