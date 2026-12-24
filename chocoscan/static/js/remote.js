// Suivre ailleurs : accès depuis un autre appareil.
"use strict";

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
