// Être prévenu : un son et le titre de l'onglet quand un shell, un flag ou un long scan arrive.
"use strict";

// ── Alertes ───────────────────────────────────────────────────────────────────
const ALERT = { on: localStorage.getItem("chocoalerts") !== "0", title: document.title, unseen: 0,
  audio: null, running: new Set(), sent: [] };
const LONG_JOB = 60;                              // secondes : en dessous, tu regardes encore

function beep() {
  const ctx = ALERT.audio;
  if (!ctx) return;                               // le navigateur n'autorise le son qu'après un clic
  ctx.resume?.();
  [660, 880].forEach((freq, i) => {
    const osc = ctx.createOscillator(), gain = ctx.createGain(), at = ctx.currentTime + i * 0.16;
    osc.frequency.value = freq;
    gain.gain.setValueAtTime(0.12, at);
    gain.gain.exponentialRampToValueAtTime(0.001, at + 0.15);
    osc.connect(gain).connect(ctx.destination);
    osc.start(at); osc.stop(at + 0.16);
  });
}

function alertUser(text) {
  if (!ALERT.on) return;
  ALERT.sent = [...ALERT.sent.slice(-19), text];
  beep();
  if (document.hidden || !document.hasFocus()) {
    ALERT.unseen += 1;
    document.title = `(${ALERT.unseen}) ${text} · ${ALERT.title}`;
    // Seulement en localhost ou HTTPS : ailleurs le navigateur refuse les notifications
    if (window.Notification && Notification.permission === "granted") new Notification("ChocoScan", { body: text });
  }
}

function seenAlerts() {
  ALERT.unseen = 0;
  document.title = ALERT.title;
}

// Un job long vient de finir : on le dit une fois
function alertJob(job) {
  if (job.status === "running") { ALERT.running.add(job.id); return; }
  if (!ALERT.running.delete(job.id) || job.status === "cancelled") return;
  if ((job.ended || 0) - (job.started || 0) < LONG_JOB) return;
  alertUser(`${job.status === "failed" ? "✗" : "✓"} ${job.tool_name} ${job.status === "failed" ? "a échoué" : "est fini"} (${job.workspace})`);
}

function drawAlertButton() {
  const btn = $("#alerts-btn");
  btn.textContent = ALERT.on ? "🔔" : "🔕";
  btn.title = ALERT.on ? "Alertes activées : son et titre d'onglet (shell, flag, long scan). Clic pour couper."
    : "Alertes coupées. Clic pour les activer.";
  btn.setAttribute("aria-pressed", String(ALERT.on));
}

function setupAlerts() {
  const unlock = () => {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (Ctx && !ALERT.audio) ALERT.audio = new Ctx();
  };
  document.addEventListener("pointerdown", unlock, { once: true });
  window.addEventListener("focus", seenAlerts);
  $("#alerts-btn").onclick = () => {
    ALERT.on = !ALERT.on;
    localStorage.setItem("chocoalerts", ALERT.on ? "1" : "0");
    drawAlertButton();
    if (!ALERT.on) return seenAlerts();
    unlock(); beep();
    if (window.Notification && Notification.permission === "default") Notification.requestPermission();
    toast("Alertes activées");
  };
  drawAlertButton();
}
