// Liaison temps réel avec le serveur (WebSocket).
"use strict";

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
    touchPath();                                  // le chemin d'attaque suit chaque étape
    if (msg.type === "job" && !INSTALLS.has(msg.job.id)) alertJob(msg.job);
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
    } else if (msg.type === "shell_connected") {
      alertUser(`🐚 Shell reçu (${msg.workspace})`);
      if (msg.workspace !== S.ws) return toast(`Shell connecté sur ${msg.workspace}`);
      toast(`Shell connecté : ${msg.info || msg.job}`);
      refreshShells();
    } else if (msg.type === "flag_detected" && msg.workspace === S.ws) {
      alertUser("🏁 Flag");
      showFlagBanner(msg);
      toast(msg.noted ? `🏁 ${msg.label} noté dans le journal` : "🏁 Un flag, peut-être : à confirmer au-dessus de la console");
    } else if (msg.type === "jobs" && msg.workspace === S.ws) {
      await refreshJobs();
    } else if (msg.type === "state" && msg.workspace === S.ws) {
      await refreshState({ keep: true });
    }
  };
  sock.onclose = (ev) => { lost = true; if (ev.code !== 4401) setTimeout(connect, 1500); };
}
