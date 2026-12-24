// Apparence (voir theme.js).
"use strict";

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
