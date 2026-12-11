// Thème de l'interface. Chargé dans <head> pour l'appliquer avant l'affichage
// (pas de flash du thème par défaut). Les couleurs sont dans style.css.
(function () {
  const THEMES = [
    { id: "nuit", label: "Nuit", help: "Le thème d'origine, bleu nuit" },
    { id: "chocolat", label: "Chocolat", help: "Brun et caramel" },
    { id: "terminal", label: "Terminal", help: "Vert sur noir, police mono" },
    { id: "clair", label: "Clair", help: "Fond clair, console sombre" },
    { id: "contraste", label: "Contraste élevé", help: "Noir, blanc et jaune, très lisible" },
  ];
  const HEX = /^#[0-9a-f]{6}$/i;
  const ACCENT_VARS = ["--accent", "--accent2", "--on-accent"];

  // Texte sombre ou clair sur la couleur d'accent, selon sa luminance
  function onColor(hex) {
    const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
      .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b > 0.35 ? "#0a0c20" : "#ffffff";
  }

  function apply(theme, accent) {
    const root = document.documentElement;
    root.dataset.theme = THEMES.some((t) => t.id === theme) ? theme : "nuit";
    if (accent && HEX.test(accent)) {
      root.style.setProperty("--accent", accent);
      // Variante pour les titres et liens : l'accent mélangé à la couleur du texte
      root.style.setProperty("--accent2", `color-mix(in srgb, ${accent} 65%, var(--text))`);
      root.style.setProperty("--on-accent", onColor(accent));
    } else {
      ACCENT_VARS.forEach((v) => root.style.removeProperty(v));
    }
  }

  function get() {
    let theme = "nuit", accent = "";
    try { theme = localStorage.getItem("chocotheme") || theme; accent = localStorage.getItem("chocoaccent") || ""; }
    catch (e) { /* stockage indisponible : thème par défaut */ }
    return { theme, accent: HEX.test(accent) ? accent : "" };
  }

  function save(theme, accent) {
    try {
      localStorage.setItem("chocotheme", theme);
      if (accent) localStorage.setItem("chocoaccent", accent); else localStorage.removeItem("chocoaccent");
    } catch (e) { /* tant pis : le thème vaut pour cette page */ }
    apply(theme, accent);
  }

  window.ChocoTheme = { THEMES, apply, get, save };
  const cur = get();
  apply(cur.theme, cur.accent);
})();
