(() => {
  try {
    const scheme = window.localStorage.getItem("graft-color-scheme");
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) {
      meta.setAttribute("content", scheme === "light" || scheme === "dark" ? scheme : "light dark");
    }
    const palette = window.localStorage.getItem("graft-color-palette");
    const allowed = ["indigo", "teal", "white", "paper", "sky", "sage", "rose"];
    document.documentElement.dataset.palette = allowed.includes(palette || "") ? palette : "indigo";
  } catch {
    // Ignore storage errors in restricted contexts.
  }
})();
