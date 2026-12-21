(() => {
  try {
    const stored = window.localStorage.getItem("graft-color-scheme");
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (!meta) return;
    if (stored === "light" || stored === "dark") {
      meta.setAttribute("content", stored);
    } else {
      meta.setAttribute("content", "light dark");
    }
  } catch {
    // Ignore storage errors in restricted contexts.
  }
})();
