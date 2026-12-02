// Use the same explicit overrides as ThemeProvider before the first paint.
(() => {
  let mode;
  try {
    mode = localStorage.getItem("pero.theme");
  } catch {}

  if (mode === "light" || mode === "dark") {
    document.documentElement.dataset.colorScheme = mode;
  }
})();
