// A tab switch can deliver visibilitychange and focus together. Let focus
// consume the pending resume, but never drop a later, independent focus.
export function watchPageVisibility(resume: () => void, pause: () => void) {
  let pending: number | undefined;
  function focus() {
    window.clearTimeout(pending);
    if (document.visibilityState === "visible") resume();
  }
  function visibility() {
    window.clearTimeout(pending);
    if (document.visibilityState === "visible")
      pending = window.setTimeout(focus, 0);
    else pause();
  }
  window.addEventListener("focus", focus);
  document.addEventListener("visibilitychange", visibility);
  return () => {
    window.clearTimeout(pending);
    window.removeEventListener("focus", focus);
    document.removeEventListener("visibilitychange", visibility);
  };
}
