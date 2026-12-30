import type { Page } from "@playwright/test";

export function waitForPost(page: Page, path?: string) {
  return page.waitForRequest(
    (req) =>
      req.method() === "POST" &&
      (!path || new URL(req.url()).pathname === path),
  );
}

export function setVisibility(
  page: Page,
  state: DocumentVisibilityState,
  focus = false,
) {
  return page.evaluate(
    ({ state, focus }) => {
      Object.defineProperties(document, {
        visibilityState: { value: state, configurable: true },
        hidden: { value: state === "hidden", configurable: true },
      });
      document.dispatchEvent(new Event("visibilitychange"));
      if (focus) window.dispatchEvent(new Event("focus"));
    },
    { state, focus },
  );
}
