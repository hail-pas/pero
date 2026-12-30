import { watchPageVisibility } from "@/shared/page-visibility";
import { fetchApi, readJson } from "./client";
import type { ActionResponse, Envelope } from "./contracts";

type Data = NonNullable<ActionResponse["data"]>;

// One outstanding poll per summary. A change during a request discards its
// stale result and schedules exactly one follow-up.
export function watchSummary(
  path: string,
  receive: (data: Data, expired: () => void) => void,
  expire: () => void,
  {
    initial = false,
    refreshOnResume,
    failed,
    changed,
  }: {
    initial?: boolean;
    refreshOnResume?: () => boolean;
    failed?: () => void;
    changed?: string;
  } = {},
) {
  let pending: AbortController | undefined;
  let dirty = false;
  let stopped = false;
  let timer: number | undefined;

  function schedule() {
    // An event-driven read replaces the next scheduled poll.
    window.clearTimeout(timer);
    timer = window.setTimeout(refresh, 30_000);
  }

  function pause() {
    window.clearTimeout(timer);
    timer = undefined;
    pending?.abort();
    pending = undefined;
    dirty = false;
  }

  function invalidate() {
    if (pending) dirty = true;
    else void refresh();
  }

  async function refresh() {
    if (stopped) return;
    if (document.visibilityState !== "visible") return pause();
    if (pending) return;
    schedule();
    const controller = new AbortController();
    pending = controller;
    const timeout = window.setTimeout(() => controller.abort(), 15_000);
    try {
      const response = await fetchApi(path, {
        signal: controller.signal,
        redirect: "manual",
      });
      if (controller !== pending) return;
      if (
        response.type === "opaqueredirect" ||
        response.status === 401 ||
        response.status === 403
      )
        return expired();
      if (!response.ok) throw new Error("unavailable");
      const result = (await readJson(response)) as Envelope;
      if (controller !== pending) return;
      if (result.view || result.redirect) return expired();
      if (result.code !== 0 || !result.data)
        throw new Error("invalid_response");
      if (!dirty) receive(result.data, expired);
    } catch {
      if (controller === pending && !dirty) failed?.();
    } finally {
      clearTimeout(timeout);
      if (controller === pending) {
        pending = undefined;
        if (dirty) {
          dirty = false;
          void refresh();
        }
      }
    }
  }

  function expired() {
    stopped = true;
    pause();
    expire();
  }

  const channel =
    changed && typeof BroadcastChannel !== "undefined"
      ? new BroadcastChannel(changed)
      : undefined;
  function localChange() {
    channel?.postMessage("refresh");
    invalidate();
  }
  channel?.addEventListener("message", invalidate);
  if (changed) window.addEventListener(changed, localChange);
  const unsubscribe = watchPageVisibility(() => {
    if (stopped) return;
    if (refreshOnResume?.() !== false) invalidate();
    else schedule();
  }, pause);
  if (initial && document.visibilityState === "visible") schedule();
  else queueMicrotask(refresh);
  return () => {
    stopped = true;
    pause();
    channel?.close();
    if (changed) window.removeEventListener(changed, localChange);
    unsubscribe();
  };
}
