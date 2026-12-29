import { useEffect, useState } from "react";
import { fetchApi, readJson } from "./api";
import type { Envelope } from "./contracts";

const changed = "pero-inbox-changed";
export function inboxChanged() {
  window.dispatchEvent(new Event(changed));
}

type Summary = { count?: number; stale: boolean };
export function useInboxSummary(scope?: string) {
  const [summary, setSummary] = useState<Summary>({ stale: false });
  useEffect(() => {
    let pending: AbortController | undefined;
    let dirty = false;
    let expired = false;
    let timer: number | undefined;
    function expire() {
      expired = true;
      stop();
      setSummary({ stale: true });
    }
    function stop() {
      clearInterval(timer);
      timer = undefined;
      pending?.abort();
      pending = undefined;
      dirty = false;
    }
    async function refresh() {
      if (expired) return;
      if (document.visibilityState !== "visible") {
        stop();
        return;
      }
      timer ??= window.setInterval(refresh, 30000);
      if (pending) return;
      const controller = new AbortController();
      pending = controller;
      const timeout = window.setTimeout(() => controller.abort(), 15000);
      try {
        const response = await fetchApi("/account/messages/summary", {
          signal: controller.signal,
          redirect: "manual",
        });
        if (controller !== pending) return;
        if (
          response.type === "opaqueredirect" ||
          response.status === 401 ||
          response.status === 403
        ) {
          expire();
          return;
        }
        if (!response.ok) throw new Error("unavailable");
        const result = (await readJson(response)) as Envelope;
        if (controller !== pending) return;
        if (result.view || result.redirect) {
          expire();
          return;
        }
        const count = result.data?.unread_count;
        if (
          result.code !== 0 ||
          count == null ||
          !Number.isSafeInteger(count) ||
          count < 0
        )
          throw new Error("invalid_response");
        if (result.data?.inbox_scope !== scope) {
          expire();
          return;
        }
        if (!dirty) setSummary({ count, stale: false });
      } catch {
        if (controller === pending && !dirty)
          setSummary((previous) => ({ ...previous, stale: true }));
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
    function invalidate() {
      if (pending) dirty = true;
      else void refresh();
    }
    const channel =
      typeof BroadcastChannel === "undefined"
        ? undefined
        : new BroadcastChannel(changed);
    channel?.addEventListener("message", invalidate);
    function localChange() {
      channel?.postMessage("refresh");
      invalidate();
    }
    window.addEventListener(changed, localChange);
    window.addEventListener("focus", invalidate);
    document.addEventListener("visibilitychange", refresh);
    // StrictMode immediately disposes its first effect. Start only the live watcher.
    queueMicrotask(() => {
      if (!expired) void refresh();
    });
    return () => {
      expired = true;
      stop();
      channel?.close();
      window.removeEventListener(changed, localChange);
      window.removeEventListener("focus", invalidate);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [scope]);
  return summary;
}
