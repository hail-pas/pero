import { useLayoutEffect, useRef } from "react";
import { useLocation } from "react-router-dom";
import { request, RequestError } from "@/api/client";

// These POSTs only preview changes. Closing the dialog or leaving the route
// must also discard any login redirect returned by the old preview.
export function useChangePreview(endpoint: string, csrfToken: string) {
  const location = useLocation();
  const pending = useRef<AbortController | null>(null);
  useLayoutEffect(
    () => () => pending.current?.abort(),
    [endpoint, csrfToken, location.key],
  );

  return async (change: object) => {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    const { signal } = controller;
    try {
      const result = await request(
        endpoint,
        { csrf_token: csrfToken, change: JSON.stringify(change) },
        { signal, returnTo: location.pathname + location.search },
      );
      if (signal.aborted) return;
      if (result.view) throw new RequestError("forbidden", 403);
      if (result.redirect) {
        window.location.assign(result.redirect);
        return;
      }
      const data = result.data;
      if (!data?.preview_digest || typeof data.preview_digest !== "string")
        throw new RequestError("invalid_response");
      return { data, digest: data.preview_digest };
    } catch (error) {
      if (!signal.aborted) throw error;
    } finally {
      if (pending.current === controller) pending.current = null;
    }
  };
}
