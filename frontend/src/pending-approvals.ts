import { useEffect, useState } from "react";
import { fetchApi, readJson } from "./api";
import type { Approvals, Envelope } from "./contracts";

export function appRequestsLink(appId: string) {
  return `/dashboard/apps/${appId}/members#pending-approvals`;
}

export function usePendingApprovals(
  scope: string | undefined,
  locationKey: string,
  revision: number,
  initial: Approvals | undefined,
) {
  const [summary, setSummary] = useState<{
    scope: string;
    locationKey: string;
    initial: Approvals | undefined;
    data: Approvals | null;
  }>();

  useEffect(() => {
    if (!scope) {
      setSummary(undefined);
      return;
    }
    const controller = new AbortController();
    const update = (data: Approvals | null) => {
      if (!controller.signal.aborted)
        setSummary({ scope, locationKey, initial, data });
    };
    let loading = false;
    const refresh = async () => {
      if (loading || document.visibilityState !== "visible") return;
      loading = true;
      try {
        const response = await fetchApi("/dashboard/pending-approvals", {
          signal: controller.signal,
          redirect: "manual",
        });
        if (
          response.type === "opaqueredirect" ||
          response.status === 401 ||
          response.status === 403
        ) {
          update(null);
          return;
        }
        if (!response.ok) return;
        const result = (await readJson(response)) as Envelope;
        if (!result.view && result.redirect) {
          update(null);
          return;
        }
        const data = !result.view ? result.data : undefined;
        if (data?.approvals && data.approval_apps)
          update({
            approvals: data.approvals,
            approval_apps: data.approval_apps,
          });
      } catch {
        // Keep the last count during temporary failures and retry at the next poll.
      } finally {
        loading = false;
      }
    };
    if (!initial) void refresh();
    const timer = window.setInterval(refresh, 30_000);
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      controller.abort();
      window.clearInterval(timer);
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [scope, locationKey, revision, initial]);

  return summary &&
    summary.scope === scope &&
    summary.locationKey === locationKey &&
    summary.initial === initial
    ? summary.data
    : initial;
}
