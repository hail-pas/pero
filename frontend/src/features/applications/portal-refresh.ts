import type { PortalListing, ViewDataMap } from "@/api/contracts";

// Only the query input remains editable while replacing catalogue results.
export function searchOnly(current: string, destination: string) {
  const from = new URLSearchParams(current);
  const to = new URLSearchParams(destination);
  if (from.has("app") || to.has("app") || from.get("q") === to.get("q"))
    return false;
  for (const params of [from, to]) {
    params.delete("q");
    params.delete("page");
  }
  return from.toString() === to.toString();
}

// Keep the server clock and the browser's monotonic clock in separate domains.
export function portalRefreshAt(
  data: ViewDataMap["AdmissionView"],
  recent: boolean,
) {
  const now = Date.parse(data.observed_at);
  const day = 86_400_000;
  let next = Infinity;
  const consider = (value?: string | null, offset = 0) => {
    if (!value) return;
    const at = Date.parse(value) + offset;
    if (at > now && at < next) next = at;
  };
  const inspect = (row: PortalListing) => {
    consider(row.notice_change);
    consider(row.access?.until);
    if (!row.expiring) consider(row.access?.until, -day);
    consider(row.access?.direct_until);
    consider(row.request_retry_at);
    if (row.request_status === "pending") consider(row.request_expiry);
    if (recent) consider(row.last_opened_at, 30 * day);
  };
  data.rows.forEach(inspect);
  if (data.selected_app) {
    inspect(data.selected_app);
    consider(data.selected_app.invited?.expires_at);
  }
  for (const group of data.selected_app?.access?.groups ?? [])
    consider(group.until);
  if (Number.isFinite(next)) return performance.now() + (next - now) + 200;
}
