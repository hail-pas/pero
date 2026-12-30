import { useEffect, useState } from "react";
import { watchSummary } from "@/api/summary";

const changed = "pero-inbox-changed";
export function inboxChanged() {
  window.dispatchEvent(new Event(changed));
}

type Summary = { count?: number; stale: boolean };
export function useInboxSummary(scope: string) {
  const [summary, setSummary] = useState<Summary>({ stale: false });
  useEffect(() => {
    if (!scope) return;
    return watchSummary(
      "/account/messages/summary",
      (data, expired) => {
        const count = data.unread_count;
        if (count == null || !Number.isSafeInteger(count) || count < 0)
          throw new Error("invalid_response");
        if (data.inbox_scope !== scope) return expired();
        setSummary((previous) =>
          previous.count === count && !previous.stale
            ? previous
            : { count, stale: false },
        );
      },
      () => setSummary({ stale: true }),
      {
        changed,
        failed: () =>
          setSummary((previous) =>
            previous.stale ? previous : { ...previous, stale: true },
          ),
      },
    );
  }, [scope]);
  return summary;
}
