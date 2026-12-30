import { useCallback, useEffect, useRef, type RefObject } from "react";
import { watchPageVisibility } from "@/shared/page-visibility";

// Resume and deadline refreshes share one guard. Navigation, a modal or a
// newer payload can replace the timer without restarting the server delay.
export function usePageRefresh({
  enabled,
  sequence,
  busy,
  writing,
  pendingRequests,
  refresh,
  refreshAt,
}: {
  enabled: boolean;
  sequence: number;
  busy: boolean;
  writing: boolean;
  pendingRequests: RefObject<number>;
  refresh: () => Promise<void>;
  refreshAt?: number;
}) {
  const resumePending = useRef(false);
  useEffect(() => {
    if (!enabled) {
      resumePending.current = false;
      return;
    }
    let timer: number | undefined;
    // A fast reload may commit a new sequence without rendering a busy frame.
    let requested = false;
    const revalidate = () => {
      // A timer or focus event can fire before React commits the pending state.
      if (document.visibilityState !== "visible") return;
      if (busy || writing || pendingRequests.current || requested) {
        // Another tab may have changed the session or permissions after the
        // in-flight read started. Coalesce resume events until it completes.
        resumePending.current = true;
        return;
      }
      resumePending.current = false;
      requested = true;
      void refresh();
    };
    const schedule = () => {
      if (refreshAt === undefined || document.visibilityState !== "visible")
        return;
      const remaining = refreshAt - performance.now();
      if (remaining <= 0) revalidate();
      else
        timer = window.setTimeout(
          schedule,
          Math.min(2147483647, Math.ceil(remaining)),
        );
    };
    const cancelDeadline = () => window.clearTimeout(timer);
    if (!busy && !writing) {
      if (resumePending.current) revalidate();
      else schedule();
    }
    const unsubscribe = watchPageVisibility(() => {
      cancelDeadline();
      revalidate();
    }, cancelDeadline);
    return () => {
      cancelDeadline();
      unsubscribe();
    };
  }, [enabled, sequence, busy, writing, pendingRequests, refresh, refreshAt]);

  // A read started after a successful write already covers earlier focus
  // events. A focus during that read must still queue its own follow-up.
  return useCallback(() => {
    resumePending.current = false;
    return refresh();
  }, [refresh]);
}
