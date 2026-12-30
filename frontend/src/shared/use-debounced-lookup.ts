import { useEffect, useState } from "react";

export type Lookup<T> = (query: string, signal: AbortSignal) => Promise<T>;

// Undefined disables a lookup. An empty query can still request the first
// page. Include scope and pagination in the lookup callback's dependencies.
export function useDebouncedLookup<T>(
  lookup: Lookup<T>,
  query: string | undefined,
  delay: number,
  onFailure?: (cause: unknown) => void,
) {
  const [result, setResult] = useState<{
    lookup: Lookup<T>;
    query: string;
    data?: T;
    error?: { cause: unknown };
  }>();

  useEffect(() => {
    setResult(undefined);
    if (query === undefined) return;
    const controller = new AbortController();
    const { signal } = controller;
    const timer = window.setTimeout(async () => {
      try {
        const data = await lookup(query, signal);
        if (!signal.aborted) setResult({ lookup, query, data });
      } catch (cause) {
        if (signal.aborted) return;
        setResult({ lookup, query, error: { cause } });
        onFailure?.(cause);
      }
    }, delay);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [lookup, query, delay, onFailure]);

  // Never offer a previous selection while the new effect is waiting to run.
  const current =
    result?.lookup === lookup && result.query === query ? result : undefined;
  return {
    data: current?.data,
    error: current?.error,
    loading: query !== undefined && !current,
  };
}
