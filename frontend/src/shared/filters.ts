import { useSearchParams, type NavigateOptions } from "react-router-dom";

// Editing a filter resets only the page belonging to that list.
export function filterParams(
  values: Record<string, unknown>,
  current?: URLSearchParams | string,
  pageKey = "page",
) {
  const next = new URLSearchParams(current);
  next.delete(pageKey);
  for (const [key, value] of Object.entries(values)) {
    if (value == null || value === "") next.delete(key);
    else next.set(key, String(value));
  }
  return next;
}

// A same-URL navigation reruns the loader and can discard local form state.
export function useListFilters(pageKey = "page") {
  const [params, setParams] = useSearchParams();
  function apply(values: Record<string, unknown>, options?: NavigateOptions) {
    const next = filterParams(values, params, pageKey);
    if (next.toString() !== params.toString()) return setParams(next, options);
  }
  return { params, apply };
}
