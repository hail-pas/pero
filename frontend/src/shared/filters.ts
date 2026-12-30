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
