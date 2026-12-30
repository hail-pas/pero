export function focusRecord(node: HTMLDivElement | null) {
  node?.focus();
  node?.scrollIntoView({ block: "center" });
}
