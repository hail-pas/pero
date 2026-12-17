import { t } from "../i18n";

export function deviceName(agent?: string | null, fallback?: string) {
  if (!agent) return fallback ?? t("未知设备");
  const browser = /Edg(?:A|iOS)?\//.test(agent)
    ? "Edge"
    : /Firefox|FxiOS/.test(agent)
      ? "Firefox"
      : /Chrome|CriOS/.test(agent)
        ? "Chrome"
        : /Safari/.test(agent)
          ? "Safari"
          : "";
  // Android agents commonly include Linux before the platform name.
  const platform =
    /iPhone|iPad|Android|Windows|Macintosh/.exec(agent)?.[0] ??
    /Linux/.exec(agent)?.[0];
  const parts = [browser, platform === "Macintosh" ? "macOS" : platform].filter(
    Boolean,
  );
  return parts.length ? parts.join(" · ") : (fallback ?? agent);
}
