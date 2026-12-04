import { t } from "../i18n";

export function deviceName(agent?: string | null) {
  if (!agent) return t("未知设备");
  const browser = /Edg\//.test(agent)
    ? "Edge"
    : /Firefox|FxiOS/.test(agent)
      ? "Firefox"
      : /Chrome|CriOS/.test(agent)
        ? "Chrome"
        : /Safari/.test(agent)
          ? "Safari"
          : "";
  const platform = /iPhone|iPad|Android|Windows|Macintosh|Linux/.exec(
    agent,
  )?.[0];
  const parts = [browser, platform === "Macintosh" ? "macOS" : platform].filter(
    Boolean,
  );
  return parts.length ? parts.join(" · ") : agent;
}
