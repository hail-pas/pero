import { getLocale } from "@/i18n";

export const lower = (value: unknown) => String(value ?? "").toLowerCase();

// Lists reuse the same formats across rows. A device time-zone change can
// change the local offset while the tab is still open.
const dateFormats = new Map<string, Intl.DateTimeFormat>();
export function date(value?: string | null, includeTime = true) {
  const instant = value ? new Date(value) : undefined;
  if (!instant || Number.isNaN(instant.getTime())) return "—";
  const locale = getLocale();
  const key = `${locale}:${includeTime}:${instant.getTimezoneOffset()}`;
  let format = dateFormats.get(key);
  if (!format) {
    format = new Intl.DateTimeFormat(locale, {
      dateStyle: "medium",
      ...(includeTime && { timeStyle: "medium" }),
    });
    dateFormats.set(key, format);
  }
  return format.format(instant);
}

export function dateTimeInput(value: string) {
  const instant = new Date(value);
  if (Number.isNaN(instant.getTime())) return "";
  const local = new Date(
    instant.getTime() - instant.getTimezoneOffset() * 60_000,
  );
  return local.toISOString().slice(0, 16);
}
