import type { Values } from "@/api/contracts";
import { t } from "@/i18n";
import { date } from "@/shared/format";

export function accessExpiry(value: Values[string]) {
  return value ? date(String(value)) : t("永久有效");
}
