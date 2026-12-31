import parsePhoneNumber, {
  getCountryCallingCode,
} from "libphonenumber-js/mobile";
import type { PhoneNumberDraft, PhoneNumberMode } from "./phone-number-field";

export function createPhoneDraft(
  value: string,
  mode: PhoneNumberMode = "national",
): PhoneNumberDraft {
  if (mode === "national" && value.startsWith("+")) {
    const number = parsePhoneNumber(value, { extract: false });
    if (number?.country)
      return { mode, country: number.country, text: number.nationalNumber };
  }
  return { mode, text: value };
}

// Empty is a valid optional field. Null keeps an unfinished or invalid draft
// from being submitted, including when the phone number is optional.
export function phoneSubmissionValue({
  mode,
  text,
  country,
}: PhoneNumberDraft) {
  if (!text.trim()) return "";
  let candidate = text.replace(/[\s()-]/g, "");
  if (mode === "national") {
    if (!country || !/^\d+$/.test(candidate)) return null;
    // Supply the dial code explicitly so the parser does not infer one from the local digits.
    candidate = `+${getCountryCallingCode(country)}${candidate}`;
  } else if (!/^\+\d+$/.test(candidate)) {
    return null;
  }

  const number = parsePhoneNumber(candidate, { extract: false });
  if (!number || !/^\+[1-9]\d{6,14}$/.test(number.number)) return null;
  const type = number.getType();
  return type === "MOBILE" || type === "FIXED_LINE_OR_MOBILE"
    ? number.number
    : null;
}
