import { Stack, TextField, type TextFieldProps } from "@mui/material";
import parsePhoneNumber, {
  getCountryCallingCode,
  type CountryCode,
} from "libphonenumber-js/mobile";
import { lazy, useRef } from "react";
import { t } from "@/i18n";

// International sign-in and recovery accept the complete number directly.
const DialCodePicker = lazy(() => import("./dial-code-picker"));

export type PhoneNumberMode = "national" | "international";
export type PhoneNumberDraft = {
  mode: PhoneNumberMode;
  text: string;
  country?: CountryCode;
};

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

export function phoneInputError(draft: PhoneNumberDraft) {
  if (draft.mode === "national") {
    if (!draft.country) return "请先选择区号";
    if (draft.text.trimStart().startsWith("+"))
      return "选择区号，右侧只填本地手机号。";
  }
  return "请输入有效的手机号";
}

type PhoneNumberFieldProps = Pick<
  TextFieldProps,
  | "name"
  | "label"
  | "required"
  | "autoComplete"
  | "disabled"
  | "error"
  | "helperText"
  | "onBlur"
  | "sx"
> & {
  draft: PhoneNumberDraft;
  onChange: (draft: PhoneNumberDraft) => void;
};

export function PhoneNumberField({
  draft,
  onChange,
  autoComplete,
  helperText,
  sx,
  ...props
}: PhoneNumberFieldProps) {
  const input = useRef<HTMLInputElement>(null);
  const national = draft.mode === "national";
  return (
    <Stack direction="row" spacing={1.5} sx={sx}>
      {national && (
        <DialCodePicker
          country={draft.country}
          disabled={props.disabled}
          onChange={(country) => {
            onChange({ ...draft, country });
            input.current?.focus();
          }}
        />
      )}
      <TextField
        {...props}
        type="tel"
        fullWidth
        sx={{ minWidth: 0 }}
        inputRef={input}
        autoComplete={autoComplete ?? (national ? "tel-national" : "tel")}
        slotProps={{ htmlInput: { inputMode: national ? "numeric" : "tel" } }}
        helperText={
          helperText ||
          t(
            national
              ? "选择区号，右侧只填本地手机号。"
              : "输入含国际区号的手机号，例如 +86 138 0000 0000。",
          )
        }
        value={draft.text}
        onChange={(event) => onChange({ ...draft, text: event.target.value })}
      />
    </Stack>
  );
}
