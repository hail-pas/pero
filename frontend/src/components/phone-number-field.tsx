import {
  Autocomplete,
  createFilterOptions,
  Stack,
  TextField,
  type TextFieldProps,
} from "@mui/material";
import parsePhoneNumber, {
  getCountries,
  getCountryCallingCode,
  type CountryCode,
} from "libphonenumber-js/mobile";
import { useMemo, useRef, useState } from "react";
import { t, useLocale } from "../i18n";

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

type CountryOption = { country: CountryCode; label: string; dialCode: string };
const filterCountries = createFilterOptions<CountryOption>({
  stringify: ({ label, dialCode, country }) =>
    `${label} ${dialCode} ${country}`,
});

function DialCodePicker({
  country,
  disabled,
  onChange,
}: {
  country?: CountryCode;
  disabled?: boolean;
  onChange: (country: CountryCode) => void;
}) {
  const { locale } = useLocale();
  const [query, setQuery] = useState<string>();
  const options = useMemo(() => {
    const names = new Intl.DisplayNames([locale], { type: "region" });
    return getCountries()
      .map((country) => ({
        country,
        label: names.of(country) ?? country,
        dialCode: `+${getCountryCallingCode(country)}`,
      }))
      .sort((a, b) => a.label.localeCompare(b.label, locale));
  }, [locale]);
  const selected = options.find((option) => option.country === country);

  return (
    <Autocomplete
      autoHighlight
      disableClearable={!!country}
      options={options}
      value={selected ?? null}
      inputValue={query ?? selected?.dialCode ?? ""}
      onInputChange={(_, text, reason) => {
        setQuery(reason === "input" ? text : undefined);
      }}
      onClose={() => setQuery(undefined)}
      disabled={disabled}
      onChange={(_, option) => {
        if (option) onChange(option.country);
      }}
      onKeyDown={(event) => {
        if (event.key === "Enter" && !event.nativeEvent.isComposing)
          event.preventDefault();
      }}
      filterOptions={filterCountries}
      getOptionKey={(option) => option.country}
      getOptionLabel={(option) => option.dialCode}
      renderOption={({ key, ...props }, option) => (
        <li key={key} {...props}>
          {option.label} {option.dialCode}
        </li>
      )}
      renderInput={(props) => <TextField {...props} label={t("区号")} />}
      openText={t("选择区号")}
      closeText={t("收起区号列表")}
      noOptionsText={t("没有匹配的区号")}
      sx={{
        width: 96,
        flexShrink: 0,
        "& .MuiAutocomplete-inputRoot": { py: 0.5 },
      }}
      slotProps={{
        popper: { placement: "bottom-start", sx: { minWidth: 224 } },
        listbox: { sx: { maxHeight: 320 } },
      }}
    />
  );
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
