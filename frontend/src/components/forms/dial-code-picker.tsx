import { Autocomplete, createFilterOptions, TextField } from "@mui/material";
import {
  getCountries,
  getCountryCallingCode,
  type CountryCode,
} from "libphonenumber-js/mobile";
import { useMemo, useState } from "react";
import { t, useLocale } from "@/i18n";

type CountryOption = { country: CountryCode; label: string; dialCode: string };
const filterCountries = createFilterOptions<CountryOption>({
  stringify: ({ label, dialCode, country }) =>
    `${label} ${dialCode} ${country}`,
});

export default function DialCodePicker({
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
