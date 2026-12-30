import { Autocomplete, TextField } from "@mui/material";
import { useState } from "react";
import { requestErrorText } from "@/api/client";
import type { UserOption } from "@/api/contracts";
import { t, useLocale } from "@/i18n";
import { useDebouncedLookup, type Lookup } from "@/shared/use-debounced-lookup";

export type UserLookup = Lookup<UserOption[]>;

export function UserPicker({
  lookup,
  value,
  onChange,
  disabled,
  exclude,
  label,
  hint,
}: {
  lookup: UserLookup;
  value: UserOption | null;
  onChange: (value: UserOption | null) => void;
  disabled?: boolean;
  exclude?: string;
  label: string;
  hint: string;
}) {
  useLocale();
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState(false);
  const query = search.trim();
  const {
    data: options = [],
    loading,
    error,
  } = useDebouncedLookup(
    lookup,
    !open || disabled || value || !query ? undefined : query,
    300,
  );

  return (
    <Autocomplete
      sx={{ gridColumn: "1 / -1" }}
      options={options}
      onOpen={() => setOpen(true)}
      onClose={() => setOpen(false)}
      value={value}
      inputValue={value?.username ?? search}
      loading={loading}
      disabled={disabled}
      filterOptions={(users) => users}
      getOptionLabel={(user) => user.username}
      getOptionDisabled={(user) => user.id === exclude}
      isOptionEqualToValue={(a, b) => a.id === b.id}
      onInputChange={(_, text, reason) => {
        if (reason === "input") {
          setSearch(text);
          if (value) onChange(null);
        } else if (reason === "clear") setSearch("");
      }}
      onChange={(_, user) => {
        setSearch("");
        onChange(user);
      }}
      noOptionsText={
        error
          ? requestErrorText(error.cause)
          : query
            ? t("无匹配用户")
            : t("请输入搜索内容")
      }
      loadingText={t("正在搜索…")}
      renderInput={(props) => (
        <TextField
          {...props}
          label={label}
          error={!!error}
          helperText={error ? requestErrorText(error.cause) : hint}
        />
      )}
    />
  );
}
