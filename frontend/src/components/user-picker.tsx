import { Autocomplete, TextField } from "@mui/material";
import { useEffect, useState } from "react";
import { requestErrorText } from "../api";
import type { UserOption } from "../contracts";
import { t, useLocale } from "../i18n";

export type UserLookup = (
  query: string,
  signal: AbortSignal,
) => Promise<UserOption[]>;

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
  const [options, setOptions] = useState<UserOption[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<{ cause: unknown }>();
  const query = search.trim();
  useEffect(() => {
    setOptions([]);
    setError(undefined);
    if (!query || value) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    const timer = setTimeout(async () => {
      try {
        const users = await lookup(query, controller.signal);
        if (!controller.signal.aborted) setOptions(users);
      } catch (cause) {
        if (!controller.signal.aborted) setError({ cause });
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }, 300);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [query, value, lookup]);

  return (
    <Autocomplete
      sx={{ gridColumn: "1 / -1" }}
      options={options}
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
