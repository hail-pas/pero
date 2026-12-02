import { enUS, zhCN } from "@mui/material/locale";
import type { ThemeProviderProps as MuiThemeProviderProps } from "@mui/material/styles";
import { useMemo, type ReactNode } from "react";
import { useLocale } from "../i18n";

import CssBaseline from "@mui/material/CssBaseline";
import { ThemeProvider as ThemeVarsProvider } from "@mui/material/styles";

import { createTheme } from "./create-theme";

import type {} from "./extend-theme-types";

const modeStorageKey = "pero.theme";
const unavailableStorage = {
  get: (fallback: unknown) => fallback,
  set: () => {},
  subscribe: () => () => {},
};
const storageManager: NonNullable<MuiThemeProviderProps["storageManager"]> = ({
  key,
  storageWindow,
}) => {
  // The app uses the built-in light and dark schemes without scheme overrides.
  if (key !== modeStorageKey || !storageWindow) return unavailableStorage;

  let storage: Storage;
  try {
    storage = storageWindow.localStorage;
  } catch {
    return unavailableStorage;
  }

  const readMode = () => {
    const mode = storage.getItem(key);
    return mode === "light" || mode === "dark" ? mode : "system";
  };
  return {
    get: readMode,
    set(mode) {
      try {
        if (mode === "system") storage.removeItem(key);
        else storage.setItem(key, mode);
      } catch {}
    },
    subscribe(handler) {
      const onStorage = (event: StorageEvent) => {
        if (
          event.storageArea === storage &&
          (event.key === key || event.key === null)
        ) {
          handler(readMode());
        }
      };
      storageWindow.addEventListener("storage", onStorage);
      return () => storageWindow.removeEventListener("storage", onStorage);
    },
  };
};

export function ThemeProvider({ children }: { children: ReactNode }) {
  const { locale } = useLocale();
  const theme = useMemo(
    () =>
      createTheme({
        themeOverrides: locale === "en" ? enUS : zhCN,
      }),
    [locale],
  );

  return (
    <ThemeVarsProvider
      theme={theme}
      defaultMode="system"
      modeStorageKey={modeStorageKey}
      storageManager={storageManager}
      disableTransitionOnChange
      noSsr
    >
      <CssBaseline />
      {children}
    </ThemeVarsProvider>
  );
}
