import type { Theme } from "@mui/material/styles";

import { createTheme as createMuiTheme } from "@mui/material/styles";

import { components } from "./core/components";
import { customShadows } from "./core/custom-shadows";
import { palette } from "./core/palette";
import { shadows } from "./core/shadows";
import { typography } from "./core/typography";
import { themeConfig } from "./theme-config";

import type { ThemeOptions } from "./types";

// ----------------------------------------------------------------------

const baseTheme: ThemeOptions = {
  colorSchemes: {
    light: {
      palette: palette.light,
      shadows: shadows.light,
      customShadows: customShadows.light,
    },
    dark: {
      palette: palette.dark,
      shadows: shadows.dark,
      customShadows: customShadows.dark,
    },
  },
  components,
  typography,
  shape: { borderRadius: 8 },
  cssVariables: themeConfig.cssVariables,
};

export function createTheme(themeOverrides: ThemeOptions): Theme {
  return createMuiTheme(baseTheme, themeOverrides);
}
