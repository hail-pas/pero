import { varAlpha } from "minimal-shared/utils";

import { common, grey } from "./palette";

import type { ThemeColorScheme } from "../types";

// ----------------------------------------------------------------------

/**
 * TypeScript (type definition and extension)
 * @to {@link file://./../extend-theme-types.d.ts}
 */

export interface CustomShadows {
  z8: string;
  z24: string;
  dialog: string;
  dropdown: string;
}

// ----------------------------------------------------------------------

function createCustomShadows(colorChannel: string): CustomShadows {
  return {
    z8: `0 8px 16px 0 ${varAlpha(colorChannel, 0.16)}`,
    z24: `0 24px 48px 0 ${varAlpha(colorChannel, 0.16)}`,
    dialog: `-40px 40px 80px -8px ${varAlpha(common.blackChannel, 0.24)}`,
    dropdown: `0 0 2px 0 ${varAlpha(colorChannel, 0.24)}, -20px 20px 40px -4px ${varAlpha(colorChannel, 0.24)}`,
  };
}

export const customShadows: Partial<Record<ThemeColorScheme, CustomShadows>> = {
  light: createCustomShadows(grey["500Channel"]),
  dark: createCustomShadows(common.blackChannel),
};
