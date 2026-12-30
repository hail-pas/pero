import type { SxProps, Theme } from "@mui/material/styles";

// ----------------------------------------------------------------------

type LabelColor =
  | "default"
  | "primary"
  | "secondary"
  | "info"
  | "success"
  | "warning"
  | "error";

type LabelVariant = "filled" | "outlined" | "soft" | "inverted";

export interface LabelProps extends React.ComponentProps<"span"> {
  sx?: SxProps<Theme>;
  disabled?: boolean;
  color?: LabelColor;
  variant?: LabelVariant;
  endIcon?: React.ReactNode;
  startIcon?: React.ReactNode;
}
