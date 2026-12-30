import SearchRounded from "@mui/icons-material/SearchRounded";
import {
  Box,
  IconButton,
  InputAdornment,
  TextField,
  type SxProps,
  type Theme,
} from "@mui/material";
import { t } from "@/i18n";

// The browser owns the draft until submit, so typing never rerenders the rows.
export function ListSearch({
  label,
  initial,
  onSearch,
  placeholder,
  ariaLabel,
  showButton = true,
  sx = { flex: 1, minWidth: 0 },
}: {
  label: string;
  initial: string | null;
  onSearch: (query: string) => void;
  placeholder?: string;
  ariaLabel?: string;
  showButton?: boolean;
  sx?: SxProps<Theme>;
}) {
  return (
    <Box
      component="form"
      sx={sx}
      onSubmit={(event) => {
        event.preventDefault();
        onSearch(String(new FormData(event.currentTarget).get("q") ?? ""));
      }}
    >
      <TextField
        key={initial ?? ""}
        fullWidth
        size="small"
        name="q"
        label={label}
        placeholder={placeholder}
        type={showButton ? "search" : "text"}
        defaultValue={initial ?? ""}
        slotProps={{
          htmlInput: { "aria-label": ariaLabel },
          input: {
            startAdornment: showButton && (
              <InputAdornment position="start">
                <IconButton
                  type="submit"
                  aria-label={t("查询")}
                  title={t("查询")}
                  size="small"
                  edge="start"
                >
                  <SearchRounded fontSize="small" />
                </IconButton>
              </InputAdornment>
            ),
          },
        }}
      />
    </Box>
  );
}
