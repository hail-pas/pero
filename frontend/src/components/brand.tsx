import { Box, Stack, Typography, type SxProps } from "@mui/material";
import { Link as RouterLink } from "react-router-dom";
import logoUrl from "@/assets/logo.svg?no-inline";
import { t, useLocale } from "@/i18n";

export function Brand({
  sidebar = false,
  labelSx,
  iconOnly = false,
}: {
  sidebar?: boolean;
  labelSx?: SxProps;
  iconOnly?: boolean;
}) {
  useLocale();
  return (
    <Stack
      component={RouterLink}
      to="/"
      aria-label={iconOnly ? "Pero" : undefined}
      direction="row"
      spacing={1.25}
      sx={{
        alignItems: "center",
        width: "fit-content",
        maxWidth: sidebar ? "100%" : undefined,
        color: sidebar ? "#fff" : "text.primary",
      }}
    >
      <Box
        component="img"
        src={logoUrl}
        alt=""
        width={sidebar ? 35 : 30}
        height={sidebar ? 35 : 30}
      />
      <Box hidden={!sidebar && iconOnly} sx={labelSx}>
        <Box>
          <Typography
            component="span"
            sx={{
              display: "block",
              fontSize: sidebar ? 25 : 20,
              fontWeight: 760,
              letterSpacing: "-.05em",
              lineHeight: 1.05,
            }}
          >
            {sidebar ? (
              "Pero"
            ) : (
              <>
                pero
                <Box component="span" sx={{ color: "primary.main" }}>
                  .
                </Box>
              </>
            )}
          </Typography>
          {sidebar && (
            <Typography
              component="span"
              variant="caption"
              sx={{ display: "block", mt: 0.5, color: "var(--sidebar-text)" }}
            >
              {t("身份认证中心")}
            </Typography>
          )}
        </Box>
      </Box>
    </Stack>
  );
}
