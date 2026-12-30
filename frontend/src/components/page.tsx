import ArrowBackRounded from "@mui/icons-material/ArrowBackRounded";
import {
  Box,
  Button,
  Card,
  CardContent,
  Stack,
  Typography,
} from "@mui/material";
import { Link as RouterLink } from "react-router-dom";
import { t, useLocale } from "@/i18n";

/** Page title block shared by every workspace screen. */
export function Heading({
  title,
  description,
  back,
  backLabel,
  action,
}: {
  title: string;
  description?: React.ReactNode;
  back?: string;
  backLabel?: string;
  action?: React.ReactNode;
}) {
  useLocale();
  return (
    <Box component="header" sx={{ mb: { xs: 2.5, md: 3.25 } }}>
      {back && (
        <Button
          component={RouterLink}
          to={back}
          startIcon={<ArrowBackRounded />}
          size="small"
          color="inherit"
          sx={{ mb: 1.5, ml: -0.5 }}
        >
          {backLabel ?? t("返回列表")}
        </Button>
      )}
      <Stack
        direction={{ xs: "column", sm: "row" }}
        sx={{
          alignItems: { xs: "flex-start", sm: "center" },
          justifyContent: "space-between",
          gap: 2,
        }}
      >
        <Box sx={{ minWidth: 0 }}>
          <Typography
            component="h1"
            variant="h4"
            sx={{
              fontSize: { xs: 28, md: 36 },
              fontWeight: 760,
              lineHeight: 1.22,
              letterSpacing: "-.045em",
            }}
          >
            {title}
          </Typography>
          {description ? (
            <Typography
              variant="body2"
              color="text.secondary"
              sx={{ mt: 1, maxWidth: 760 }}
            >
              {description}
            </Typography>
          ) : null}
        </Box>
        {action ? (
          <Box
            sx={{
              flexShrink: 0,
              display: "flex",
              flexWrap: "wrap",
              gap: 1,
              alignItems: "center",
            }}
          >
            {action}
          </Box>
        ) : null}
      </Stack>
    </Box>
  );
}

/** A card with a compact header, used for every section on a page. */
export function Panel({
  id,
  title,
  description,
  children,
  action,
}: {
  id?: string;
  title: React.ReactNode;
  description?: React.ReactNode;
  children: React.ReactNode;
  action?: React.ReactNode;
}) {
  useLocale();
  return (
    <Card
      className="workspace-panel"
      component="section"
      id={id}
      sx={{ mb: 2.25, scrollMarginTop: id ? "88px" : undefined }}
    >
      <Stack
        direction="row"
        sx={{
          justifyContent: "space-between",
          alignItems: "flex-start",
          flexWrap: "wrap",
          gap: 2,
          px: { xs: 2, sm: 2.625 },
          pt: 2.375,
          pb: 1.5,
        }}
      >
        <Box sx={{ minWidth: 0 }}>
          <Typography
            component="h2"
            variant="h6"
            sx={{ fontWeight: 730, overflowWrap: "anywhere" }}
          >
            {title}
          </Typography>
          {description ? (
            <Typography
              variant="body2"
              color="text.secondary"
              sx={{ mt: 0.5, maxWidth: 720 }}
            >
              {description}
            </Typography>
          ) : null}
        </Box>
        {action ? (
          <Box
            sx={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              gap: 1,
            }}
          >
            {action}
          </Box>
        ) : null}
      </Stack>
      <CardContent sx={{ px: { xs: 2, sm: 2.625 }, pt: 1, pb: 2.5 }}>
        {children}
      </CardContent>
    </Card>
  );
}

/** Label/value grid for detail panels. */
export function MetaGrid({
  items,
  columns = 2,
}: {
  items: [React.ReactNode, React.ReactNode][];
  columns?: 2 | 3;
}) {
  return (
    <Box
      sx={{
        display: "grid",
        gridTemplateColumns: {
          xs: "minmax(0, 1fr)",
          sm: columns === 3 ? "repeat(2, minmax(0, 1fr))" : "minmax(0,1fr)",
          md: `repeat(${columns}, minmax(0, 1fr))`,
        },
        gap: 2.5,
        rowGap: 2.5,
      }}
    >
      {items.map(([label, value], index) => (
        <Box key={index} sx={{ minWidth: 0 }}>
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ display: "block" }}
          >
            {label}
          </Typography>
          <Typography variant="body2" sx={{ mt: 0.5, fontWeight: 500 }}>
            {value === 0 ? value : value || "—"}
          </Typography>
        </Box>
      ))}
    </Box>
  );
}
