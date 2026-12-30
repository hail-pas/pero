import { Button, Pagination, Stack, Typography } from "@mui/material";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { t, useLocale } from "@/i18n";

export function PageStepper({
  page,
  more,
  onPage,
}: {
  page: number;
  more?: boolean;
  onPage: (page: number) => void;
}) {
  useLocale();
  if (page <= 1 && !more) return null;
  return (
    <Stack
      direction="row"
      sx={{ alignItems: "center", justifyContent: "center", gap: 2 }}
    >
      <Button disabled={page <= 1} onClick={() => onPage(page - 1)}>
        {t("上一页")}
      </Button>
      {page}
      <Button disabled={!more} onClick={() => onPage(page + 1)}>
        {t("下一页")}
      </Button>
    </Stack>
  );
}

/** Pagination row with a record summary, used under lists and tables. */
export function PaginationFooter({
  page = 1,
  totalPages = 1,
  count,
  queryKey = "page",
  hash = "",
}: {
  page: number;
  totalPages: number;
  count?: number;
  queryKey?: string;
  hash?: string;
}) {
  useLocale();
  const { pathname, search } = useLocation();
  const navigate = useNavigate();
  const lastPage = Math.max(1, totalPages);

  function pageLocation(value: number) {
    const params = new URLSearchParams(search);
    params.set(queryKey, String(value));
    return { pathname, search: params.toString(), hash };
  }

  if (page > lastPage) return <Navigate to={pageLocation(lastPage)} replace />;

  return (
    <Stack
      direction="row"
      sx={{
        justifyContent: "space-between",
        alignItems: "center",
        flexWrap: "wrap",
        gap: 1.25,
        px: { xs: 2, sm: 2.5 },
        py: 1.5,
        borderTop: 1,
        borderColor: "divider",
      }}
    >
      <Typography variant="caption" color="text.secondary">
        {count === undefined
          ? t("第 {{0}} 页", { "0": page })
          : t("本页 {{0}} 条记录 · 第 {{1}} 页", {
              "0": count,
              "1": page,
            })}
      </Typography>
      {lastPage > 1 && (
        <Pagination
          size="small"
          count={lastPage}
          page={page}
          onChange={(_, value) => {
            if (value !== page) void navigate(pageLocation(value));
          }}
        />
      )}
    </Stack>
  );
}
