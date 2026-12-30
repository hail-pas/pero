import SearchRounded from "@mui/icons-material/SearchRounded";
import {
  Avatar,
  Box,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from "@mui/material";
import { Fragment, type Key, type ReactNode } from "react";
import { Link as RouterLink } from "react-router-dom";
import { t, useLocale } from "@/i18n";
import { labelClasses } from "./label/classes";

type Column<Row> = {
  label: string;
  render: (row: Row) => ReactNode;
};

export function DataList<Row>({
  label,
  rows,
  className,
  rowKey,
  columns,
  actions,
  details,
  rowId,
  emptyText = "暂无记录。",
}: {
  label: string;
  rows: readonly Row[];
  className?: string;
  rowKey: (row: Row) => Key;
  columns: readonly [Column<Row>, ...Column<Row>[]];
  actions?: (row: Row) => ReactNode;
  details?: (row: Row) => ReactNode;
  rowId?: (row: Row) => string;
  emptyText?: string;
}) {
  useLocale();
  if (!rows.length) return <Empty text={emptyText} />;

  const columnCount = columns.length + (actions ? 1 : 0);
  const compact = `@container (max-width: ${columnCount >= 5 ? 920 : 520}px)`;

  return (
    <TableContainer
      className={className ? `data-list ${className}` : "data-list"}
      sx={{ position: "relative", containerType: "inline-size" }}
    >
      <Table
        role="table"
        aria-label={label}
        sx={{
          overflowWrap: "anywhere",
          [compact]: {
            display: "block",
            "& > .MuiTableHead-root": {
              position: "absolute",
              width: "1px",
              height: "1px",
              overflow: "hidden",
              clipPath: "inset(50%)",
              whiteSpace: "nowrap",
            },
            "& > .MuiTableBody-root": { display: "block" },
            "& > .MuiTableBody-root > .MuiTableRow-root": {
              display: "block",
              "&:not(:last-child)": { borderBottom: 1, borderColor: "divider" },
              "& > .MuiTableCell-body": {
                display: "block",
                border: 0,
                p: 0,
              },
            },
          },
          "& > .MuiTableBody-root > .MuiTableRow-root": {
            scrollMarginTop: "88px",
          },
          "& > .MuiTableBody-root > .MuiTableRow-root:last-child > .MuiTableCell-body":
            {
              borderBottom: 0,
            },
          [`& .${labelClasses.root}`]: {
            height: "auto",
            minHeight: 24,
            maxWidth: "100%",
            lineHeight: 1.35,
            whiteSpace: "normal",
          },
        }}
      >
        <TableHead role="rowgroup">
          <TableRow role="row">
            {columns.map((column) => (
              <TableCell key={column.label} role="columnheader" scope="col">
                {column.label}
              </TableCell>
            ))}
            {actions && (
              <TableCell role="columnheader" scope="col" align="right">
                {t("操作")}
              </TableCell>
            )}
          </TableRow>
        </TableHead>
        <TableBody role="rowgroup">
          {rows.map((row) => {
            const detail = details?.(row);
            const rowActions = actions?.(row);
            return (
              <Fragment key={rowKey(row)}>
                <TableRow
                  hover
                  role="row"
                  id={rowId?.(row)}
                  sx={{ [compact]: { px: 2, py: 1.75 } }}
                >
                  {columns.map((column, index) => (
                    <TableCell
                      key={column.label}
                      component={index === 0 ? "th" : "td"}
                      role={index === 0 ? "rowheader" : "cell"}
                      scope={index === 0 ? "row" : undefined}
                      sx={
                        index === 0
                          ? { minWidth: 144, [compact]: { minWidth: 0 } }
                          : undefined
                      }
                    >
                      {index === 0 ? (
                        column.render(row)
                      ) : (
                        <Box
                          sx={{
                            [compact]: {
                              display: "grid",
                              gridTemplateColumns:
                                "minmax(0, 0.85fr) minmax(0, 2fr)",
                              alignItems: "baseline",
                              gap: 1,
                              mt: 1,
                            },
                          }}
                        >
                          <Typography
                            component="span"
                            aria-hidden
                            variant="caption"
                            color="text.secondary"
                            sx={{
                              display: "none",
                              [compact]: { display: "block" },
                            }}
                          >
                            {column.label}
                          </Typography>
                          <Box>{column.render(row)}</Box>
                        </Box>
                      )}
                    </TableCell>
                  ))}
                  {actions && (
                    <TableCell role="cell" align="right">
                      {rowActions && (
                        <Stack
                          direction="row"
                          sx={{
                            justifyContent: "flex-end",
                            alignItems: "center",
                            flexWrap: "wrap",
                            gap: 0.5,
                            "& .MuiButton-root": { maxWidth: "100%" },
                            [compact]: { justifyContent: "flex-start", mt: 1 },
                          }}
                        >
                          {rowActions}
                        </Stack>
                      )}
                    </TableCell>
                  )}
                </TableRow>
                {detail && (
                  <TableRow role="row" sx={{ [compact]: { px: 2, pb: 1.75 } }}>
                    <TableCell role="cell" colSpan={columnCount}>
                      {detail}
                    </TableCell>
                  </TableRow>
                )}
              </Fragment>
            );
          })}
        </TableBody>
      </Table>
    </TableContainer>
  );
}

export function ListIdentity({
  name,
  secondary,
  to,
  avatar,
}: {
  name: string;
  secondary?: ReactNode;
  to?: string;
  avatar?: { src?: string | null; variant?: "rounded" | "circular" };
}) {
  return (
    <Stack
      direction="row"
      className="list-identity"
      spacing={1.5}
      sx={{ alignItems: "center", minWidth: 0 }}
    >
      {avatar && (
        <Avatar
          src={avatar.src || undefined}
          variant={avatar.variant}
          aria-hidden
          sx={{
            width: 38,
            height: 38,
            flexShrink: 0,
            fontSize: 15,
            border: "1px solid",
            borderColor: "divider",
          }}
        >
          {name.slice(0, 1)}
        </Avatar>
      )}
      <Box sx={{ minWidth: 0 }}>
        {to ? (
          <Typography
            component={RouterLink}
            to={to}
            variant="subtitle2"
            sx={{ display: "block", "&:hover": { color: "primary.main" } }}
          >
            {name}
          </Typography>
        ) : (
          <Typography variant="subtitle2">{name}</Typography>
        )}
        {secondary && (
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ display: "block" }}
          >
            {secondary}
          </Typography>
        )}
      </Box>
    </Stack>
  );
}

function Empty({ text }: { text: string }) {
  useLocale();
  return (
    <Stack sx={{ alignItems: "center", py: 5, px: 2, textAlign: "center" }}>
      <Box
        sx={{
          display: "grid",
          placeItems: "center",
          width: 44,
          height: 44,
          borderRadius: "12px",
          bgcolor: "var(--surface-accent-subtle)",
          color: "primary.main",
          mb: 1.5,
        }}
      >
        <SearchRounded sx={{ fontSize: 24 }} />
      </Box>
      <Typography variant="subtitle2">{t(text)}</Typography>
    </Stack>
  );
}
