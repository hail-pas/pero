import {
  ArrowBackRounded,
  CheckRounded,
  ContentCopyRounded,
  SearchRounded,
} from "@mui/icons-material";
import {
  Box,
  Button,
  Card,
  CardContent,
  IconButton,
  Pagination,
  Stack,
  Tooltip,
  Typography,
} from "@mui/material";
import { useState } from "react";
import {
  Link as RouterLink,
  Navigate,
  useLocation,
  useNavigate,
} from "react-router-dom";
import { lower, type Values } from "./api";
import { Label } from "./components/label";
import { type Field } from "./forms";
import { t, useLocale, type Message } from "./i18n";

export const names: Record<string, string> = {
  apps: "应用",
  users: "用户",
  providers: "身份提供方",
};

export const managementTitles = {
  apps: { create: "新建应用", edit: "编辑应用" },
  users: { create: "新建用户", edit: "编辑用户" },
  providers: { create: "新建身份提供方", edit: "编辑身份提供方" },
};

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

const statusMap: Record<
  string,
  { label: string; color: "success" | "warning" | "info" | "error" | "default" }
> = {
  active: { label: "已启用", color: "success" },
  enabled: { label: "已启用", color: "success" },
  true: { label: "已启用", color: "success" },
  locked: { label: "已锁定", color: "warning" },
  pending: { label: "待处理", color: "warning" },
  pending_approval: { label: "待审批", color: "warning" },
  pending_verification: { label: "待验证", color: "warning" },
  ready: { label: "待完成", color: "info" },
  completed: { label: "已完成", color: "success" },
  accepted: { label: "已加入", color: "success" },
  approved: { label: "已批准", color: "success" },
  rejected: { label: "已拒绝", color: "error" },
  withdrawn: { label: "已撤回", color: "default" },
  closed: { label: "申请已关闭", color: "default" },
  blocked: { label: "组织已停用", color: "warning" },
  disabled: { label: "已停用", color: "default" },
  false: { label: "已停用", color: "default" },
  expired: { label: "已过期", color: "default" },
  deleted: { label: "已删除", color: "error" },
  revoked: { label: "已撤销", color: "error" },
};

export function tenantRole(role: string) {
  const labels: Record<string, string> = {
    owner: "所有者",
    admin: "管理员",
    member: "成员",
  };
  return t(Object.hasOwn(labels, role) ? labels[role] : "未知角色");
}

export function providerKind(value: string) {
  switch (lower(value)) {
    case "local":
      return t("本地账户");
    case "wechat":
      return t("微信");
    case "oidc":
      return "OpenID Connect";
    case "oauth2":
      return "OAuth 2.0";
    default:
      return t("未知协议");
  }
}

export function Status({ value, label }: { value: unknown; label?: string }) {
  useLocale();
  const key = lower(value);
  if (Object.hasOwn(statusMap, key)) {
    const status = statusMap[key];
    return (
      <Label
        color={status.color}
        sx={{
          borderRadius: 4,
          px: 1.1,
          "&::before": {
            content: '""',
            width: 6,
            height: 6,
            borderRadius: "50%",
            bgcolor: "currentColor",
          },
        }}
      >
        {label ?? t(status.label)}
      </Label>
    );
  }
  return <Label>{label ?? t("未知状态")}</Label>;
}

export function Empty({
  text = "暂无数据",
  hint = true,
}: {
  text?: string;
  hint?: boolean;
}) {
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
      {hint && (
        <Typography variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
          {t("调整筛选条件或创建新的记录。")}
        </Typography>
      )}
    </Stack>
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

/** Monospace value with an inline copy affordance (secrets, URLs, codes). */
export function Copyable({
  value,
  label,
  block = false,
}: {
  value: string;
  label?: string;
  block?: boolean;
}) {
  useLocale();
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  }
  return (
    <Box
      sx={{
        display: "flex",
        alignItems: block ? "flex-start" : "center",
        gap: 1,
        p: block ? 2 : 0,
        borderRadius: 1.5,
        border: block ? 1 : 0,
        borderColor: "divider",
        bgcolor: block ? "background.neutral" : "transparent",
      }}
    >
      <Box
        component="code"
        sx={{
          flex: 1,
          minWidth: 0,
          fontFamily: "monospace",
          fontSize: 13,
          lineHeight: 1.7,
          whiteSpace: "pre-wrap",
          overflowWrap: "anywhere",
          userSelect: "all",
        }}
      >
        {value}
      </Box>
      <Tooltip title={copied ? t("已复制") : t("复制")}>
        <IconButton
          size="small"
          aria-label={label ?? t("复制")}
          onClick={copy}
          sx={{ flexShrink: 0 }}
        >
          {copied ? (
            <CheckRounded fontSize="small" color="success" />
          ) : (
            <ContentCopyRounded fontSize="small" />
          )}
        </IconButton>
      </Tooltip>
    </Box>
  );
}

export type Actions = {
  mutate: (
    endpoint: string,
    values?: Values,
    after?: (() => void) | { onRefreshed: () => void },
  ) => Promise<void>;
  ask: (
    title: Message,
    endpoint: string,
    values?: Values,
    description?: Message,
  ) => void;
  editor: (
    title: Message,
    endpoint: string,
    fields: Field[],
    initial?: Values,
    values?: Values,
  ) => void;
};
