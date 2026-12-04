import { Segment } from "./components/segment";
import { can, canReviewAppRequests, isSuper } from "./permissions";
import {
  AddRounded,
  MoreVertRounded,
  SearchRounded,
} from "@mui/icons-material";
import {
  Box,
  Button,
  Card,
  Chip,
  IconButton,
  InputAdornment,
  Menu,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useState } from "react";
import { Link as RouterLink, useLocation, useNavigate } from "react-router-dom";
import { date, lower } from "./api";
import { DataList, ListIdentity } from "./components/data-list";
import type { ViewEnvelope, ListView, DateValue } from "./contracts";
import { t, useLocale } from "./i18n";
import { appRequestsLink } from "./pending-approvals";

import {
  Heading,
  PaginationFooter,
  Status,
  names,
  managementTitles,
  providerKind,
} from "./shared";
interface ManagementRow {
  id: string;
  name: string;
  description: string;
  code: string;
  protocol?: string;
  avatar_url?: string;
  email?: string | null;
  phone?: string | null;
  status: string | boolean;
  created_at: DateValue;
  editable: boolean;
}
export function ManagementList({
  page,
  appRequests,
}: {
  page: ViewEnvelope<ListView>;
  appRequests?: Record<string, number>;
}) {
  const { view, data } = page;
  useLocale();
  const navigate = useNavigate(),
    location = useLocation();
  const kind = view.startsWith("App")
    ? "apps"
    : view.startsWith("User")
      ? "users"
      : "providers";
  const rows: ManagementRow[] =
    view === "AppListView"
      ? data.apps.map((app) => ({
          id: app.id,
          name: app.name,
          description: app.description || "",
          code: app.code,
          avatar_url: app.logo_url || undefined,
          status: app.status,
          created_at: app.created_at,
          editable: !app.system && can(data.layout, "apps.manage", app.id),
        }))
      : view === "UserListView"
        ? data.users.map((user) => ({
            id: user.id,
            name: user.nickname || user.username,
            description: user.username,
            code: user.username,
            avatar_url: user.avatar_url || undefined,
            email: user.email,
            phone: user.phone,
            status: user.status,
            created_at: user.created_at,
            editable:
              can(data.layout, "users.update") ||
              can(data.layout, "users.contact.update"),
          }))
        : data.providers.map((provider) => ({
            id: provider.id,
            name: provider.name,
            description: "",
            code: provider.code,
            protocol: provider.kind,
            status: provider.enabled,
            created_at: provider.created_at,
            editable: isSuper(data.layout) && lower(provider.kind) !== "local",
          }));
  const params = new URLSearchParams(location.search);
  const pendingOnly = kind === "apps" && params.get("pending") === "true";
  const [query, setQuery] = useState(params.get("q") || "");
  function filter(key: string, value: string) {
    const p = new URLSearchParams(location.search);
    value ? p.set(key, value) : p.delete(key);
    p.delete("page");
    navigate(`${location.pathname}?${p}`);
  }

  return (
    <>
      <Heading
        title={t("{{0}}管理", { "0": t(names[kind]) })}
        description={
          kind === "apps"
            ? t("连接应用，集中配置 OAuth 客户端与访问策略。")
            : kind === "users"
              ? t("管理用户资料、账户状态与应用访问权限。")
              : t("配置外部登录渠道与签名密钥。")
        }
        action={
          (kind === "users"
            ? can(data.layout, "users.create")
            : isSuper(data.layout)) && (
            <Button
              component={RouterLink}
              to={`${location.pathname}/new`}
              variant="contained"
              color="primary"
              startIcon={<AddRounded />}
            >
              {t(managementTitles[kind].create)}
            </Button>
          )
        }
      />
      <Card sx={{ overflow: "hidden" }}>
        {kind !== "providers" && (
          <div className="list-controls">
            {kind === "apps" && canReviewAppRequests(data.layout) && (
              <Segment
                label={t("应用管理")}
                value={pendingOnly ? "pending" : "all"}
                options={[
                  { value: "all", label: t("全部应用") },
                  { value: "pending", label: t("待办应用") },
                ]}
                onChange={(value) =>
                  filter("pending", value === "pending" ? "true" : "")
                }
              />
            )}
            <div className="list-filters">
              <Box
                component="form"
                onSubmit={(e) => {
                  e.preventDefault();
                  filter("q", query);
                }}
                sx={{ flex: 1, minWidth: 0 }}
              >
                <TextField
                  fullWidth
                  size="small"
                  label={t(kind === "apps" ? "搜索应用" : "搜索用户")}
                  placeholder={t(kind === "apps" ? "名称或标识" : "用户名")}
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  slotProps={{
                    htmlInput: {
                      "aria-label": t(
                        kind === "apps" ? "搜索应用名称或标识" : "搜索用户",
                      ),
                    },
                    input: {
                      startAdornment: (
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
              <TextField
                select
                label={t("状态")}
                size="small"
                sx={{ minWidth: 112, flexShrink: 0 }}
                value={params.get("status") || "all"}
                onChange={(e) =>
                  filter(
                    "status",
                    e.target.value === "all" ? "" : e.target.value,
                  )
                }
              >
                {[
                  ["all", t("全部状态")],
                  ["active", t("已启用")],
                  ["disabled", t("已停用")],
                  ...(kind === "users" ? [["locked", t("已锁定")]] : []),
                ].map(([v, l]) => (
                  <MenuItem key={v} value={v}>
                    {t(l)}
                  </MenuItem>
                ))}
              </TextField>
            </div>
          </div>
        )}
        <DataList
          label={t("{{0}}管理", { "0": t(names[kind]) })}
          className="management-table"
          emptyText={
            params.has("q") || params.has("status") || pendingOnly
              ? "暂无匹配记录"
              : "暂无记录。"
          }
          rows={rows}
          rowKey={(row) => row.id}
          columns={[
            {
              label: t("名称"),
              render: (row) => (
                <ListIdentity
                  name={row.name}
                  secondary={
                    kind === "apps" ? row.code : row.description.slice(0, 45)
                  }
                  to={`/dashboard/${kind}/${row.id}`}
                  avatar={{
                    src: row.avatar_url,
                    variant: kind === "users" ? "circular" : "rounded",
                  }}
                />
              ),
            },
            {
              label:
                kind === "users"
                  ? t("联系方式")
                  : kind === "providers"
                    ? t("标识 / 协议")
                    : t("描述"),
              render: (row) =>
                kind === "users" ? (
                  <>
                    <Typography variant="body2">
                      {row.email || t("未绑定邮箱")}
                    </Typography>
                    <Typography
                      variant="caption"
                      color="text.secondary"
                      sx={{ display: "block" }}
                    >
                      {row.phone || t("未绑定手机")}
                    </Typography>
                  </>
                ) : (
                  <Stack
                    direction="row"
                    sx={{ alignItems: "center", flexWrap: "wrap", gap: 1 }}
                  >
                    <Typography variant="body2">
                      {kind === "apps" ? row.description || "—" : row.code}
                    </Typography>
                    {row.protocol && (
                      <Chip
                        size="small"
                        variant="outlined"
                        label={providerKind(row.protocol)}
                      />
                    )}
                  </Stack>
                ),
            },
            {
              label: t("状态"),
              render: (row) => (
                <Stack
                  direction="row"
                  sx={{ alignItems: "center", flexWrap: "wrap", gap: 1 }}
                >
                  <Status value={row.status} />
                  {kind === "apps" && (
                    <AppRequestsLink
                      appId={row.id}
                      count={appRequests?.[row.id]}
                    />
                  )}
                </Stack>
              ),
            },
            { label: t("创建时间"), render: (row) => date(row.created_at) },
          ]}
          actions={(row) => <RowActions row={row} kind={kind} />}
        />
        {(params.has("q") || params.has("status") || pendingOnly) && (
          <Button sx={{ mx: 2 }} onClick={() => navigate(location.pathname)}>
            {t("清除筛选")}
          </Button>
        )}
        <PaginationFooter
          page={data.page || 1}
          totalPages={data.total_pages || 1}
          count={rows.length}
        />
      </Card>
    </>
  );
}

function AppRequestsLink({ appId, count }: { appId: string; count?: number }) {
  if (!count) return null;
  return (
    <Chip
      component={RouterLink}
      to={appRequestsLink(appId)}
      clickable
      color="error"
      variant="outlined"
      size="small"
      label={t("待审批 {{0}} 项", { "0": count })}
    />
  );
}

function RowActions({ row, kind }: { row: ManagementRow; kind: string }) {
  useLocale();
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const base = `/dashboard/${kind}/${row.id}`;
  return (
    <>
      <IconButton
        aria-label={t("管理{{0}}", { "0": row.name })}
        onClick={(e) => setAnchor(e.currentTarget)}
      >
        <MoreVertRounded />
      </IconButton>
      <Menu
        anchorEl={anchor}
        open={!!anchor}
        onClose={() => setAnchor(null)}
        slotProps={{ paper: { sx: { minWidth: 160 } } }}
      >
        <MenuItem
          component={RouterLink}
          to={base}
          onClick={() => setAnchor(null)}
        >
          {t("查看详情")}
        </MenuItem>
        <MenuItem
          disabled={!row.editable}
          component={RouterLink}
          to={`${base}/edit`}
          onClick={() => setAnchor(null)}
        >
          {t("编辑资料")}
        </MenuItem>
      </Menu>
    </>
  );
}
