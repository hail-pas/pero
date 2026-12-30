import { Button, MenuItem, Stack, TextField, Typography } from "@mui/material";
import {
  Link as RouterLink,
  useLocation,
  useSearchParams,
} from "react-router-dom";
import type { ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { Label } from "@/components/label";
import { Heading, Panel } from "@/components/page";
import { PaginationFooter } from "@/components/pagination";
import { Status } from "@/components/status";
import { labelValue, t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { filterParams } from "@/shared/filters";
import { date } from "@/shared/format";
import { tenantStatus } from "./labels";
import { TenantMembers } from "./members";

export function TenantAdmin({
  data,
  ask,
}: {
  data: ViewDataMap["TenantAdminView"];
  ask: Actions["ask"];
}) {
  useLocale();
  const { hash } = useLocation();
  const [params, setParams] = useSearchParams();
  function setQuery(key: "q" | "status", value: string) {
    setParams(filterParams({ [key]: value }, params));
  }

  return (
    <>
      <Heading
        title={t("租户管理")}
        description={t("统一查看组织、调整成员上限与处理所有者问题")}
      />
      {(data.pending_total_pages > 0 || hash === "#pending-approvals") && (
        <Panel id="pending-approvals" title={t("待审批的组织应用申请")}>
          <DataList
            label={t("待审批的组织应用申请")}
            rows={data.pending_requests}
            rowKey={(item) => `${item.tenant_id}:${item.app_id}`}
            columns={[
              {
                label: t("组织"),
                render: (item) => (
                  <ListIdentity
                    name={item.tenant_name}
                    to={`/dashboard/tenants/${item.tenant_id}`}
                    avatar={{ variant: "rounded" }}
                  />
                ),
              },
              { label: t("应用"), render: (item) => item.app_name },
              { label: t("申请人"), render: (item) => item.requested_by },
              {
                label: t("状态"),
                render: (item) => (
                  <Stack direction="row" sx={{ flexWrap: "wrap", gap: 0.5 }}>
                    <Status value="pending_approval" />
                    {item.tenant_status === "disabled" && (
                      <Label color="warning">{t("组织已停用")}</Label>
                    )}
                    {item.app_status === "disabled" && (
                      <Label color="warning">{t("应用已停用")}</Label>
                    )}
                  </Stack>
                ),
              },
            ]}
            actions={(item) => (
              <Button
                size="small"
                component={RouterLink}
                to={`/dashboard/tenants/${item.tenant_id}#app-${item.app_id}`}
              >
                {t("处理申请")}
              </Button>
            )}
          />
          {data.pending_total_pages > 1 && (
            <PaginationFooter
              count={data.pending_requests.length}
              totalPages={data.pending_total_pages}
              page={data.pending_page}
              queryKey="pending_page"
              hash="#pending-approvals"
            />
          )}
        </Panel>
      )}
      <Panel title={t("组织租户")}>
        <Stack
          direction={{ xs: "column", sm: "row" }}
          spacing={2}
          sx={{ mb: 2 }}
        >
          <TextField
            size="small"
            label={t("搜索组织（回车）")}
            defaultValue={data.tenants.q}
            key={data.tenants.q}
            onKeyDown={(e) => {
              if (e.key === "Enter")
                setQuery("q", (e.target as HTMLInputElement).value);
            }}
            sx={{ width: { xs: "100%", sm: 240 } }}
          />
          <TextField
            select
            size="small"
            label={t("状态")}
            value={data.tenants.status}
            onChange={(e) => setQuery("status", e.target.value)}
            sx={{ minWidth: 140 }}
          >
            <MenuItem value="">{t("全部")}</MenuItem>
            {["active", "disabled", "deleted"].map((s) => (
              <MenuItem key={s} value={s}>
                {tenantStatus(s)}
              </MenuItem>
            ))}
          </TextField>
        </Stack>
        <DataList
          label={t("组织租户")}
          rows={data.tenants.rows}
          rowKey={(row) => row.id}
          emptyText="没有匹配的组织"
          columns={[
            {
              label: t("组织"),
              render: (row) => (
                <ListIdentity
                  name={row.name}
                  secondary={row.slug}
                  to={`/dashboard/tenants/${row.id}`}
                  avatar={{ variant: "rounded" }}
                />
              ),
            },
            { label: t("所有者"), render: (row) => row.owner_name || "—" },
            {
              label: t("成员 / 上限"),
              render: (row) => `${row.members} / ${row.max_members}`,
            },
            {
              label: t("状态"),
              render: (row) => (
                <Stack direction="row" sx={{ flexWrap: "wrap", gap: 0.5 }}>
                  <Status value={row.status} label={tenantStatus(row.status)} />
                  {row.platform_suspended && (
                    <Label color="warning">{t("平台停用")}</Label>
                  )}
                </Stack>
              ),
            },
            { label: t("创建时间"), render: (row) => date(row.created_at) },
          ]}
          actions={(row) => (
            <>
              <Button
                size="small"
                component={RouterLink}
                to={`/dashboard/tenants/${row.id}`}
              >
                {t("详情")}
              </Button>
              {row.status !== "deleted" && (
                <Button
                  size="small"
                  color={row.status === "active" ? "error" : "primary"}
                  onClick={() =>
                    ask(
                      row.status === "active" ? "停用组织" : "恢复组织",
                      `/dashboard/tenants/${row.id}/status`,
                      {
                        status: row.status === "active" ? "disabled" : "active",
                      },
                    )
                  }
                >
                  {t(row.status === "active" ? "停用" : "恢复")}
                </Button>
              )}
            </>
          )}
        />
        <PaginationFooter
          totalPages={data.tenants.total_pages}
          page={data.tenants.page}
          count={data.tenants.rows.length}
        />
      </Panel>
    </>
  );
}

export function TenantAdminDetail({
  data,
  ask,
  editor,
}: {
  data: ViewDataMap["TenantAdminDetailView"];
} & Pick<Actions, "ask" | "editor">) {
  useLocale();
  const { tenant, members, apps } = data;
  const admissionImpact = (app: (typeof apps)[number]) => () => {
    const target = { tenant: tenant.name, app: `${app.name} (${app.code})` };
    return t(
      app.granted
        ? "撤销组织「{{tenant}}」对应用「{{app}}」的准入，涉及 {{clients}} 个客户端。将结束该组织在此应用的全部客户端会话（页面加载时为 {{sessions}} 个客户端会话），旧凭据即使重新开通也不能再用。其他应用和空间的现有会话不受影响。"
        : "为组织「{{tenant}}」开通应用「{{app}}」，涉及 {{clients}} 个客户端。符合条件的成员可重新授权，不恢复旧凭据。其他应用和空间的现有会话不受影响。",
      { ...target, clients: app.clients, sessions: app.sessions },
    );
  };
  return (
    <>
      <Heading
        title={tenant.name}
        back="/dashboard/tenants"
        description={`${tenant.slug || "—"} · ${tenantStatus(tenant.status)}${tenant.platform_suspended ? ` · ${t("平台停用")}` : ""} · ${labelValue("所有者", tenant.owner_name || "—")}`}
      />
      <Panel title={t("组织设置")}>
        <Stack
          direction={{ xs: "column", sm: "row" }}
          sx={{ alignItems: { sm: "center" } }}
          spacing={2}
        >
          <Typography>
            {labelValue("成员", `${tenant.members}/${tenant.max_members}`)}
          </Typography>
          {tenant.status !== "deleted" && (
            <Button
              variant="outlined"
              onClick={() =>
                editor(
                  "设置成员上限",
                  `/dashboard/tenants/${tenant.id}/member-limit`,
                  [
                    {
                      name: "max_members",
                      label: "成员上限",
                      type: "number",
                      required: true,
                    },
                  ],
                  { max_members: String(tenant.max_members) },
                )
              }
            >
              {t("修改上限")}
            </Button>
          )}
          {tenant.status !== "deleted" && (
            <Button
              color={tenant.status === "active" ? "error" : "primary"}
              onClick={() =>
                ask(
                  tenant.status === "active" ? "停用组织" : "恢复组织",
                  `/dashboard/tenants/${tenant.id}/status`,
                  {
                    status: tenant.status === "active" ? "disabled" : "active",
                  },
                )
              }
            >
              {t(tenant.status === "active" ? "停用" : "恢复")}
            </Button>
          )}
        </Stack>
        <Typography sx={{ mt: 2 }} color="text.secondary" variant="body2">
          {t("降低成员上限不会移除现有成员，达到上限后不再接受新成员。")}
        </Typography>
      </Panel>
      <Panel
        title={t("应用准入")}
        description={t(
          "仅控制组织是否允许进入应用，业务权限与业务数据由应用自身管理。",
        )}
      >
        <DataList
          label={t("应用准入")}
          rows={apps}
          rowKey={(app) => app.id}
          rowId={(app) => `app-${app.id}`}
          emptyText="当前没有组织型应用"
          columns={[
            {
              label: t("应用"),
              render: (app) => (
                <ListIdentity
                  name={app.name}
                  secondary={app.code}
                  avatar={{ variant: "rounded" }}
                />
              ),
            },
            {
              label: t("状态"),
              render: (app) => <Status value={app.status} />,
            },
            {
              label: t("准入"),
              render: (app) => (
                <Stack direction="row" sx={{ flexWrap: "wrap", gap: 0.5 }}>
                  <Label
                    color={
                      app.organization_access === "open" || app.granted
                        ? "success"
                        : "default"
                    }
                  >
                    {t(
                      app.organization_access === "open"
                        ? "允许所有组织"
                        : app.granted
                          ? "已开通"
                          : "未开通",
                    )}
                  </Label>
                  {app.request_status === "pending" && (
                    <Status value="pending_approval" />
                  )}
                  {app.request_note && (
                    <Typography variant="caption">
                      {app.request_note}
                    </Typography>
                  )}
                </Stack>
              ),
            },
          ]}
          actions={(app) => (
            <>
              {app.request_status === "pending" &&
                app.request_id &&
                !app.granted &&
                tenant.status !== "deleted" && (
                  <>
                    {app.status === "active" && tenant.status === "active" && (
                      <Button
                        size="small"
                        onClick={() =>
                          ask(
                            "批准应用申请",
                            `/dashboard/tenants/${tenant.id}/applications/${app.id}`,
                            {
                              action: "approve",
                              request_id: app.request_id,
                            },
                            admissionImpact(app),
                          )
                        }
                      >
                        {t("批准")}
                      </Button>
                    )}
                    <Button
                      size="small"
                      color="error"
                      onClick={() =>
                        editor(
                          "拒绝应用申请",
                          `/dashboard/tenants/${tenant.id}/applications/${app.id}`,
                          [{ name: "reason", label: "拒绝原因" }],
                          {},
                          { action: "reject", request_id: app.request_id },
                        )
                      }
                    >
                      {t("拒绝")}
                    </Button>
                  </>
                )}
              {tenant.status !== "deleted" &&
                app.organization_access === "restricted" &&
                (app.granted ||
                  (app.status === "active" && tenant.status === "active")) && (
                  <Button
                    size="small"
                    color={app.granted ? "error" : "primary"}
                    onClick={() =>
                      ask(
                        app.granted ? "撤销应用准入" : "开通应用",
                        `/dashboard/tenants/${tenant.id}/apps/${app.id}`,
                        { action: app.granted ? "revoke" : "grant" },
                        admissionImpact(app),
                      )
                    }
                  >
                    {t(app.granted ? "撤销" : "开通")}
                  </Button>
                )}
            </>
          )}
        />
      </Panel>
      <Panel title={t("组织成员")}>
        <TenantMembers
          members={members}
          actions={
            tenant.status !== "deleted"
              ? (member) =>
                  member.role !== "owner" && (
                    <Button
                      size="small"
                      onClick={() =>
                        ask(
                          "设为组织所有者",
                          `/dashboard/tenants/${tenant.id}/owner/${member.user_id}`,
                        )
                      }
                    >
                      {t("设为所有者")}
                    </Button>
                  )
              : undefined
          }
        />
      </Panel>
    </>
  );
}
