import { Button, MenuItem, Stack, TextField } from "@mui/material";
import { Link as RouterLink, useLocation } from "react-router-dom";
import type { ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { ListSearch } from "@/components/forms/list-search";
import { Label } from "@/components/label";
import { Heading, Panel } from "@/components/page";
import { PaginationFooter } from "@/components/pagination";
import { Status } from "@/components/status";
import { t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { useListFilters } from "@/shared/filters";
import { date } from "@/shared/format";
import { tenantStatus } from "./labels";

export function TenantAdmin({
  data,
  ask,
}: {
  data: ViewDataMap["TenantAdminView"];
  ask: Actions["ask"];
}) {
  useLocale();
  const { hash } = useLocation();
  const { apply } = useListFilters();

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
          <ListSearch
            label={t("搜索组织（回车）")}
            initial={data.tenants.q}
            showButton={false}
            onSearch={(q) => apply({ q })}
            sx={{ width: { xs: "100%", sm: 240 } }}
          />
          <TextField
            select
            size="small"
            label={t("状态")}
            value={data.tenants.status}
            onChange={(e) => apply({ status: e.target.value })}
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
