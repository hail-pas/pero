import { Alert, Button, Stack, Typography } from "@mui/material";
import { Link as RouterLink, useSearchParams } from "react-router-dom";
import type { ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { Heading, Panel } from "@/components/page";
import { Status } from "@/components/status";
import { ApprovalRecords } from "@/features/access/approval-records";
import { Progress } from "@/features/enrollment/progress";
import { tenantRole } from "@/features/organizations/labels";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { focusRecord } from "@/shared/focus-record";
import { date } from "@/shared/format";

export function AccountRequests({
  data,
  ...actions
}: { data: ViewDataMap["AccountRequestsView"] } & Actions) {
  const [query] = useSearchParams();
  const invitation = query.get("invitation");
  const target = invitation ?? query.get("request");
  const direct = target !== null;
  const records = invitation !== null ? data.invitations : data.applications;
  const unavailable =
    direct &&
    (data.target_id !== target ||
      records.length !== 1 ||
      records[0].id !== target);
  return (
    <>
      <Heading
        title={t("我的申请与邀请")}
        action={
          !direct && (
            <Button
              component={RouterLink}
              to={
                data.history
                  ? "/account/requests"
                  : "/account/requests?history_page=1"
              }
            >
              {t(data.history ? "返回当前申请" : "审批历史")}
            </Button>
          )
        }
      />
      {data.history && <ApprovalRecords review={data.history} />}
      {direct && (
        <Button component={RouterLink} to="/account/requests">
          {t("查看全部申请")}
        </Button>
      )}
      {data.history ? null : unavailable ? (
        <Alert severity="info" tabIndex={-1} ref={focusRecord}>
          {t("原记录已失效或不可见。")}
        </Alert>
      ) : (
        <div
          tabIndex={direct ? -1 : undefined}
          ref={direct ? focusRecord : undefined}
        >
          {invitation === null && (
            <Panel title={t("应用访问申请")}>
              <DataList
                label={t("应用访问申请")}
                rows={data.applications}
                rowKey={(row) => `${row.tenant_id ?? "personal"}:${row.app_id}`}
                emptyText="暂无应用访问申请"
                columns={[
                  {
                    label: t("应用"),
                    render: (row) => (
                      <ListIdentity
                        name={row.app_name}
                        secondary={row.app_code}
                      />
                    ),
                  },
                  {
                    label: t("工作空间"),
                    render: (row) =>
                      row.tenant_id ? (
                        <Button
                          component={RouterLink}
                          to={`/account/tenants/${row.tenant_id}`}
                          size="small"
                        >
                          {row.tenant_name}
                        </Button>
                      ) : (
                        t("个人空间")
                      ),
                  },
                  {
                    label: t("申请状态"),
                    render: (row) => (
                      <Stack sx={{ alignItems: "flex-start", gap: 0.5 }}>
                        <Status
                          value={
                            row.status === "pending"
                              ? "pending_approval"
                              : row.status
                          }
                        />
                        {row.until && (
                          <Typography variant="caption">
                            {row.intent === "renew"
                              ? t("续期至")
                              : t("截止时间")}{" "}
                            · {date(row.until)}
                          </Typography>
                        )}
                        {row.reason && (
                          <Typography variant="caption" color="text.secondary">
                            {row.reason}
                          </Typography>
                        )}
                      </Stack>
                    ),
                  },
                  {
                    label: t("更新时间"),
                    render: (row) => date(row.updated_at),
                  },
                ]}
                actions={(row) =>
                  row.status === "approved" && (
                    <Button
                      component={RouterLink}
                      size="small"
                      to={`/account/applications?app=${row.app_id}&space=${row.tenant_id ?? "personal"}`}
                    >
                      {t("前往应用")}
                    </Button>
                  )
                }
              />
            </Panel>
          )}
          {data.progress && <Progress data={data.progress} actions={actions} />}
          {(!direct || invitation !== null) && (
            <Panel title={t("组织邀请")}>
              <DataList
                label={t("组织邀请")}
                rows={data.invitations}
                rowKey={(row) => row.id}
                emptyText="暂无组织邀请"
                columns={[
                  { label: t("组织"), render: (row) => row.tenant_name },
                  {
                    label: t("角色"),
                    render: (row) => tenantRole(row.role),
                  },
                  {
                    label: t("状态"),
                    render: (row) => (
                      <Status
                        value={row.status}
                        label={
                          row.status === "pending" ? t("待接受") : undefined
                        }
                      />
                    ),
                  },
                  {
                    label: t("到期时间"),
                    render: (row) => date(row.expires_at),
                  },
                ]}
                actions={(row) =>
                  row.status === "accepted" && row.tenant_id ? (
                    <Button
                      component={RouterLink}
                      size="small"
                      to={
                        row.app_id
                          ? `/account/applications?app=${row.app_id}&space=${row.tenant_id}&invitation=${row.id}`
                          : `/account/tenants/${row.tenant_id}`
                      }
                    >
                      {t(row.app_id ? "前往应用" : "查看组织")}
                    </Button>
                  ) : (
                    row.status === "pending" && (
                      <Button
                        size="small"
                        onClick={() =>
                          actions.ask(
                            "接受邀请",
                            `/account/invitations/${row.id}/accept`,
                            {},
                            () =>
                              t("确认以{{role}}身份加入「{{name}}」？", {
                                name: row.tenant_name,
                                role: tenantRole(row.role),
                              }),
                          )
                        }
                      >
                        {t("接受邀请")}
                      </Button>
                    )
                  )
                }
              />
            </Panel>
          )}
        </div>
      )}
    </>
  );
}
