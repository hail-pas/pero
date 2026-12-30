import { Button, Stack, Typography } from "@mui/material";
import type { ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { Label } from "@/components/label";
import { Heading, Panel } from "@/components/page";
import { Status } from "@/components/status";
import { labelValue, t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { tenantStatus } from "./labels";
import { TenantMembers } from "./members";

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
