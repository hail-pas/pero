import { Button, Chip, Stack, Typography } from "@mui/material";
import { Link as RouterLink } from "react-router-dom";
import type { ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { Label } from "@/components/label";
import { Heading, Panel } from "@/components/page";
import { PaginationFooter } from "@/components/pagination";
import { Status } from "@/components/status";
import { admissionStatus } from "@/features/enrollment/status";
import { labelValue, t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { date } from "@/shared/format";
import { tenantRole, tenantStatus, workspaceName } from "./labels";
import { TenantMembers, InviteMember } from "./members";

export function TenantList({
  data,
  editor,
}: {
  data: ViewDataMap["TenantListView"];
  editor: Actions["editor"];
}) {
  useLocale();
  return (
    <>
      <Heading
        title={t("我的空间与组织")}
        description={t("个人身份统一，个人和组织数据分别存放。")}
        action={
          <Button
            variant="contained"
            disabled={
              !data.creation_policy.enabled ||
              data.creation_policy.tenant_count >=
                data.creation_policy.max_tenants
            }
            onClick={() =>
              editor("创建组织", "/account/tenants", [
                { name: "name", label: "组织名称", required: true },
                { name: "slug", label: "组织标识", required: true },
              ])
            }
          >
            {t("创建组织")}
          </Button>
        }
      />
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        {data.creation_policy.enabled
          ? labelValue(
              "组织创建额度",
              `${data.creation_policy.tenant_count} / ${data.creation_policy.max_tenants}`,
            )
          : t("当前未获组织创建权限；已建立的组织仍可管理。")}
      </Typography>
      <Panel title={t("已加入的工作空间")}>
        <DataList
          label={t("已加入的工作空间")}
          rows={data.tenants}
          rowKey={(space) => space.id}
          columns={[
            {
              label: t("工作空间"),
              render: (space) => (
                <ListIdentity
                  name={workspaceName(space)}
                  secondary={space.slug}
                  to={`/account/tenants/${space.id}`}
                  avatar={{ variant: "rounded" }}
                />
              ),
            },
            {
              label: t("类型"),
              render: (space) => t(space.kind === "personal" ? "个人" : "组织"),
            },
            {
              label: t("角色"),
              render: (space) => <Label>{tenantRole(space.role)}</Label>,
            },
            {
              label: t("状态"),
              render: (space) => (
                <Status
                  value={space.status}
                  label={tenantStatus(space.status)}
                />
              ),
            },
          ]}
          actions={(space) => (
            <Button
              size="small"
              component={RouterLink}
              to={`/account/tenants/${space.id}`}
            >
              {t("详情")}
            </Button>
          )}
        />
      </Panel>
    </>
  );
}

export function TenantDetail({
  data,
  ask,
  editor,
  mutate,
}: {
  data: ViewDataMap["TenantDetailView"];
} & Actions) {
  useLocale();
  const {
    tenant,
    members,
    member_count,
    invitations,
    current_user_id,
    can_invite,
    apps,
  } = data;
  const isOrganization = tenant.kind === "organization";
  const isOwner = tenant.role === "owner";
  const onlyMember = member_count === 1;
  const canManage = isOwner || tenant.role === "admin";

  return (
    <>
      <Heading
        title={workspaceName(tenant)}
        back="/account/tenants"
        description={isOrganization ? t("组织工作空间") : undefined}
      />
      <Panel title={t(isOrganization ? "组织资料" : "个人空间")}>
        <Stack
          direction="row"
          sx={{ alignItems: "center", flexWrap: "wrap", gap: 2, mb: 2 }}
        >
          <Chip label={tenantRole(tenant.role)} />
          <Chip variant="outlined" label={tenantStatus(tenant.status)} />
          {isOrganization && (
            <Chip
              variant="outlined"
              label={labelValue(
                "成员上限",
                `${member_count}/${tenant.max_members}`,
              )}
            />
          )}
          {tenant.slug && (
            <Typography color="text.secondary">/{tenant.slug}</Typography>
          )}
        </Stack>
        {isOwner && isOrganization && (
          <Button
            variant="outlined"
            onClick={() =>
              editor(
                "修改组织名称",
                `/account/tenants/${tenant.id}/edit`,
                [{ name: "name", label: "组织名称", required: true }],
                { name: tenant.name },
              )
            }
          >
            {t("编辑组织")}
          </Button>
        )}
        {isOrganization && !onlyMember && (
          <Button
            color="error"
            sx={{ ml: 2 }}
            onClick={() =>
              ask("退出组织", `/account/tenants/${tenant.id}/leave`, {}, () =>
                t("退出「{{name}}」后将不能再以此组织身份访问应用。", {
                  name: tenant.name,
                }),
              )
            }
          >
            {t("退出组织")}
          </Button>
        )}
        {isOrganization && isOwner && (
          <Button
            disabled={tenant.status === "disabled" && tenant.platform_suspended}
            sx={{ ml: 2 }}
            color="warning"
            variant="outlined"
            onClick={() =>
              ask(
                tenant.status === "active" ? "停用组织" : "恢复组织",
                `/account/tenants/${tenant.id}/status`,
                { status: tenant.status === "active" ? "disabled" : "active" },
                "组织状态更改会撤销原有租户授权令牌。",
              )
            }
          >
            {t(tenant.status === "active" ? "停用" : "恢复")}
          </Button>
        )}
        {tenant.platform_suspended && (
          <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
            {t("组织已由平台停用，请联系平台管理员恢复。")}
          </Typography>
        )}
      </Panel>

      {isOrganization && isOwner && (
        <Panel
          title={t("组织应用")}
          description={t(
            "申请组织使用应用的资格；具体成员访问与业务角色仍由应用自身控制。",
          )}
        >
          <DataList
            label={t("组织应用")}
            rows={apps}
            rowKey={(app) => app.id}
            emptyText="暂无组织应用"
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
                label: t("准入"),
                render: (app) =>
                  app.status === "disabled" ? (
                    <Status value="disabled" label={t("应用已停用")} />
                  ) : app.organization_access === "open" ? (
                    <Label color="success">{t("所有组织可用")}</Label>
                  ) : app.granted ? (
                    <Label color="success">{t("已开通")}</Label>
                  ) : (
                    <Label>{t("未开通")}</Label>
                  ),
              },
              {
                label: t("申请状态"),
                render: (app) =>
                  app.request_status ? (
                    <Stack sx={{ alignItems: "flex-start" }}>
                      <Status
                        value={
                          app.request_status === "pending"
                            ? "pending_approval"
                            : app.request_status
                        }
                      />
                      {app.reason && (
                        <Typography variant="body2">{app.reason}</Typography>
                      )}
                    </Stack>
                  ) : (
                    "—"
                  ),
              },
            ]}
            actions={(app) => {
              const pending = app.request_status === "pending";
              if (
                app.organization_access !== "restricted" ||
                app.granted ||
                (!pending &&
                  (app.status !== "active" || tenant.status !== "active"))
              ) {
                return null;
              }
              const label = pending
                ? "撤回申请"
                : app.request_status
                  ? "重新申请"
                  : "申请开通";
              return (
                <Button
                  size="small"
                  color={pending ? "warning" : "primary"}
                  onClick={() =>
                    pending
                      ? ask(
                          label,
                          `/account/tenants/${tenant.id}/applications/${app.id}`,
                          { action: "withdraw", request_id: app.request_id },
                        )
                      : editor(
                          label,
                          `/account/tenants/${tenant.id}/applications/${app.id}`,
                          [{ name: "request_note", label: "申请说明" }],
                          {},
                          { action: "request" },
                        )
                  }
                >
                  {t(label)}
                </Button>
              );
            }}
          />
        </Panel>
      )}

      {isOrganization && (
        <Panel
          title={t("组织成员")}
          action={
            canManage ? <InviteMember data={data} mutate={mutate} /> : undefined
          }
        >
          {!can_invite && canManage && (
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
              {t("组织已停用或达到成员上限，无法继续邀请成员。")}
            </Typography>
          )}
          <TenantMembers
            members={members}
            actions={
              canManage
                ? (member) =>
                    (isOwner || member.role === "member") && (
                      <>
                        {isOwner && member.role !== "owner" && (
                          <Button
                            size="small"
                            onClick={() =>
                              ask(
                                "设为所有者",
                                `/account/tenants/${tenant.id}/members/${member.user_id}`,
                                { action: "owner" },
                              )
                            }
                          >
                            {t("设为所有者")}
                          </Button>
                        )}
                        {isOwner && !onlyMember && member.role !== "member" && (
                          <Button
                            size="small"
                            onClick={() =>
                              ask(
                                "设为成员",
                                `/account/tenants/${tenant.id}/members/${member.user_id}`,
                                { action: "member" },
                              )
                            }
                          >
                            {t("设为成员")}
                          </Button>
                        )}
                        {isOwner && member.role === "member" && (
                          <Button
                            size="small"
                            onClick={() =>
                              ask(
                                "设为管理员",
                                `/account/tenants/${tenant.id}/members/${member.user_id}`,
                                { action: "admin" },
                              )
                            }
                          >
                            {t("设为管理员")}
                          </Button>
                        )}
                        {member.user_id !== current_user_id && (
                          <Button
                            color="error"
                            size="small"
                            onClick={() =>
                              ask(
                                "移除成员",
                                `/account/tenants/${tenant.id}/members/${member.user_id}`,
                                { action: "remove" },
                              )
                            }
                          >
                            {t("移除")}
                          </Button>
                        )}
                      </>
                    )
                : undefined
            }
          />
        </Panel>
      )}

      {isOrganization &&
        isOwner &&
        !tenant.platform_suspended &&
        onlyMember && (
          <Panel title={t("解散组织")}>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
              {t(
                "解散将立即停止该组织访问所有应用，保留历史标识供业务系统对账；此操作不可恢复。",
              )}
            </Typography>
            <Stack spacing={1} sx={{ alignItems: "flex-start" }}>
              <Button
                component={RouterLink}
                to={`/account/reauth?redirect=${encodeURIComponent(`/account/tenants/${tenant.id}`)}`}
                variant="outlined"
              >
                {t("重新认证身份")}
              </Button>
              <Button
                color="error"
                variant="outlined"
                onClick={() =>
                  editor(
                    "确认解散组织",
                    `/account/tenants/${tenant.id}/delete`,
                    [
                      {
                        name: "confirmation",
                        label: "输入组织标识以确认",
                        required: true,
                      },
                    ],
                  )
                }
              >
                {t("解散组织")}
              </Button>
            </Stack>
          </Panel>
        )}

      {canManage &&
        isOrganization &&
        (!!data.email_invitations.length || data.email_page > 1) && (
          <Panel title={t("邮箱邀请")}>
            <DataList
              label={t("邮箱邀请")}
              rows={data.email_invitations}
              rowKey={(r) => r.id}
              columns={[
                { label: t("邮箱"), render: (r) => r.address },
                { label: t("角色"), render: (r) => tenantRole(r.role) },
                {
                  label: t("状态"),
                  render: (r) => (
                    <Status
                      value={r.status}
                      label={admissionStatus(r.status)}
                    />
                  ),
                },
                { label: t("到期时间"), render: (r) => date(r.expires_at) },
              ]}
              actions={(row) => {
                if (
                  ![
                    "pending_verification",
                    "pending_approval",
                    "ready",
                  ].includes(row.status)
                )
                  return null;
                const url = `/account/tenants/${tenant.id}/email-invitations/${row.id}`;
                return (
                  <>
                    {data.email_enabled && tenant.status === "active" && (
                      <Button
                        onClick={() =>
                          ask(
                            "重新发送邀请",
                            url,
                            { action: "resend" },
                            "旧链接将失效，邀请有效期保持不变。",
                          )
                        }
                      >
                        {t("重发")}
                      </Button>
                    )}
                    <Button
                      color="error"
                      onClick={() => ask("撤销邀请", url, { action: "revoke" })}
                    >
                      {t("撤销")}
                    </Button>
                  </>
                );
              }}
            />
            <PaginationFooter
              page={data.email_page}
              totalPages={data.email_total_pages}
              count={data.email_invitations.length}
              queryKey="email_page"
            />
          </Panel>
        )}
      {canManage && isOrganization && (
        <Panel title={t("邀请记录")}>
          <DataList
            label={t("邀请记录")}
            rows={invitations}
            rowKey={(inv) => inv.id}
            columns={[
              {
                label: t("用户名"),
                render: (inv) => (
                  <ListIdentity name={inv.username || t("已注销用户")} />
                ),
              },
              {
                label: t("角色"),
                render: (inv) => <Label>{tenantRole(inv.role)}</Label>,
              },
              {
                label: t("状态"),
                render: (inv) => (
                  <Status
                    value={inv.status}
                    label={inv.status === "pending" ? t("待接受") : undefined}
                  />
                ),
              },
              { label: t("到期时间"), render: (inv) => date(inv.expires_at) },
            ]}
            actions={(inv) =>
              ["pending", "blocked"].includes(inv.status) &&
              (isOwner || inv.role === "member") && (
                <Button
                  size="small"
                  color="error"
                  onClick={() =>
                    ask(
                      "撤销邀请",
                      `/account/tenants/${tenant.id}/invitations/${inv.id}`,
                    )
                  }
                >
                  {t("撤销")}
                </Button>
              )
            }
          />
        </Panel>
      )}
    </>
  );
}
