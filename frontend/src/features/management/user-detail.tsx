import AddRounded from "@mui/icons-material/AddRounded";
import { Button, Stack, Typography } from "@mui/material";
import { Link as RouterLink } from "react-router-dom";
import { DataList, ListIdentity } from "@/components/data-list";
import { Panel, MetaGrid } from "@/components/page";
import { Status } from "@/components/status";
import { accessDeadline } from "@/features/access/fields";
import { t, useLocale } from "@/i18n";
import { date, lower } from "@/shared/format";
import { can, canDiagnose, isSuper } from "@/shared/permissions";
import {
  type DetailProps,
  BasicInfo,
  DetailHeading,
} from "./management-detail";

export function UserDetail({
  data,
  ask,
  editor,
}: DetailProps<"UserDetailView">) {
  useLocale();
  const { id, username, nickname, status } = data.user;
  const allowed = (permission: string) => can(data.layout, permission);
  const superAdmin = isSuper(data.layout);
  const base = `/dashboard/users/${id}`;
  const activeApps = new Map(
    data.all_apps.map(([id, , , system]) => [id, system]),
  );
  const unavailable = new Set(
    data.access_list
      .filter((access) => access.direct || lower(access.status) === "disabled")
      .map((access) => access.app_id),
  );
  const grantableApps = data.all_apps.filter(([id]) => !unavailable.has(id));
  return (
    <>
      <DetailHeading
        kind="users"
        id={id}
        name={nickname || username}
        editable={allowed("users.update") || allowed("users.contact.update")}
        error={data.error}
      />
      <Stack direction="row" sx={{ flexWrap: "wrap", gap: 1, mb: 3 }}>
        {canDiagnose(data.layout) && (
          <Button
            component={RouterLink}
            to={`/dashboard/access-diagnostics?user_id=${id}`}
            variant="outlined"
            color="inherit"
            size="small"
          >
            {t("访问诊断")}
          </Button>
        )}
        {superAdmin && data.user.username !== data.layout.user_username && (
          <Button
            component={RouterLink}
            to={`${base}/lifecycle`}
            variant="outlined"
            size="small"
          >
            {t("入职、调岗与离职")}
          </Button>
        )}
        {superAdmin && (
          <Button
            component={RouterLink}
            to={`${base}/security`}
            variant="outlined"
            color="inherit"
            size="small"
          >
            {t("会话与登录锁定")}
          </Button>
        )}
      </Stack>
      {superAdmin && data.tenant_creation_policy && (
        <Panel
          title={t("组织创建权限")}
          action={
            <Button
              color="inherit"
              onClick={() =>
                editor(
                  "调整组织创建权限",
                  `${base}/tenant-policy`,
                  [
                    {
                      name: "enabled",
                      label: "允许创建组织",
                      type: "checkbox",
                    },
                    {
                      name: "max_tenants",
                      label: "最多创建组织数",
                      type: "number",
                      required: true,
                    },
                  ],
                  {
                    enabled: data.tenant_creation_policy!.enabled,
                    max_tenants: data.tenant_creation_policy!.max_tenants,
                  },
                )
              }
            >
              {t("调整权限")}
            </Button>
          }
        >
          <Stack spacing={1}>
            <MetaGrid
              columns={3}
              items={[
                [
                  t("创建权限"),
                  data.tenant_creation_policy.enabled
                    ? t("已开启")
                    : t("已禁用"),
                ],
                [t("已创建组织"), data.tenant_creation_policy.tenant_count],
                [t("最多创建组织数"), data.tenant_creation_policy.max_tenants],
              ]}
            />
            <Typography variant="body2" color="text.secondary">
              {t(
                "关闭创建权限只阻止新建组织；降低额度不会影响或删除已创建的组织，成员管理独立受组织成员上限约束。",
              )}
            </Typography>
          </Stack>
        </Panel>
      )}

      <BasicInfo
        status={status}
        items={[
          [t("用户名"), data.user.username],
          [t("邮箱"), data.user.email],
          [t("手机"), data.user.phone],
          [t("注册时间"), date(data.user.created_at)],
        ]}
      />
      <Panel
        title={t("应用访问权限")}
        action={
          <Button
            disabled={!grantableApps.length}
            startIcon={<AddRounded />}
            onClick={() =>
              editor("授予应用访问权限", `${base}/grant-app`, [
                {
                  name: "app_id",
                  label: "应用",
                  required: true,
                  options: grantableApps.map(([id, code, name]) => [
                    id,
                    `${name} (${code})`,
                  ]),
                },
                {
                  ...accessDeadline,
                  clearOnChange: ["app_id"],
                  visibleWhen: ({ app_id }) =>
                    activeApps.get(String(app_id)) === false,
                },
              ])
            }
          >
            {t("授予权限")}
          </Button>
        }
      >
        <DataList
          label={t("应用访问权限")}
          rows={data.access_list}
          rowKey={(access) => access.app_id}
          emptyText="尚无应用授权"
          columns={[
            {
              label: t("应用"),
              render: (access) => (
                <ListIdentity
                  name={access.app_name}
                  secondary={access.app_code}
                  avatar={{ src: access.app_logo_url, variant: "rounded" }}
                />
              ),
            },
            {
              label: t("状态"),
              render: (access) => (
                <>
                  <Status value={access.status} />{" "}
                  {access.until && date(access.until)}
                </>
              ),
            },
          ]}
          actions={(access) =>
            lower(access.status) === "disabled" ? (
              <Button
                size="small"
                disabled={
                  !activeApps.has(access.app_id) ||
                  !can(data.layout, "apps.members.manage", access.app_id)
                }
                onClick={() =>
                  ask(
                    "恢复访问",
                    `${base}/grant-app`,
                    {
                      app_id: access.app_id,
                      access_revision: access.access_revision,
                      restore: true,
                    },
                    () =>
                      `${access.app_name} · ${t("恢复并授予永久直接资格。")}`,
                  )
                }
              >
                {t("恢复访问")}
              </Button>
            ) : (
              <Button
                size="small"
                color="error"
                disabled={
                  !can(data.layout, "apps.members.manage", access.app_id) ||
                  lower(access.status) !== "active"
                }
                onClick={() =>
                  ask(
                    "撤销应用权限",
                    `${base}/revoke-app`,
                    {
                      app_id: access.app_id,
                      access_revision: access.access_revision,
                    },
                    "撤销后，该用户与此应用相关的授权及令牌将失效。",
                  )
                }
              >
                {t("撤销权限")}
              </Button>
            )
          }
        />
      </Panel>
      <Panel
        title={t("登录身份")}
        action={
          <Button
            sx={{ display: allowed("events.read") ? undefined : "none" }}
            component={RouterLink}
            to={`/dashboard/events?user_id=${data.user.id}`}
          >
            {t("查看登录记录")}
          </Button>
        }
      >
        <DataList
          label={t("登录身份")}
          rows={data.identities}
          rowKey={(identity) => identity.id}
          emptyText="暂无登录身份"
          columns={[
            {
              label: t("身份提供方"),
              render: (identity) => (
                <ListIdentity
                  name={identity.provider_name}
                  secondary={identity.provider_code}
                />
              ),
            },
            {
              label: t("登录方式"),
              render: (identity) =>
                t(
                  lower(identity.kind) === "password"
                    ? "本地密码"
                    : lower(identity.kind) === "oauth"
                      ? "第三方登录"
                      : "未知登录方式",
                ),
            },
            {
              label: t("最近登录"),
              render: (identity) => date(identity.last_login_at),
            },
          ]}
        />
      </Panel>
      <Panel title={t("状态与安全")}>
        <Stack direction="row" sx={{ flexWrap: "wrap", gap: 1 }}>
          <Button
            sx={{
              display: allowed("users.status.update") ? undefined : "none",
            }}
            color="inherit"
            onClick={() =>
              editor("修改用户状态", `${base}/set-status`, [
                {
                  name: "status",
                  label: "账户状态",
                  options: [
                    ["active", "启用"],
                    ["disabled", "停用"],
                    ["locked", "锁定"],
                  ],
                  default: lower(data.user.status),
                },
              ])
            }
          >
            {t("修改账户状态")}
          </Button>
          <Button
            sx={{
              display: allowed("users.password.reset") ? undefined : "none",
            }}
            color="warning"
            onClick={() =>
              editor("重置用户密码", `${base}/reset-password`, [
                {
                  name: "new_password",
                  label: "新密码",
                  hint: "重置密码会移除该账户的所有通行密钥。",
                  type: "password",
                  required: true,
                },
              ])
            }
          >
            {t("重置密码并退出全部会话")}
          </Button>
        </Stack>
      </Panel>
    </>
  );
}
