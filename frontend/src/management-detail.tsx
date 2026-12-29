import { can, canDiagnose, isSuper } from "./permissions";
import AddRounded from "@mui/icons-material/AddRounded";
import EditRounded from "@mui/icons-material/EditRounded";
import MoreHorizRounded from "@mui/icons-material/MoreHorizRounded";
import {
  Alert,
  Button,
  Menu,
  MenuItem,
  Stack,
  Typography,
} from "@mui/material";
import { useState } from "react";
import { Link as RouterLink } from "react-router-dom";
import { date, lower, errorText } from "./api";
import { DataList, ListIdentity } from "./components/data-list";
import type { ViewEnvelope, DetailView, ViewDataMap } from "./contracts";
import { accessDeadline, clientFieldsFor, keyFields } from "./forms";
import { AccountInvitationButton } from "./enrollment";
import { labelValue, t, useLocale } from "./i18n";
import { appRequestsLink } from "./pending-approvals";
import {
  Heading,
  MetaGrid,
  Panel,
  Status,
  names,
  providerKind,
  type Actions,
} from "./shared";

export function ManagementDetail({
  page,
  ask,
  editor,
  appRequests,
}: {
  page: ViewEnvelope<DetailView>;
  appRequests?: Record<string, number>;
} & Actions) {
  const { view, data } = page;
  const allowed = (p: string) =>
    can(
      data.layout,
      p,
      page.view === "AppDetailView" ? page.data.app.id : undefined,
    );
  const superAdmin = isSuper(data.layout);
  const canRotateSecret = (syncEnabled: boolean) =>
    allowed("clients.secret.rotate") && (!syncEnabled || superAdmin);
  useLocale();
  const isApp = view === "AppDetailView",
    isUser = view === "UserDetailView",
    kind = isApp ? "apps" : isUser ? "users" : "providers";
  const row = isApp ? data.app : isUser ? data.user : data.provider;
  const name = isApp
    ? data.app.name
    : isUser
      ? data.user.nickname || data.user.username
      : data.provider.name;
  const status = isApp
    ? data.app.status
    : isUser
      ? data.user.status
      : data.provider.enabled;
  const enabled = status === true || lower(status) === "active";
  const base = `/dashboard/${kind}/${row.id}`;
  const pending = isApp ? appRequests?.[row.id] : undefined;
  const system = isApp
    ? data.app.system
    : !isUser && lower(data.provider.kind) === "local";
  const props: [string, string | null][] = isUser
    ? [
        [t("用户名"), data.user.username],
        [t("邮箱"), data.user.email],
        [t("手机"), data.user.phone],
        [t("注册时间"), date(data.user.created_at)],
      ]
    : isApp
      ? [
          [t("应用标识"), data.app.code],
          [
            t("最大登录设备数"),
            data.app.max_sessions === 0
              ? t("不限制")
              : data.app.max_sessions == null
                ? "—"
                : String(data.app.max_sessions),
          ],
          [t("主页"), data.app.homepage_url],
          [t("说明"), data.app.description],
        ]
      : [
          [t("标识"), data.provider.code],
          [t("协议"), providerKind(data.provider.kind)],
          ["Issuer", data.provider.issuer],
          ["Client ID", data.provider.client_id],
        ];
  const editAction = isApp
    ? !system && allowed("apps.manage")
    : isUser
      ? allowed("users.update") || allowed("users.contact.update")
      : superAdmin && !system;
  const activeApps = new Map(
    isUser ? data.all_apps?.map(([id, , , system]) => [id, system]) : [],
  );
  const unavailable = new Set(
    isUser
      ? data.access_list
          ?.filter(
            (access) => access.direct || lower(access.status) === "disabled",
          )
          .map((access) => access.app_id)
      : [],
  );
  const grantableApps = isUser
    ? (data.all_apps ?? []).filter(([id]) => !unavailable.has(id))
    : [];
  return (
    <>
      <Heading
        title={name}
        description={t("{{0}}详情 · {{1}}", {
          "0": t(names[kind]),
          "1": row.id,
        })}
        back={`/dashboard/${kind}`}
        action={
          editAction && (
            <Button
              component={RouterLink}
              to={`${base}/edit`}
              variant="contained"
              color="primary"
              startIcon={<EditRounded />}
            >
              {t("编辑")}
            </Button>
          )
        }
      />
      {data.error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {errorText(data.error)}
        </Alert>
      )}
      {(isUser || isApp) && (
        <Stack direction="row" sx={{ flexWrap: "wrap", gap: 1, mb: 3 }}>
          {isApp && editAction && (
            <Button
              component={RouterLink}
              to={`${base}/portal`}
              variant="outlined"
            >
              {t("门户设置")}
            </Button>
          )}
          {isUser && canDiagnose(data.layout) && (
            <Button
              component={RouterLink}
              to={`/dashboard/access-diagnostics?user_id=${row.id}`}
              variant="outlined"
              color="inherit"
              size="small"
            >
              {t("访问诊断")}
            </Button>
          )}
          {isUser && superAdmin && (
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
          {isApp && superAdmin && (
            <Button
              component={RouterLink}
              to={`${base}/integration`}
              variant="outlined"
              color="inherit"
              size="small"
            >
              {t("接入向导与诊断")}
            </Button>
          )}
          {isApp && data.invitation_domains && (
            <AccountInvitationButton
              editor={editor}
              app={data.app}
              domains={data.invitation_domains}
            />
          )}
          {isApp &&
            !system &&
            [
              [
                "/dashboard/registration?app=" + row.id,
                t("注册策略与邀请"),
                superAdmin && enabled,
              ],
              [
                pending ? appRequestsLink(row.id) : `${base}/members`,
                pending
                  ? `${t("本应用成员")} · ${t("待审批 {{0}} 项", { "0": pending })}`
                  : t("本应用成员"),
                allowed("apps.members.read"),
              ],
            ]
              .filter(([, , visible]) => visible)
              .map(([to, label]) => (
                <Button
                  key={String(to)}
                  component={RouterLink}
                  to={String(to)}
                  variant="outlined"
                  color="inherit"
                  size="small"
                >
                  {label}
                </Button>
              ))}
        </Stack>
      )}
      {isUser && superAdmin && data.tenant_creation_policy && (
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
      <Panel title={t("基本信息")} action={<Status value={status} />}>
        <MetaGrid items={props} />
      </Panel>
      {isApp && allowed("clients.read") && (
        <Panel
          title={t("OAuth 客户端")}
          description={t("管理接入应用的客户端、回调地址与密钥轮换。")}
          action={
            <Button
              sx={{ display: allowed("clients.manage") ? undefined : "none" }}
              startIcon={<AddRounded />}
              onClick={() =>
                editor(
                  "新建 OAuth 客户端",
                  "/dashboard/clients/new",
                  clientFieldsFor(superAdmin, system),
                  {},
                  { app_id: row.id },
                )
              }
            >
              {t("添加客户端")}
            </Button>
          }
        >
          <DataList
            label={t("OAuth 客户端")}
            rows={data.clients ?? []}
            rowKey={(client) => client.id}
            emptyText="尚未配置客户端"
            columns={[
              {
                label: t("客户端"),
                render: (client) => (
                  <ListIdentity
                    name={client.name || client.identifier}
                    secondary={
                      client.name && client.name !== client.identifier
                        ? client.identifier
                        : undefined
                    }
                  />
                ),
              },
              {
                label: t("类型"),
                render: (client) =>
                  t(
                    lower(client.type) === "public"
                      ? "公开客户端"
                      : "机密客户端",
                  ),
              },
              {
                label: t("状态"),
                render: (client) => <Status value={client.status} />,
              },
              {
                label: t("回调地址"),
                render: (client) =>
                  client.redirect_uris?.length ? (
                    <Stack
                      spacing={0.5}
                      sx={{ fontFamily: "monospace", fontSize: 12.5 }}
                    >
                      {client.redirect_uris.map((uri, index) => (
                        <span key={index}>{uri}</span>
                      ))}
                    </Stack>
                  ) : (
                    "—"
                  ),
              },
            ]}
            actions={(client) => (
              <ClientActions
                client={client}
                data={data}
                allowed={allowed}
                ask={ask}
                editor={editor}
                canRotateSecret={canRotateSecret}
                system={system}
              />
            )}
          />
        </Panel>
      )}
      {isUser && (
        <>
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
              rows={data.access_list ?? []}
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
              rows={data.identities ?? []}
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
        </>
      )}
      {!isApp && !isUser && system && superAdmin && (
        <Panel
          title={t("签名密钥")}
          description={t(
            "先添加并计划激活新密钥，旧公钥保留至安全撤销时间；撤销会停止旧令牌验签。",
          )}
          action={
            <Button
              startIcon={<AddRounded />}
              onClick={() =>
                editor("添加签名密钥", `${base}/keys/new`, keyFields)
              }
            >
              {t("添加密钥")}
            </Button>
          }
        >
          {data.signing_health && (
            <Alert
              severity={
                data.signing_health.healthy
                  ? data.signing_health.expiring
                    ? "warning"
                    : "success"
                  : "error"
              }
              sx={{ mb: 2 }}
            >
              {!data.signing_health.healthy
                ? t("当前签名能力异常，请检查有效期与私钥")
                : data.signing_health.expiring
                  ? t("签名正常，但密钥将在 30 天内到期，请安排轮换")
                  : t("当前签名能力正常")}
            </Alert>
          )}
          <DataList
            label={t("签名密钥")}
            rows={data.keys ?? []}
            rowKey={(key) => key.id}
            emptyText="尚未配置密钥"
            columns={[
              {
                label: "KID",
                render: (key) => (
                  <ListIdentity name={key.kid} secondary={key.algorithm} />
                ),
              },
              {
                label: t("状态"),
                render: (key) => (
                  <Status
                    value={
                      key.revoked_at
                        ? "revoked"
                        : key.active
                          ? "active"
                          : "pending"
                    }
                  />
                ),
              },
              { label: t("计划激活"), render: (key) => date(key.activate_at) },
              { label: t("到期时间"), render: (key) => date(key.expires_at) },
              {
                label: t("可安全撤销时间"),
                render: (key) =>
                  key.active
                    ? t("先激活替代密钥后再退役")
                    : key.safe_revoke_at
                      ? date(key.safe_revoke_at)
                      : t("现在"),
              },
            ]}
            actions={(key) => (
              <>
                {key.activate_at && (
                  <Button
                    size="small"
                    color="inherit"
                    onClick={() =>
                      ask(
                        "取消轮换计划",
                        `${base}/keys/${encodeURIComponent(key.kid)}/schedule`,
                        { activate_at: "" },
                      )
                    }
                  >
                    {t("取消轮换计划")}
                  </Button>
                )}
                <Button
                  size="small"
                  disabled={!!key.revoked_at || key.active}
                  onClick={() =>
                    editor(
                      "轮换计划",
                      `${base}/keys/${encodeURIComponent(key.kid)}/schedule`,
                      [
                        {
                          name: "activate_at",
                          label: "计划激活时间（RFC3339，带时区）",
                          required: true,
                        },
                      ],
                      { activate_at: key.activate_at || "" },
                    )
                  }
                >
                  {t("轮换计划")}
                </Button>
                <Button
                  size="small"
                  disabled={!!key.revoked_at || key.active}
                  onClick={() =>
                    ask(
                      "激活密钥",
                      `${base}/keys/${encodeURIComponent(key.kid!)}/activate`,
                    )
                  }
                >
                  {t("激活")}
                </Button>
                <Button
                  size="small"
                  color="error"
                  disabled={
                    !!key.revoked_at ||
                    key.active ||
                    (!!key.safe_revoke_at &&
                      Date.parse(key.safe_revoke_at) > Date.now())
                  }
                  onClick={() =>
                    ask(
                      "撤销密钥",
                      `${base}/keys/${encodeURIComponent(key.kid!)}/revoke`,
                      {},
                      "撤销会从公钥集移除此密钥，旧令牌将无法验签。确认已超过安全撤销时间？",
                    )
                  }
                >
                  {t("撤销")}
                </Button>
                <Button
                  size="small"
                  color="error"
                  disabled={!!key.revoked_at}
                  onClick={() =>
                    ask(
                      "紧急撤销泄露密钥",
                      `${base}/keys/${encodeURIComponent(key.kid)}/revoke`,
                      { emergency: true },
                      "仅限密钥泄露：立即停止签名并移除公钥，所有旧令牌验签会失败，可能中断登录。确认继续？",
                    )
                  }
                >
                  {t("紧急撤销")}
                </Button>
              </>
            )}
          />
        </Panel>
      )}
      <Panel title={t("状态与安全")}>
        {isUser ? (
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
        ) : (
          <>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
              {t("停用会影响新的登录与授权，请确认相关应用已完成迁移。")}
            </Typography>
            <Button
              color="warning"
              disabled={
                system || (isApp ? !allowed("apps.manage") : !superAdmin)
              }
              onClick={() =>
                ask(enabled ? "停用" : "启用", `${base}/set-enabled`, {
                  enabled: !enabled,
                })
              }
            >
              {t(enabled ? "停用" : "启用")}
            </Button>
          </>
        )}
      </Panel>
    </>
  );
}

type Client = ViewDataMap["AppDetailView"]["clients"][number];

function ClientActions({
  client,
  data,
  allowed,
  ask,
  editor,
  canRotateSecret,
  system,
}: {
  client: Client;
  data: ViewDataMap["AppDetailView"];
  allowed: (permission: string) => boolean;
  ask: Actions["ask"];
  editor: Actions["editor"];
  canRotateSecret: (syncEnabled: boolean) => boolean;
  system: boolean;
}) {
  useLocale();
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const close = () => setAnchor(null);
  const confidential = lower(client.type) === "confidential";
  const superAdmin = isSuper(data.layout);
  const service = client.purpose === "service";
  if (!superAdmin && (service || client.service_introspection_enabled))
    return null;
  const canManage = allowed("clients.manage");
  const canRotate =
    canRotateSecret(client.account_sync_enabled) && confidential;
  const enabled = lower(client.status) === "active";
  const canToggle =
    canManage &&
    (!client.account_sync_enabled || enabled || isSuper(data.layout));
  const secondary = [
    canManage && !service
      ? {
          key: "backchannel",
          label: t("应用注销通知"),
          onClick: () =>
            editor(
              "应用注销通知",
              `/dashboard/clients/${client.id}/backchannel-logout`,
              [
                {
                  name: "backchannel_logout_uri",
                  label: "Back-channel Logout 地址",
                  hint: "应用接收注销令牌的 HTTPS 地址；留空停用",
                },
              ],
              { backchannel_logout_uri: client.backchannel_logout_uri || "" },
            ),
        }
      : null,
    !system && !service && superAdmin && confidential
      ? {
          key: "sync",
          label: t("账户生命周期同步"),
          onClick: () =>
            editor(
              "账户生命周期同步",
              `/dashboard/clients/${client.id}/account-sync`,
              [
                {
                  name: "account_sync_enabled",
                  label: "授权查询账户、租户和成员",
                  type: "checkbox",
                  hint: "请确认客户端密钥由可信服务持有。资料字段按客户端 scope 返回。",
                },
                {
                  name: "account_sync_uri",
                  label: "账户同步地址",
                  hint: "可选填接收签名事件的 HTTPS 地址。设置地址后会推送现有成员的同步事件。",
                  visibleWhen: (values) => values.account_sync_enabled === true,
                },
              ],
              {
                account_sync_enabled: client.account_sync_enabled,
                account_sync_uri: client.account_sync_uri || "",
              },
            ),
        }
      : null,
    client.previous_secret_expires_at && canRotate
      ? {
          key: "retire",
          label: t("停用旧密钥"),
          onClick: () =>
            ask(
              "立即停用旧密钥",
              `/dashboard/clients/${client.id}/retire-secret`,
            ),
        }
      : null,
    canRotate
      ? {
          key: "rotate",
          label: t("平滑轮换密钥"),
          onClick: () =>
            editor(
              "平滑轮换密钥",
              `/dashboard/clients/${client.id}/rotate-secret`,
              [
                {
                  name: "grace_seconds",
                  label: "旧密钥保留时间",
                  options: [
                    ["3600", "1 小时"],
                    ["86400", "24 小时"],
                    ["604800", "7 天"],
                  ],
                },
              ],
              { grace_seconds: "86400" },
            ),
        }
      : null,
    canRotate
      ? {
          key: "reset",
          label: t("紧急重置密钥"),
          danger: true,
          onClick: () =>
            ask(
              "重置客户端密钥",
              `/dashboard/clients/${client.id}/reset-secret`,
              {},
              "现有密钥将立即失效，使用该密钥的应用需要更新配置。",
            ),
        }
      : null,
    canToggle
      ? {
          key: "toggle",
          label: t(enabled ? "停用" : "启用"),
          onClick: () =>
            ask(
              enabled ? "停用" : "启用",
              `/dashboard/clients/${client.id}/set-enabled`,
              { enabled: !enabled },
            ),
        }
      : null,
  ].filter((item): item is NonNullable<typeof item> => !!item);
  return (
    <>
      {canManage && (
        <Button
          size="small"
          variant="outlined"
          color="inherit"
          onClick={() =>
            editor(
              "编辑 OAuth 客户端",
              `/dashboard/clients/${client.id}/edit`,
              clientFieldsFor(superAdmin, system, client)
                .filter(
                  (field) =>
                    field.name !== "identifier" && field.name !== "secret",
                )
                .map((field) =>
                  client.account_sync_enabled &&
                  !isSuper(data.layout) &&
                  ["scopes", "client_type"].includes(field.name)
                    ? {
                        ...field,
                        disabled: true,
                        hint: "账户同步已启用，请由超级管理员调整类型和 scope。",
                      }
                    : field,
                ),
              {
                name: client.name,
                client_type: lower(client.type),
                login_uri: client.login_uri || "",
                redirect_uris: client.redirect_uris?.join("\n"),
                post_logout_redirect_uris:
                  client.post_logout_redirect_uris?.join("\n"),
                scopes: client.scopes?.join(","),
                service_introspection_enabled:
                  client.service_introspection_enabled,
                grant_types: client.grant_types?.join(","),
                require_pkce: client.require_pkce,
                access_token_ttl: client.access_token_ttl_seconds,
                refresh_token_ttl: client.refresh_token_ttl_seconds,
                id_token_ttl: client.id_token_ttl_seconds,
              },
            )
          }
        >
          {t("编辑配置")}
        </Button>
      )}
      {secondary.length > 0 && (
        <>
          <Button
            size="small"
            color="inherit"
            startIcon={<MoreHorizRounded />}
            aria-haspopup="menu"
            aria-expanded={!!anchor}
            onClick={(e) => setAnchor(e.currentTarget)}
          >
            {t("更多操作")}
          </Button>
          <Menu
            anchorEl={anchor}
            open={!!anchor}
            onClose={close}
            slotProps={{ paper: { sx: { minWidth: 200 } } }}
          >
            {secondary.map((item) => (
              <MenuItem
                key={item.key}
                onClick={() => {
                  close();
                  item.onClick();
                }}
                sx={
                  "danger" in item && item.danger
                    ? { color: "error.main" }
                    : undefined
                }
              >
                {item.label}
              </MenuItem>
            ))}
          </Menu>
        </>
      )}
      {client.previous_secret_expires_at && (
        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ flexBasis: "100%" }}
        >
          {labelValue("旧密钥到期", date(client.previous_secret_expires_at))}
        </Typography>
      )}
    </>
  );
}
