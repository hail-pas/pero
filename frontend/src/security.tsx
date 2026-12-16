import {
  Alert,
  Button,
  Chip,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import {
  Link as RouterLink,
  useLocation,
  useSearchParams,
} from "react-router-dom";
import { ProviderIcon } from "./components/provider-icon";
import { FieldsForm } from "./forms";
import type { ViewDataMap, ViewEnvelope } from "./contracts";
import { date, dateTimeInput, errorText } from "./api";
import {
  Heading,
  Panel,
  PaginationFooter,
  Status,
  type Actions,
} from "./shared";
import { DataList, ListIdentity } from "./components/data-list";
import { Label } from "./components/label";
import { SessionList } from "./session-list";
import { labelValue, t, useLocale } from "./i18n";

export type SecurityView =
  | "SessionListView"
  | "ActivityListView"
  | "AuthorizationListView"
  | "IdentityListView"
  | "AuditListView";

const eventNames: Record<string, string> = {
  login_success: "登录成功",
  login_failure: "登录失败",
  logout: "退出登录",
  pending: "结果待确认",
  success: "成功",
  failure: "失败",
};

function eventName(value: string) {
  return t(Object.hasOwn(eventNames, value) ? eventNames[value] : "未知状态");
}

export function Security({
  page,
  ask,
}: { page: ViewEnvelope<SecurityView> } & Actions) {
  useLocale();
  const [params, setParams] = useSearchParams();
  const location = useLocation();
  const { view, data } = page;
  const dashboard = location.pathname.startsWith("/dashboard");
  const userId =
    dashboard && view === "ActivityListView" && params.get("user_id");
  function filter(name: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(name, value);
    else next.delete(name);
    next.delete("page");
    setParams(next);
  }
  const titles = {
    SessionListView: t("登录设备"),
    ActivityListView: t("登录记录"),
    AuthorizationListView: t("已授权应用"),
    IdentityListView: t("关联账号"),
    AuditListView: t("操作审计"),
  };
  const pagination = "total_pages" in data && (
    <PaginationFooter
      count={data.rows.length}
      totalPages={data.total_pages}
      page={data.page}
    />
  );
  return (
    <>
      <Heading
        title={titles[view]}
        action={
          view === "SessionListView" && (
            <Stack direction="row" sx={{ flexWrap: "wrap", gap: 1 }}>
              <Button
                onClick={() =>
                  ask(
                    "退出其他设备",
                    "/account/sessions/revoke",
                    { scope: "others" },
                    "保留当前会话，退出其他设备并撤销其关联令牌。",
                  )
                }
              >
                {t("退出其他设备")}
              </Button>
              <Button
                color="warning"
                onClick={() =>
                  ask(
                    "退出全部设备",
                    "/account/sessions/revoke",
                    { scope: "all" },
                    "包括当前设备在内的所有会话将退出，你需要重新登录。",
                  )
                }
              >
                {t("退出全部设备")}
              </Button>
            </Stack>
          )
        }
      />
      {(view === "ActivityListView" || view === "AuditListView") && (
        <Panel
          title={t("检索条件")}
          description={userId && labelValue("用户 ID", userId)}
          action={
            userId && (
              <Button size="small" onClick={() => filter("user_id", "")}>
                {t("清除用户筛选")}
              </Button>
            )
          }
        >
          <FieldsForm
            filters
            submitSize="small"
            key={params.toString()}
            fields={[
              ...(view === "AuditListView"
                ? [{ name: "q", label: t("操作者用户名") }]
                : dashboard && !userId
                  ? [{ name: "q", label: t("用户名") }]
                  : []),
              { name: "ip", label: t("IP 地址") },
              ...(view === "AuditListView"
                ? [
                    { name: "action", label: t("操作路由") },
                    { name: "target", label: t("操作目标") },
                    { name: "request_id", label: t("请求编号") },
                  ]
                : [{ name: "provider_id", label: t("身份源 ID") }]),
              { name: "from", label: t("开始时间"), type: "datetime-local" },
              {
                name: "to",
                label: t("结束时间"),
                type: "datetime-local",
                validate: (end, { from }) =>
                  from && end && String(from) > String(end)
                    ? "结束时间不能早于开始时间。"
                    : undefined,
              },
            ]}
            initial={Object.fromEntries(
              [
                "q",
                "ip",
                "from",
                "to",
                "action",
                "target",
                "request_id",
                "provider_id",
              ].map((k) => [
                k,
                ["from", "to"].includes(k) && params.get(k)
                  ? dateTimeInput(params.get(k)!)
                  : params.get(k) || "",
              ]),
            )}
            submit={async (values) => {
              const next = new URLSearchParams(params);
              next.delete("page");
              Object.entries(values).forEach(([k, v]) => {
                if (v)
                  next.set(
                    k,
                    ["from", "to"].includes(k)
                      ? new Date(String(v)).toISOString()
                      : String(v),
                  );
                else next.delete(k);
              });
              setParams(next);
            }}
            label={t("查询")}
          />
        </Panel>
      )}
      {view === "SessionListView" && (
        <>
          <Alert severity="info" sx={{ mb: 3 }}>
            {t(
              "撤销会话会同时撤销关联刷新令牌。接入应用的退出生效时间取决于其在线校验方式。",
            )}
          </Alert>
          <Panel title={t("登录会话")}>
            <SessionList
              label={t("登录会话")}
              currentLabel={t("当前设备")}
              rows={data.rows}
              actions={(session) => (
                <Button
                  size="small"
                  color="warning"
                  onClick={() =>
                    ask(
                      "退出此设备",
                      "/account/sessions/revoke",
                      { scope: "one", session_id: session.id },
                      "此会话及其关联刷新令牌将失效。",
                    )
                  }
                >
                  {t("退出此设备")}
                </Button>
              )}
              appActions={(app, session) => (
                <>
                  <Button
                    size="small"
                    color="warning"
                    onClick={() =>
                      ask(
                        "退出此应用设备",
                        "/account/sessions/revoke",
                        { scope: "app", session_id: app.id },
                        "只结束此应用设备会话，保留其他应用和全局登录。",
                      )
                    }
                  >
                    {t("退出此应用设备")}
                  </Button>
                  {session.current && (
                    <Button
                      size="small"
                      color="inherit"
                      onClick={() =>
                        ask(
                          "退出此应用的其他设备",
                          "/account/sessions/revoke",
                          { scope: "app_others", app_id: app.app_id },
                          "保留当前设备，只结束此应用的其他设备会话。",
                        )
                      }
                    >
                      {t("退出此应用的其他设备")}
                    </Button>
                  )}
                </>
              )}
            />
            {pagination}
          </Panel>
        </>
      )}
      {view === "ActivityListView" && (
        <Panel
          title={t("认证事件")}
          action={
            <TextField
              select
              size="small"
              label={t("事件类型")}
              value={params.get("event_type") || ""}
              onChange={(e) => filter("event_type", e.target.value)}
              sx={{ minWidth: 160 }}
            >
              <MenuItem value="">{t("全部")}</MenuItem>
              {["login_success", "login_failure", "logout"].map((value) => (
                <MenuItem key={value} value={value}>
                  {eventName(value)}
                </MenuItem>
              ))}
            </TextField>
          }
        >
          <DataList
            label={t("认证事件")}
            rows={data.rows}
            rowKey={(event) => event.id}
            columns={[
              { label: t("时间"), render: (event) => date(event.created_at) },
              ...(dashboard
                ? [
                    {
                      label: t("用户"),
                      render: (event: (typeof data.rows)[number]) =>
                        event.username || event.user_id || "—",
                    },
                  ]
                : []),
              {
                label: t("事件"),
                render: (event) => (
                  <Label
                    color={
                      event.event_type === "login_success"
                        ? "success"
                        : event.event_type === "login_failure"
                          ? "error"
                          : "default"
                    }
                  >
                    {eventName(event.event_type)}
                  </Label>
                ),
              },
              {
                label: t("登录方式"),
                render: (event) =>
                  event.provider_name ||
                  (event.event_type === "logout" ? "—" : t("本地账户")),
              },
              { label: t("IP 地址"), render: (event) => event.ip || "—" },
              { label: t("设备"), render: (event) => event.user_agent || "—" },
            ]}
          />
          {pagination}
        </Panel>
      )}
      {view === "AuthorizationListView" && (
        <>
          <Alert severity="info" sx={{ mb: 3 }}>
            {t(
              "撤销会移除该应用所有客户端的数据授权并使现有令牌失效，保留应用访问资格。下次访问需重新授权。",
            )}
          </Alert>
          <Panel title={t("已授权应用")}>
            <DataList
              label={t("已授权应用")}
              rows={data.rows}
              rowKey={(grant) => grant.client_id}
              columns={[
                {
                  label: t("应用"),
                  render: (grant) => (
                    <ListIdentity
                      name={grant.app_name}
                      avatar={{ variant: "rounded" }}
                    />
                  ),
                },
                { label: t("客户端"), render: (grant) => grant.client_name },
                {
                  label: t("权限范围"),
                  render: (grant) => (
                    <Stack direction="row" sx={{ flexWrap: "wrap", gap: 0.5 }}>
                      {grant.scopes.map((scope) => (
                        <Chip key={scope} label={scope} size="small" />
                      ))}
                    </Stack>
                  ),
                },
                {
                  label: t("授权时间"),
                  render: (grant) => date(grant.granted_at),
                },
              ]}
              actions={(grant) => (
                <Button
                  size="small"
                  color="warning"
                  onClick={() =>
                    ask(
                      "撤销应用授权",
                      `/account/authorizations/${grant.app_id}/revoke`,
                      {},
                      "该应用所有客户端的授权和关联令牌将被撤销，其他应用不受影响。",
                    )
                  }
                >
                  {t("撤销应用授权")}
                </Button>
              )}
            />
            {pagination}
          </Panel>
        </>
      )}
      {view === "IdentityListView" && (
        <>
          {data.error && (
            <Alert severity="error" sx={{ mb: 3 }}>
              {errorText(data.error)}
            </Alert>
          )}
          <Alert severity="info" sx={{ mb: 3 }}>
            {t("解绑会退出使用该身份登录的设备。至少保留一种可用登录方式。")}
          </Alert>
          <Panel
            title={t("本地密码")}
            action={
              <Button component={RouterLink} to="/account/change-password">
                {data.has_password ? t("修改密码") : t("设置本地密码")}
              </Button>
            }
          >
            <Typography>
              {data.has_password ? t("已设置登录密码") : t("尚未设置本地密码")}
            </Typography>
          </Panel>
          <Panel title={t("关联账号")}>
            <DataList
              label={t("关联账号")}
              rows={data.rows}
              rowKey={(identity) => identity.id}
              columns={[
                {
                  label: t("身份提供方"),
                  render: (identity) => (
                    <Stack
                      direction="row"
                      sx={{ alignItems: "center", gap: 1 }}
                    >
                      <ProviderIcon icon={identity.provider_icon} />
                      <ListIdentity name={identity.provider_name} />
                    </Stack>
                  ),
                },
                {
                  label: t("状态"),
                  render: (identity) => (
                    <Status
                      value={identity.enabled}
                      label={identity.enabled ? undefined : t("身份源已停用")}
                    />
                  ),
                },
                {
                  label: t("最近登录"),
                  render: (identity) => date(identity.last_login_at),
                },
              ]}
              actions={(identity) => (
                <Button
                  size="small"
                  color="warning"
                  onClick={() =>
                    ask(
                      "解绑账号",
                      `/account/identities/${identity.id}/unlink`,
                      {},
                      "解绑后无法再通过此第三方身份登录，相关会话也将退出。",
                    )
                  }
                >
                  {t("解绑账号")}
                </Button>
              )}
            />
          </Panel>
          <Panel title={t("绑定其他账号")}>
            <Stack direction="row" sx={{ gap: 1, flexWrap: "wrap" }}>
              {data.providers.map((provider) => (
                <Button
                  key={provider.key}
                  variant="outlined"
                  startIcon={<ProviderIcon icon={provider.icon} />}
                  sx={{ overflowWrap: "anywhere" }}
                  onClick={() =>
                    ask(
                      "绑定账号",
                      `/account/identities/${encodeURIComponent(provider.key)}/link`,
                      {},
                      "将前往身份提供方验证账号，并绑定到当前账户。",
                    )
                  }
                >
                  {provider.name}
                </Button>
              ))}
            </Stack>
            {!data.providers.length && (
              <Typography color="text.secondary">
                {t("暂无可绑定的身份提供方。")}
              </Typography>
            )}
          </Panel>
        </>
      )}
      {view === "AuditListView" && (
        <>
          <Alert severity="info" sx={{ mb: 3 }}>
            {t(
              "审计记录后台写操作的操作者、目标及结果，不记录密码、密钥或表单正文。结果待确认表示请求未完成结果写入。",
            )}
          </Alert>
          <Panel
            title={t("管理操作")}
            action={
              <TextField
                select
                size="small"
                label={t("处理结果")}
                value={params.get("outcome") || ""}
                onChange={(e) => filter("outcome", e.target.value)}
                sx={{ minWidth: 160 }}
              >
                <MenuItem value="">{t("全部")}</MenuItem>
                {["success", "failure", "pending"].map((value) => (
                  <MenuItem key={value} value={value}>
                    {eventName(value)}
                  </MenuItem>
                ))}
              </TextField>
            }
          >
            <DataList
              label={t("管理操作")}
              rows={data.rows}
              rowKey={(event) => event.id}
              columns={[
                { label: t("时间"), render: (event) => date(event.created_at) },
                { label: t("操作者"), render: (event) => event.actor_username },
                {
                  label: t("操作目标"),
                  render: (event) => (
                    <ListIdentity
                      name={event.target}
                      to={`/dashboard/audit/${event.id}`}
                    />
                  ),
                },
                {
                  label: t("处理结果"),
                  render: (event) => (
                    <Stack
                      direction="row"
                      sx={{ alignItems: "center", flexWrap: "wrap", gap: 0.5 }}
                    >
                      <Label
                        color={
                          event.outcome === "success"
                            ? "success"
                            : event.outcome === "failure"
                              ? "error"
                              : "warning"
                        }
                      >
                        {eventName(event.outcome)}
                      </Label>
                      {event.http_status}
                    </Stack>
                  ),
                },
                { label: t("IP 地址"), render: (event) => event.ip || "—" },
                {
                  label: t("请求编号"),
                  render: (event) => event.request_id || "—",
                },
              ]}
            />
            {pagination}
          </Panel>
        </>
      )}
    </>
  );
}

export function AuditDetail({
  data,
}: {
  data: ViewDataMap["AuditDetailView"];
}) {
  useLocale();
  const e = data.event;
  return (
    <>
      <Heading title={t("审计详情")} back="/dashboard/audit" />
      <Panel title={t("操作记录")}>
        <Stack spacing={1}>
          {(
            [
              [t("时间"), date(e.created_at)],
              [t("操作者"), `${e.actor_username} (${e.actor_id})`],
              [t("操作路由"), e.action],
              [t("操作目标"), e.target],
              [
                t("处理结果"),
                `${eventName(e.outcome)} · ${e.http_status ?? "—"}`,
              ],
              [t("IP 地址"), e.ip],
              [t("设备"), e.user_agent],
              [t("请求编号"), e.request_id],
            ] as const
          ).map(([label, value]) => (
            <Typography key={label} sx={{ overflowWrap: "anywhere" }}>
              {labelValue(label, value || "—")}
            </Typography>
          ))}
        </Stack>
      </Panel>
      <Panel title={t("配置变更")}>
        <Typography variant="body2" sx={{ mb: 2 }}>
          {t("仅展示允许记录的配置字段，不包含密码、密钥和联系方式。")}
        </Typography>
        <DataList
          label={t("配置变更")}
          rows={Object.entries(e.details)}
          rowKey={([key]) => key}
          emptyText="暂无字段变更记录"
          columns={[
            { label: t("字段"), render: ([key]) => key },
            {
              label: t("变更前"),
              render: ([, change]) => JSON.stringify(change.before),
            },
            {
              label: t("变更后"),
              render: ([, change]) => JSON.stringify(change.after),
            },
          ]}
        />
      </Panel>
    </>
  );
}
