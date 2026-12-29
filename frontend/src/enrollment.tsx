import StarOutlineRounded from "@mui/icons-material/StarOutlineRounded";
import StarRounded from "@mui/icons-material/StarRounded";
import { useAction } from "./use-action";
import { can } from "./permissions";
import { useState } from "react";
import {
  Alert,
  Button,
  Stack,
  Typography,
  TextField,
  IconButton,
  Box,
} from "@mui/material";
import {
  Link as RouterLink,
  useLocation,
  useNavigate,
  useSearchParams,
} from "react-router-dom";
import {
  FieldsForm,
  accessDeadline,
  changeReason,
  invitationExceptionFields,
  invitationFields,
  invitationValues,
  phoneField,
  usernameField,
  exactUsernameField,
  type Field,
} from "./forms";
import {
  Heading,
  PaginationFooter,
  Panel,
  Status,
  tenantRole,
  type Actions,
} from "./shared";
import { DataList, ListIdentity } from "./components/data-list";
import { Label } from "./components/label";
import { date, dateTimeInput, errorText, request, type Values } from "./api";
import type {
  AccessSummary,
  AppSummary,
  ProgressList,
  ViewDataMap,
} from "./contracts";
import { t, useLocale } from "./i18n";
import { AuthLayout } from "./components/auth-layout";

const emailField: Field = {
  name: "email",
  label: "邮箱",
  type: "email",
  autoComplete: "email",
};
function admissionStatus(status: string) {
  const labels: Record<string, string> = {
    pending_verification: t("待验证联系方式"),
    pending_approval: t("待审批"),
    ready: t("待完成"),
    completed: t("已完成"),
    rejected: t("已拒绝"),
    revoked: t("已撤销"),
    expired: t("已过期"),
    active: t("可访问"),
    disabled: t("已停用"),
  };
  return labels[status] || t("未知状态");
}

export function Enrollment({
  data,
  mutate,
}: {
  data: ViewDataMap["EnrollmentView"];
  mutate: Actions["mutate"];
}) {
  const { locale } = useLocale();
  const { error: failure, busy, run, clearError } = useAction();
  const [formBusy, setFormBusy] = useState(false);
  const [preferredChannel, setChannel] = useState<"phone" | "email">("email");
  const submit = (values: Values) =>
    mutate("/sso/register", { ...values, flow: data.flow });
  const perform = (action: string) => run(() => submit({ action }));
  const completed = data.status === "completed";
  const terminal = ["completed", "rejected", "revoked", "expired"].includes(
    data.status,
  );
  const blocked = data.mode === "closed" || data.status === "blocked";
  const hasFlow = Boolean(data.status || data.app || data.tenant_invitation);
  const canAct = data.can_act !== false;
  const contact = data.phone || data.email;
  const loginQuery = `redirect=%2Fsso%2Fregister&flow=${encodeURIComponent(data.flow)}`;
  const loginHref = `/sso/register/login?${loginQuery}`;
  const methods = (data.allowed_methods ?? ["email", "phone"]).filter(
    (method) => !data.social || method === "email",
  );
  const channel = methods.includes(preferredChannel)
    ? preferredChannel
    : methods.includes("phone")
      ? "phone"
      : "email";
  const socialProviders = (data.providers ?? []).map((p) => (
    <Button
      key={p.key}
      component="a"
      href={`/sso/social/${encodeURIComponent(p.key)}/login?${loginQuery}`}
      disabled={busy || formBusy}
      variant="outlined"
    >
      {p.name}
    </Button>
  ));
  const policy = data.password_policy;
  const passwordRequirements = policy
    ? [
        policy.require_uppercase && t("大写字母"),
        policy.require_lowercase && t("小写字母"),
        policy.require_digit && t("数字"),
        policy.require_special && t("特殊字符"),
      ].filter((requirement) => typeof requirement === "string")
    : [];
  const passwordHint = policy
    ? [
        t("密码长度为 {{min}}–{{max}} 个字符。", {
          min: policy.min_length,
          max: policy.max_length,
        }),
        passwordRequirements.length > 0 &&
          t("密码需包含{{requirements}}。", {
            requirements: new Intl.ListFormat(locale).format(
              passwordRequirements,
            ),
          }),
      ]
        .filter(Boolean)
        .join(" ")
    : undefined;
  function onFormBusyChange(submitting: boolean) {
    setFormBusy(submitting);
    if (submitting) clearError();
  }
  const registrationForm = (
    <FieldsForm
      disabled={busy}
      onBusyChange={onFormBusyChange}
      fields={[
        usernameField,
        ...(!data.social
          ? [
              {
                name: "password",
                label: "密码",
                type: "password",
                required: true,
                hint: passwordHint,
              },
            ]
          : []),
        ...(data.account_invitation
          ? [emailField, phoneField].filter((field) =>
              methods.includes(field.name),
            )
          : []),
      ]}
      submit={(values) => submit({ ...values, action: "finalize" })}
      label={t("创建账号")}
    />
  );
  const approvalNotice = data.phone
    ? t("手机号已验证，等待管理员审批。审批结果将通过短信发送。")
    : t("邮箱已验证，等待管理员审批。审批结果将通过邮件发送。");
  const socialNotice = data.social && (
    <Alert severity="info">
      {t(
        "第三方登录验证有效期为 10 分钟。到期或换设备后，请通过原身份源重新登录。",
      )}
    </Alert>
  );
  const title = data.tenant_invitation
    ? t("组织邀请 · {{name}}", { name: data.tenant_name })
    : data.group_invitation
      ? t("用户组邀请")
      : data.app_name
        ? t("应用注册 · {{name}}", { name: data.app_name })
        : t("账户注册");
  let description: string | undefined;
  if (data.tenant_invitation) {
    if (!data.matching_account && !terminal && !blocked)
      description = t("请使用受邀账户登录后加入组织。");
  } else if (data.account_invitation) {
    if (
      methods.length > 0 &&
      data.status === "ready" &&
      canAct &&
      !data.signed_in &&
      !blocked
    )
      description = t(
        "联系方式为选填项。填写后会收到验证码，开户后可前往个人中心完成验证。",
      );
  } else if (data.social && !data.status && methods.includes("email")) {
    description = t("请填写邮箱，并打开验证邮件中的链接继续第三方账号注册。");
  } else if (data.app && !terminal && !blocked) {
    description = t("完成此应用的准入要求后获得访问资格。");
  } else if (!data.status && !blocked && data.mode !== "invite_only") {
    if (methods.length === 2) description = t("验证手机或邮箱并完成账户注册。");
    else if (methods.includes("email"))
      description = t("验证邮箱并完成账户注册。");
    else if (methods.includes("phone"))
      description = t("验证手机号并完成账户注册。");
  }
  if (data.group_invitation && !terminal && !blocked) {
    description = [t("创建账号后，你将自动加入受邀用户组。"), description]
      .filter(Boolean)
      .join(" ");
  }
  return (
    <AuthLayout wide>
      {!hasFlow && (
        <Button
          component={RouterLink}
          to="/sso/login"
          size="small"
          sx={{ mb: 1.5 }}
        >
          {t("返回登录")}
        </Button>
      )}
      {(failure || data.error) && (
        <Alert
          severity={
            data.error === "enrollment_completed_login_required"
              ? "info"
              : "error"
          }
          sx={{ mb: 3 }}
        >
          {failure || errorText(data.error || "")}
        </Alert>
      )}
      <Heading title={title} description={description} />
      <Panel title={t(data.tenant_invitation ? "邀请详情" : "注册进度")}>
        {terminal ? (
          <Stack spacing={2}>
            <Alert severity={completed ? "success" : "info"}>
              {admissionStatus(data.status)}
            </Alert>
            {data.reason && <Typography>{data.reason}</Typography>}
            {completed &&
              (data.matching_account ? (
                <Button disabled={busy} onClick={() => perform("continue")}>
                  {t("继续")}
                </Button>
              ) : data.signed_in ? (
                <Button disabled={busy} onClick={() => perform("switch")}>
                  {t("登录已有账户")}
                </Button>
              ) : (
                <Button component={RouterLink} to={loginHref}>
                  {t("登录后继续")}
                </Button>
              ))}
          </Stack>
        ) : blocked ? (
          <Stack spacing={2}>
            {!data.error && <Alert severity="info">{t("注册已关闭")}</Alert>}
          </Stack>
        ) : data.status && !canAct ? (
          <Stack spacing={2}>
            {contact && <Typography>{contact}</Typography>}
            <Alert severity="info">
              {data.manual_delivery
                ? t("请联系发出邀请的管理员，获取最新的邀请链接。")
                : data.status === "pending_verification"
                  ? t(
                      data.phone
                        ? "验证短信已排队，请打开短信中的链接继续。"
                        : "验证邮件已排队，请打开邮件中的链接继续。",
                    )
                  : data.status === "pending_approval"
                    ? approvalNotice
                    : admissionStatus(data.status)}
              {data.status === "ready" && !data.manual_delivery && (
                <Typography>{t("请打开最新的通知链接继续办理。")}</Typography>
              )}
            </Alert>
            {data.expires_at && (
              <Typography variant="body2">
                {t("到期时间")} {date(data.expires_at)}
              </Typography>
            )}
          </Stack>
        ) : data.tenant_invitation ||
          (data.existing_account &&
            (data.status === "ready" || data.status === "pending_approval")) ? (
          <Stack spacing={2}>
            {contact && <Typography>{contact}</Typography>}
            {data.tenant_role && (
              <Typography>
                {t("治理角色")} · {tenantRole(data.tenant_role)}
                {data.expires_at &&
                  ` · ${t("到期时间")} ${date(data.expires_at)}`}
              </Typography>
            )}
            {data.already_admitted && (
              <Alert severity="info">
                {t(
                  data.tenant_invitation
                    ? "你已在此组织"
                    : data.app
                      ? "你已拥有此应用的访问资格"
                      : "你已有账户",
                )}
              </Alert>
            )}
            {data.matching_account ? (
              <Button
                variant="contained"
                disabled={busy || formBusy}
                onClick={() => perform("finalize")}
              >
                {t(
                  data.tenant_invitation && !data.already_admitted
                    ? "加入组织"
                    : "确认并继续",
                )}
              </Button>
            ) : (
              <Button
                component={RouterLink}
                to={loginHref}
                disabled={busy}
                onClick={
                  data.signed_in
                    ? (event) => {
                        event.preventDefault();
                        perform("switch");
                      }
                    : undefined
                }
              >
                {t(data.signed_in ? "切换账号" : "登录已有账户")}
              </Button>
            )}
          </Stack>
        ) : data.status ? (
          <Stack spacing={3}>
            {contact && <Typography>{contact}</Typography>}
            {data.status === "pending_verification" && (
              <>
                <Alert severity="info">
                  {data.phone
                    ? t("请核对页面上显示的手机号后继续。")
                    : t("请确认页面上显示的邮箱后继续。")}
                </Alert>
                <Button
                  disabled={busy || formBusy}
                  onClick={() => perform("verify")}
                >
                  {t(data.phone ? "确认手机并继续" : "确认邮箱并继续")}
                </Button>
              </>
            )}
            {data.status === "pending_approval" && (
              <Alert severity="info">{approvalNotice}</Alert>
            )}
            {data.status === "ready" && data.signed_in && (
              <Button disabled={busy} onClick={() => perform("sign_out")}>
                {t("退出当前账户后继续注册")}
              </Button>
            )}
            {data.status === "ready" && !data.signed_in && (
              <>
                {!data.account_invitation && !data.group_invitation && (
                  <>
                    <Alert severity="info">
                      {t("已有账户？请先登录，再返回此页面继续。")}
                    </Alert>
                    <Button component={RouterLink} to={loginHref}>
                      {t("登录已有账户")}
                    </Button>
                  </>
                )}
                {data.social && socialProviders}
                {socialNotice}
                {registrationForm}
              </>
            )}
          </Stack>
        ) : data.mode === "invite_only" ? (
          <Alert severity="info">
            {t("仅限邀请注册，请联系管理员获取邀请。")}
          </Alert>
        ) : methods.length === 0 ? (
          <Alert severity="warning">
            {t(
              data.social
                ? "第三方注册需要验证邮箱。邮件渠道暂不可用，请联系管理员。"
                : "当前没有可用的邮箱或短信验证渠道，暂时无法自助注册。请联系管理员。",
            )}
          </Alert>
        ) : (
          <Stack spacing={2}>
            <Stack direction="row" spacing={1}>
              {methods.includes("phone") && (
                <Button
                  variant={channel === "phone" ? "contained" : "outlined"}
                  disabled={busy || formBusy}
                  onClick={() => setChannel("phone")}
                >
                  {t("手机号注册")}
                </Button>
              )}
              {methods.includes("email") && (
                <Button
                  variant={channel === "email" ? "contained" : "outlined"}
                  disabled={busy || formBusy}
                  onClick={() => setChannel("email")}
                >
                  {t("邮箱注册")}
                </Button>
              )}
            </Stack>
            <FieldsForm
              key={channel}
              disabled={busy}
              onBusyChange={onFormBusyChange}
              fields={[
                {
                  ...(channel === "phone" ? phoneField : emailField),
                  required: true,
                },
              ]}
              submit={(v) => submit({ ...v, app: data.app })}
              label={t(channel === "phone" ? "发送验证短信" : "发送验证邮件")}
            />
            {!data.social && socialProviders}
          </Stack>
        )}
        {data.status && !completed && (
          <Stack spacing={2} sx={{ mt: 2 }}>
            {!terminal &&
              (blocked || !canAct || data.status === "pending_approval") && (
                <Button component="a" href="/sso/register">
                  {t("刷新申请进度")}
                </Button>
              )}
            {!terminal && !blocked && data.can_resend && (
              <Button
                disabled={busy || formBusy}
                onClick={() => perform("resend")}
              >
                {t("重发办理链接")}
              </Button>
            )}
            <Button
              disabled={busy || formBusy}
              onClick={() => perform("reset")}
            >
              {t(data.tenant_invitation ? "退出本次邀请" : "退出本次注册流程")}
            </Button>
          </Stack>
        )}
      </Panel>
      {!data.status && data.app && (
        <Button
          disabled={busy || formBusy}
          onClick={() => perform("use_account")}
        >
          {t("使用已有账号继续")}
        </Button>
      )}
      {!data.status && (
        <Button disabled={busy || formBusy} onClick={() => perform("reset")}>
          {t("退出本次注册流程")}
        </Button>
      )}
    </AuthLayout>
  );
}
export function AccountInvitationButton({
  editor,
  app,
  domains,
}: {
  editor: Actions["editor"];
  app: AppSummary;
  domains: string[];
}) {
  return (
    <Button
      size="small"
      variant="outlined"
      color="inherit"
      onClick={() =>
        editor(
          () => t("邀请开户 · {{name}}", { name: app.name }),
          "/dashboard/invitations",
          invitationExceptionFields(domains, true),
          {},
          {
            app: app.id,
            delivery: "account_link",
          },
        )
      }
    >
      {t("邀请开户")}
    </Button>
  );
}

export function InvitationForm({
  domains,
  target,
  mutate,
  close,
}: {
  domains: string[];
  target: { app: string | null } | { group: string };
  mutate: Actions["mutate"];
  close?: () => void;
}) {
  return (
    <FieldsForm
      fields={invitationFields(domains)}
      submit={async (values) => {
        await mutate("/dashboard/invitations", {
          ...invitationValues(values, domains),
          ...target,
        });
        close?.();
      }}
      onCancel={close}
      label={t("创建邀请")}
    />
  );
}

export function EnrollmentAdmin({
  data,
  mutate,
  ask,
  editor,
}: { data: ViewDataMap["EnrollmentAdminView"] } & Actions) {
  const p = data.policy;
  const inherited = (values: Values) => Boolean(values.inherit);
  const notInherited = (values: Values) => !values.inherit;
  const selfService = (values: Values) =>
    !values.inherit && values.mode === "self_service";
  return (
    <>
      <Heading
        title={
          p.app_id
            ? t("应用注册与邀请（{{name}}）", { name: data.app_name })
            : t("平台注册与邀请")
        }
        back={p.app_id ? `/dashboard/apps/${p.app_id}` : undefined}
        backLabel={t("返回应用详情")}
        description={
          p.app_id
            ? t("此应用可继承平台策略或独立配置。")
            : t(
                "默认策略适用于平台和继承该策略的应用。紧急停止对所有应用生效。",
              )
        }
      />
      <Panel title={t("注册策略")}>
        <FieldsForm
          key={`${p.app_id}-${p.version}-${data.inherited}`}
          fields={[
            ...(p.app_id
              ? [
                  {
                    name: "inherit",
                    label: t("继承平台默认策略"),
                    type: "checkbox",
                    group: "策略来源",
                    hint: t(
                      "继承后使用平台默认的注册模式、域名限制与审批要求。",
                    ),
                  },
                  {
                    name: "inherit_notice",
                    label: t(
                      "当前应用继承平台默认策略。取消勾选后可单独配置。",
                    ),
                    type: "notice",
                    group: "策略来源",
                    visibleWhen: inherited,
                  },
                ]
              : []),
            {
              name: "mode",
              label: t("注册模式"),
              group: "准入规则",
              required: true,
              visibleWhen: notInherited,
              options: [
                ["closed", t("关闭")],
                ["invite_only", t("仅邀请")],
                ["self_service", t("自助注册")],
              ],
              hint: t(
                "自助注册允许访客申请开户，已有账号可申请应用访问；仅邀请或关闭时，已有账号由管理员授予访问。",
              ),
            },
            {
              name: "domains",
              label: t("允许的邮箱域名"),
              group: "准入规则",
              visibleWhen: (values) =>
                !values.inherit && values.mode !== "closed",
              hint: t(
                "逗号分隔，精确匹配域名。自助访问要求账号使用符合条件的已验证邮箱。签发不符合条件的邀请时须填写域名例外理由。",
              ),
            },
            {
              name: "approval_required",
              label: p.app_id ? t("自助访问需要审批") : t("自助开户需要审批"),
              group: "准入规则",
              type: "checkbox",
              visibleWhen: selfService,
              hint: p.app_id
                ? undefined
                : t("也适用于继承平台策略的应用访问申请。"),
            },
            ...(p.app_id && data.supports_personal_enrollment
              ? [
                  {
                    name: "first_login_auto_access",
                    label: t("首次登录自动开通"),
                    group: "准入规则",
                    type: "checkbox",
                    visibleWhen: (values: Values) =>
                      selfService(values) && !values.approval_required,
                    hint: t(
                      "首次在个人空间同意授权时开通，曾经退出、被禁止或资格到期的账号仍按原流程处理。",
                    ),
                  },
                ]
              : []),
            ...(!p.app_id
              ? [
                  {
                    name: "emergency_stop",
                    label: t("紧急停止所有注册及邀请接受"),
                    type: "checkbox",
                    group: "安全开关",
                    hint: t("开启后暂停注册、接受邀请及所有应用的自助访问。"),
                  },
                ]
              : []),
          ]}
          initial={{
            ...p,
            domains: p.domains.join(","),
            inherit: data.inherited,
          }}
          submit={(v) =>
            mutate("/dashboard/registration", {
              ...v,
              first_login_auto_access:
                !!p.app_id &&
                selfService(v) &&
                !v.approval_required &&
                !!v.first_login_auto_access,
              app: p.app_id,
              version: p.version,
            })
          }
        />
      </Panel>
      {data.can_invite && (
        <Panel
          title={t("创建邀请")}
          description={
            p.app_id
              ? t("受邀人开户后将获得「{{name}}」的访问资格。", {
                  name: data.app_name,
                })
              : t("此邀请仅用于创建平台账户。")
          }
        >
          <InvitationForm
            domains={p.domains}
            target={{ app: p.app_id }}
            mutate={mutate}
          />
        </Panel>
      )}
      <Progress data={data} actions={{ mutate, ask, editor }} />
    </>
  );
}
export function Sources({ access: a }: { access?: AccessSummary | null }) {
  if (!a) return <>—</>;
  const until = (value: string | null) => (value ? date(value) : t("永久有效"));
  return (
    <Stack sx={{ gap: 0.25 }}>
      {a.origin === "blocked" && (
        <Typography variant="body2">
          {a.groups.length ? t("解除禁止后恢复以下组授权") : t("已禁止")}
        </Typography>
      )}
      {a.direct && (
        <Typography variant="body2">
          {t("直接授权")} · {until(a.direct_until)}
        </Typography>
      )}
      {a.groups.map((g, i) => (
        <Typography key={i} variant="body2">
          {g.name ?? t("用户组")} · {until(g.until)}
        </Typography>
      ))}
      {a.organization && (
        <Typography variant="caption">{t("组织自动准入")}</Typography>
      )}
      {a.origin === "none" && (
        <Typography variant="caption">{t("无有效来源")}</Typography>
      )}
      {a.origin === "explicit" && (a.direct || a.groups.length > 0) && (
        <Typography variant="caption" color="text.secondary">
          {t("显式访问期限")} · {until(a.until)}
        </Typography>
      )}
    </Stack>
  );
}
export function Admission({
  data,
  mutate,
  ask,
  editor,
}: {
  data: Extract<ViewDataMap["AdmissionView"], { portal_version?: null }>;
} & Actions) {
  const { error: failure, busy, run } = useAction();
  const [search, setSearch] = useState("");
  const [tab, setTab] = useState("all");
  const [opened, setOpened] = useState<Record<string, number>>({});
  const matches = data.rows.filter((r) =>
    `${r.name} ${r.code} ${r.description || ""}`
      .toLocaleLowerCase()
      .includes(search.trim().toLocaleLowerCase()),
  );
  const active = matches.filter((r) => r.status === "active");
  const last = (r: (typeof active)[number]) =>
    opened[r.id] ?? (r.last_opened_at ? Date.parse(r.last_opened_at) : 0);
  const apps =
    tab === "favorites"
      ? active.filter((r) => r.favorite)
      : tab === "recent"
        ? active.filter(last).sort((a, b) => last(b) - last(a))
        : active;
  const openedApp = (id: string) => {
    setOpened((prev) => ({ ...prev, [id]: Date.now() }));
    void request(`/account/applications/${id}/preferences`, {
      csrf_token: data.csrf_token,
      action: "open",
    }).catch(() => {
      /* Keep navigation independent of history. */
    });
  };
  return (
    <>
      {failure && <Alert severity="error">{failure}</Alert>}
      <Heading
        title={t("我的应用")}
        description={t("打开已授权的应用，或申请新的访问权限。")}
        action={
          <Button
            component={RouterLink}
            to="/account/requests"
            variant="outlined"
          >
            {t("查看申请记录")}
          </Button>
        }
      />
      <TextField
        fullWidth
        label={t("搜索应用")}
        value={search}
        onChange={(e) => setSearch(e.target.value)}
        sx={{ mb: 3 }}
      />
      {data.rows.some((row) => row.status === "active") && (
        <Panel title={t("已开通的应用")}>
          <Stack direction="row" sx={{ gap: 1, mb: 2, flexWrap: "wrap" }}>
            {["all", "favorites", "recent"].map((v) => (
              <Button
                key={v}
                size="small"
                variant={tab === v ? "contained" : "outlined"}
                aria-pressed={tab === v}
                onClick={() => setTab(v)}
              >
                {t(
                  v === "all"
                    ? "全部"
                    : v === "favorites"
                      ? "我的收藏"
                      : "最近打开",
                )}
              </Button>
            ))}
          </Stack>
          <DataList
            label={t("我的应用")}
            rows={apps}
            rowKey={(app) => app.id}
            emptyText="暂无可用应用"
            columns={[
              {
                label: t("应用"),
                render: (app) => (
                  <Stack direction="row" sx={{ gap: 1, alignItems: "center" }}>
                    <IconButton
                      aria-label={t(app.favorite ? "取消收藏" : "收藏应用")}
                      disabled={busy}
                      onClick={() =>
                        run(() =>
                          mutate(
                            `/account/applications/${app.id}/preferences`,
                            {
                              action: app.favorite ? "unfavorite" : "favorite",
                            },
                          ),
                        )
                      }
                    >
                      {app.favorite ? (
                        <StarRounded color="warning" />
                      ) : (
                        <StarOutlineRounded />
                      )}
                    </IconButton>
                    <ListIdentity
                      name={app.name}
                      secondary={app.description}
                      avatar={{ src: app.logo_url, variant: "rounded" }}
                    />
                  </Stack>
                ),
              },
              {
                label: t("资格来源"),
                render: (app) => <Sources access={app.access} />,
              },
              {
                label: "MFA",
                render: (app) => (
                  <Status
                    value={app.require_mfa}
                    label={t(
                      app.require_mfa ? "此应用已开启 MFA" : "此应用未开启 MFA",
                    )}
                  />
                ),
              },
            ]}
            actions={(app) => (
              <>
                {!data.mfa_enabled && !app.require_mfa ? (
                  <Button
                    size="small"
                    component={RouterLink}
                    to="/account/security"
                  >
                    {t("设置验证器以开启 MFA")}
                  </Button>
                ) : (
                  <Button
                    size="small"
                    disabled={busy}
                    onClick={() =>
                      run(() =>
                        mutate(`/account/applications/${app.id}/mfa`, {
                          action: app.require_mfa
                            ? "disable_mfa"
                            : "enable_mfa",
                        }),
                      )
                    }
                  >
                    {app.require_mfa
                      ? t("关闭此应用的 MFA")
                      : t("开启此应用的 MFA")}
                  </Button>
                )}
                {app.homepage_url && /^https?:\/\//i.test(app.homepage_url) ? (
                  <Button
                    size="small"
                    component="a"
                    href={app.homepage_url}
                    onClick={() => openedApp(app.id)}
                    target="_blank"
                    rel="noopener noreferrer"
                    variant="contained"
                  >
                    {t("打开应用")}
                  </Button>
                ) : (
                  <Typography variant="caption" color="text.secondary">
                    {t("请联系管理员配置应用主页")}
                  </Typography>
                )}
              </>
            )}
          />
        </Panel>
      )}
      <Panel title={t("应用访问资格")}>
        <DataList
          label={t("应用访问资格")}
          rows={matches}
          rowKey={(row) => row.id}
          columns={[
            {
              label: t("应用"),
              render: (row) => (
                <ListIdentity
                  name={row.name}
                  secondary={row.code}
                  avatar={{ src: row.logo_url, variant: "rounded" }}
                />
              ),
            },
            {
              label: t("状态"),
              render: (row) => (
                <Status
                  value={row.status}
                  label={
                    row.status ? admissionStatus(row.status) : t("尚未加入")
                  }
                />
              ),
            },
            {
              label: t("申请"),
              render: (row) => {
                if (row.request_status === "pending") {
                  return (
                    <Status value="pending_approval" label={t("申请待审批")} />
                  );
                }
                if (
                  row.status !== "disabled" &&
                  row.request_status === "rejected"
                ) {
                  return (
                    <Stack sx={{ alignItems: "flex-start", gap: 0.5 }}>
                      <Status value="rejected" />
                      {row.request_reason && (
                        <Typography variant="caption" color="text.secondary">
                          {row.request_reason}
                        </Typography>
                      )}
                    </Stack>
                  );
                }
                return row.status !== "disabled" &&
                  row.request_status === "closed" ? (
                  <Label>{t("申请已关闭")}</Label>
                ) : (
                  "—"
                );
              },
            },
          ]}
          actions={(r) => {
            const explicit = r.status === "active" && !r.organization_admission;
            const pending = r.request_status === "pending";
            const canApply =
              !explicit &&
              r.status !== "disabled" &&
              !r.organization_only &&
              r.self_service_open !== false;
            const endpoint = `/account/applications/${r.id}`;
            return (
              <>
                {canApply && (!pending || r.opens_immediately) && (
                  <Button
                    size="small"
                    disabled={busy}
                    onClick={() =>
                      run(() => mutate(endpoint, { action: "join" }))
                    }
                  >
                    {r.organization_admission
                      ? t("申请个人空间访问")
                      : r.opens_immediately
                        ? t("开通访问")
                        : t("申请访问")}
                  </Button>
                )}
                {!pending &&
                  r.status !== "disabled" &&
                  !r.organization_only &&
                  r.self_service_open &&
                  (!r.access?.direct || r.access.direct_until) && (
                    <Button
                      size="small"
                      onClick={() =>
                        editor(
                          r.access?.direct ? t("申请续期") : t("申请临时访问"),
                          endpoint,
                          [
                            {
                              ...accessDeadline,
                              name: "requested_until",
                              required: true,
                              hint: r.access?.direct_until
                                ? t("续期必须晚于当前截止时间。")
                                : t("独立授权不会随退组失效。"),
                            },
                            { name: "request_note", label: "申请说明" },
                          ],
                          {},
                          { action: r.access?.direct ? "renew" : "direct" },
                        )
                      }
                    >
                      {r.access?.direct ? t("申请续期") : t("申请临时访问")}
                    </Button>
                  )}
                {pending && (
                  <Button
                    size="small"
                    disabled={busy}
                    onClick={() =>
                      run(() =>
                        mutate(endpoint, {
                          action: "withdraw",
                          request_id: r.request_id,
                        }),
                      )
                    }
                  >
                    {t("撤回申请")}
                  </Button>
                )}
                {!explicit &&
                  r.status !== "disabled" &&
                  r.admission_error &&
                  (!pending || r.opens_immediately) && (
                    <>
                      <Typography variant="caption" color="text.secondary">
                        {errorText(r.admission_error)}
                      </Typography>
                      <Button
                        size="small"
                        component={RouterLink}
                        to="/account/profile"
                      >
                        {t("个人资料")}
                      </Button>
                    </>
                  )}
                {r.status === "active" ? (
                  <Button
                    size="small"
                    color="error"
                    onClick={() =>
                      ask(
                        "退出应用",
                        endpoint,
                        { action: "leave" },
                        "退出后，此应用的访问资格将被撤销。如需重新访问，请联系管理员恢复资格。",
                      )
                    }
                  >
                    {t("退出应用")}
                  </Button>
                ) : r.status === "disabled" ? (
                  <Typography variant="caption" color="text.secondary">
                    {t("请联系管理员重新授权")}
                  </Typography>
                ) : r.organization_only ? (
                  <Typography variant="caption" color="text.secondary">
                    {t("此应用仅支持组织空间。")}
                  </Typography>
                ) : r.self_service_open === false &&
                  !pending &&
                  !r.admission_error ? (
                  <Typography variant="caption" color="text.secondary">
                    {t("此应用暂未开放自助申请。")}
                  </Typography>
                ) : null}
              </>
            );
          }}
        />
      </Panel>
    </>
  );
}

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
      <Heading title={t("我的申请与邀请")} />
      {direct && (
        <Button component={RouterLink} to="/account/requests">
          {t("查看全部申请")}
        </Button>
      )}
      {unavailable ? (
        <Alert severity="info" tabIndex={-1} ref={focusRecord}>
          {t(
            data.target_id === undefined
              ? "请刷新页面或升级服务后定位原记录。"
              : "原记录已失效或不可见。",
          )}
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
              />
            </Panel>
          )}
          {!direct && <Progress data={data.progress} actions={actions} />}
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
                }
              />
            </Panel>
          )}
        </div>
      )}
    </>
  );
}

function focusRecord(node: HTMLDivElement | null) {
  node?.focus();
  node?.scrollIntoView({ block: "center" });
}

function Progress({
  data,
  actions,
}: {
  data: ProgressList | ViewDataMap["EnrollmentAdminView"];
  actions: Actions;
}) {
  const [params] = useSearchParams();
  const { hash } = useLocation();
  const navigate = useNavigate();
  const { error: failure, busy, run } = useAction();
  const admin = "policy" in data;
  const title = t(admin ? "最近申请与邀请" : "开户申请与邀请");
  const allApps = params.has("all_apps")
    ? params.get("all_apps") === "true"
    : !admin || !data.policy.app_id;
  const showProgress = (next: URLSearchParams) =>
    navigate({ search: next.toString(), hash }, { flushSync: true });
  const update = (values: Record<string, unknown>) => {
    const next = new URLSearchParams(params);
    next.delete("page");
    Object.entries(values).forEach(([k, v]) =>
      typeof v === "boolean" || v ? next.set(k, String(v)) : next.delete(k),
    );
    showProgress(next);
    return Promise.resolve();
  };
  return (
    <Panel
      id={admin ? "pending-approvals" : undefined}
      title={title}
      description={
        admin &&
        [
          allApps ? t("平台、应用和用户组") : data.app_name || t("平台账户"),
          t("待审批 {{0}} 项", { "0": data.pending_count || 0 }),
        ].join(" · ")
      }
    >
      {failure && <Alert severity="error">{failure}</Alert>}
      <FieldsForm
        filters
        submitSize="small"
        key={params.toString()}
        fields={[
          {
            name: "q",
            label: admin
              ? t("搜索邮箱、手机号、应用或用户组")
              : t("搜索邮箱、手机号或应用"),
          },
          {
            name: "status",
            label: t("状态"),
            options: [
              ["", t("全部")],
              ...[
                "pending_verification",
                "pending_approval",
                "ready",
                "completed",
                "rejected",
                "revoked",
                "expired",
              ].map((s) => [s, admissionStatus(s)] as [string, string]),
            ],
          },
          ...(admin
            ? [{ name: "all_apps", label: t("查询全部范围"), type: "checkbox" }]
            : []),
        ]}
        initial={{
          q: params.get("q") || "",
          status: params.get("status") || "",
          all_apps: allApps,
        }}
        submit={update}
        label={t("查询")}
      />
      <Box sx={{ mt: 3 }}>
        <DataList
          label={title}
          rows={data.rows}
          rowKey={(row) => row.id}
          columns={[
            {
              label: t("联系方式"),
              render: (row) => (
                <ListIdentity name={row.email || t("无联系方式")} />
              ),
            },
            {
              label: t("范围"),
              render: (row) =>
                row.group_invitation
                  ? row.group_name
                    ? t("用户组 · {{name}}", { name: row.group_name })
                    : t("用户组")
                  : row.app_name || t("平台账户"),
            },
            {
              label: t("类型"),
              render: (row) => t(row.invitation ? "邀请" : "申请"),
            },
            {
              label: t("状态"),
              render: (row) => (
                <Stack sx={{ alignItems: "flex-start", gap: 0.5 }}>
                  <Status
                    value={row.status}
                    label={admissionStatus(row.status)}
                  />
                  {row.reason && (
                    <Typography variant="caption" color="text.secondary">
                      {row.reason}
                    </Typography>
                  )}
                </Stack>
              ),
            },
            { label: t("创建时间"), render: (row) => date(row.created_at) },
            { label: t("到期时间"), render: (row) => date(row.expires_at) },
          ]}
          actions={(r) => (
            <>
              {admin && r.status === "pending_approval" && (
                <>
                  <Button
                    size="small"
                    onClick={() =>
                      actions.ask(
                        "批准申请",
                        `/dashboard/enrollments/${r.id}`,
                        { action: "approve" },
                      )
                    }
                  >
                    {t("批准")}
                  </Button>
                  <Button
                    size="small"
                    color="warning"
                    onClick={() =>
                      actions.editor(
                        "拒绝原因",
                        `/dashboard/enrollments/${r.id}`,
                        [
                          {
                            name: "reason",
                            label: "拒绝原因",
                            multiline: true,
                          },
                        ],
                        {},
                        { action: "reject" },
                      )
                    }
                  >
                    {t("拒绝")}
                  </Button>
                </>
              )}
              {["pending_verification", "pending_approval", "ready"].includes(
                r.status,
              ) && (
                <>
                  {!admin && (
                    <Button
                      size="small"
                      disabled={busy}
                      onClick={() =>
                        run(() =>
                          actions.mutate(`/account/enrollments/${r.id}`, {
                            action: "continue",
                          }),
                        )
                      }
                    >
                      {t("继续办理")}
                    </Button>
                  )}
                  {admin && r.invitation && (
                    <Button
                      size="small"
                      onClick={() =>
                        actions.ask(
                          "获取激活链接",
                          `/dashboard/enrollments/${r.id}`,
                          { action: "issue_link" },
                          "将签发新链接，旧链接会立即失效。",
                        )
                      }
                    >
                      {t("获取激活链接")}
                    </Button>
                  )}
                  {r.email && (
                    <Button
                      size="small"
                      onClick={() =>
                        actions.ask(
                          "重发办理链接",
                          `${admin ? "/dashboard" : "/account"}/enrollments/${r.id}`,
                          { action: "resend" },
                          () =>
                            t(
                              "新链接将发送至 {{contact}}，旧链接会立即失效。",
                              { contact: r.email },
                            ),
                        )
                      }
                    >
                      {t("重发")}
                    </Button>
                  )}
                  <Button
                    size="small"
                    color="warning"
                    onClick={() =>
                      actions.ask(
                        admin ? "撤销流程" : "撤回申请",
                        `${admin ? "/dashboard" : "/account"}/enrollments/${r.id}`,
                        { action: admin ? "revoke" : "withdraw" },
                      )
                    }
                  >
                    {admin ? t("撤销") : t("撤回")}
                  </Button>
                </>
              )}
            </>
          )}
        />
      </Box>
      <PaginationFooter
        page={data.page || 1}
        totalPages={data.total_pages || 1}
        count={data.rows.length}
        hash={hash}
      />
    </Panel>
  );
}
export function AppMembers({
  data,
  mutate,
  ask,
  editor,
}: { data: ViewDataMap["AppMembersView"] } & Actions) {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const endpoint = `/dashboard/apps/${data.app_id}/members`;
  const canManage =
    !data.system && can(data.layout, "apps.members.manage", data.app_id);
  const disabled = data.app_status === "disabled";
  const requestsPage = data.requests_page || 1;
  function showRequestsPage(page: number) {
    const next = new URLSearchParams(params);
    next.set("requests_page", String(page));
    navigate({ search: next.toString(), hash: "#pending-approvals" });
  }
  return (
    <>
      <Heading
        title={t("应用成员")}
        description={data.app_name}
        back={`/dashboard/apps/${data.app_id}`}
        backLabel={t("返回应用详情")}
        action={
          <Button
            component={RouterLink}
            to={`/dashboard/access-diagnostics?app_id=${data.app_id}`}
          >
            {t("访问诊断")}
          </Button>
        }
      />
      {disabled && (
        <Alert severity="info" sx={{ mb: 2 }}>
          {t("应用已停用，重新启用后才能添加成员或恢复访问。")}
        </Alert>
      )}
      {canManage && !disabled && (
        <Panel id="pending-approvals" title={t("待审访问申请")}>
          <DataList
            label={t("待审访问申请")}
            rows={data.requests ?? []}
            rowKey={(request) => request.id}
            columns={[
              {
                label: t("申请人"),
                render: (request) => (
                  <ListIdentity
                    name={request.username}
                    secondary={request.request_note}
                    avatar={{}}
                  />
                ),
              },
              {
                label: t("状态"),
                render: (r) => (
                  <Stack>
                    <Status value="pending_approval" />
                    {r.current_until && (
                      <span>
                        {t("当前截止")} · {date(r.current_until)}
                      </span>
                    )}
                    {r.requested_until && (
                      <span>
                        {r.intent === "renew" ? t("续期至") : t("截止时间")} ·{" "}
                        {date(r.requested_until)}
                      </span>
                    )}
                  </Stack>
                ),
              },
            ]}
            actions={(request) => (
              <>
                <Button
                  size="small"
                  onClick={() =>
                    editor(
                      t("限期批准"),
                      endpoint,
                      [
                        {
                          ...accessDeadline,
                          required: true,
                          hint: request.requested_until
                            ? date(request.requested_until)
                            : undefined,
                        },
                      ],
                      {},
                      { action: "approve", request_id: request.id },
                    )
                  }
                >
                  {t("限期批准")}
                </Button>
                <Button
                  size="small"
                  onClick={() =>
                    ask(
                      "批准",
                      endpoint,
                      {
                        action: "approve",
                        request_id: request.id,
                      },
                      () =>
                        t("允许 {{user}} 访问「{{app}}」？", {
                          user: request.username,
                          app: data.app_name,
                        }),
                    )
                  }
                >
                  {t("批准")}
                </Button>
                <Button
                  size="small"
                  color="error"
                  onClick={() =>
                    editor(
                      () =>
                        t("拒绝 {{user}} 对「{{app}}」的访问申请", {
                          user: request.username,
                          app: data.app_name,
                        }),
                      endpoint,
                      [{ name: "reason", label: t("拒绝原因") }],
                      {},
                      { action: "reject", request_id: request.id },
                    )
                  }
                >
                  {t("拒绝")}
                </Button>
              </>
            )}
          />
          {(requestsPage > 1 || data.more_requests) && (
            <Stack
              direction="row"
              sx={{
                justifyContent: "space-between",
                alignItems: "center",
                pt: 1.5,
                borderTop: 1,
                borderColor: "divider",
              }}
            >
              <Typography variant="caption" color="text.secondary">
                {t("第 {{0}} 页", { "0": requestsPage })}
              </Typography>
              <Box>
                <Button
                  size="small"
                  disabled={requestsPage === 1}
                  onClick={() => showRequestsPage(requestsPage - 1)}
                >
                  {t("上一页")}
                </Button>
                <Button
                  size="small"
                  disabled={!data.more_requests}
                  onClick={() => showRequestsPage(requestsPage + 1)}
                >
                  {t("下一页")}
                </Button>
              </Box>
            </Stack>
          )}
        </Panel>
      )}
      {canManage && !disabled && (
        <Panel title={t("添加成员")}>
          <FieldsForm
            fields={[exactUsernameField, accessDeadline]}
            submit={(v) => mutate(endpoint, { ...v, action: "grant" })}
            label={t("授予访问资格")}
          />
        </Panel>
      )}
      <Panel title={t("应用成员")}>
        <Box sx={{ mb: 2 }}>
          <FieldsForm
            filters
            submitSize="small"
            key={`${params.get("q") || ""}:${params.get("status") || ""}`}
            fields={[
              { name: "q", label: t("用户名或昵称") },
              {
                name: "status",
                label: t("状态"),
                options: [
                  ["", t("全部")],
                  ["active", t("已启用")],
                  ["disabled", t("已停用")],
                  ["expiring", t("七天内到期")],
                  ["none", t("无有效来源")],
                  ["group", t("用户组")],
                ],
              },
            ]}
            initial={{
              q: params.get("q") || "",
              status: params.get("status") || "",
            }}
            submit={(v) => {
              const next = new URLSearchParams(params);
              next.delete("page");
              Object.entries(v).forEach(([key, value]) => {
                if (value) next.set(key, String(value));
                else next.delete(key);
              });
              setParams(next, { flushSync: true });
              return Promise.resolve();
            }}
            label={t("查询")}
          />
        </Box>
        <DataList
          label={t("应用成员")}
          rows={data.rows}
          rowKey={(row) => row.user_id}
          columns={[
            {
              label: t("成员"),
              render: (row) => (
                <ListIdentity
                  name={row.nickname || row.username}
                  secondary={
                    row.nickname !== row.username && row.nickname
                      ? row.username
                      : undefined
                  }
                  avatar={{}}
                />
              ),
            },
            {
              label: t("资格来源"),
              render: (r) => (
                <Stack sx={{ alignItems: "flex-start" }}>
                  <Sources access={r.access} />
                  <Button
                    size="small"
                    component={RouterLink}
                    to={`/dashboard/access-diagnostics?app_id=${data.app_id}&user_id=${r.user_id}`}
                  >
                    {t("访问诊断")}
                  </Button>
                </Stack>
              ),
            },
            {
              label: t("状态"),
              render: (row) => (
                <Status
                  value={row.status}
                  label={
                    row.access?.origin === "none"
                      ? t("无有效来源")
                      : admissionStatus(row.status)
                  }
                />
              ),
            },
          ]}
          actions={
            canManage
              ? (row) => {
                  const expired = row.access?.origin === "none";
                  const blocked = row.status === "disabled" && !expired;
                  if (disabled && blocked) return null;
                  return (
                    <>
                      {row.access?.direct && (
                        <>
                          <Button
                            size="small"
                            onClick={() =>
                              editor(
                                t("调整期限"),
                                endpoint,
                                [accessDeadline, changeReason],
                                {
                                  expires_at: row.access.direct_until
                                    ? dateTimeInput(row.access.direct_until)
                                    : "",
                                },
                                {
                                  action: "set_expiry",
                                  user_id: row.user_id,
                                  access_revision: row.access.revision,
                                },
                              )
                            }
                          >
                            {t("调整期限")}
                          </Button>
                          <Button
                            size="small"
                            onClick={() =>
                              editor(
                                t("移除直接授权"),
                                endpoint,
                                [
                                  {
                                    ...changeReason,
                                    hint: t("其他有效来源将继续生效。"),
                                  },
                                ],
                                {},
                                {
                                  action: "remove_direct",
                                  user_id: row.user_id,
                                  access_revision: row.access.revision,
                                },
                              )
                            }
                          >
                            {t("移除直接授权")}
                          </Button>
                        </>
                      )}
                      {blocked && row.access && (
                        <Button
                          size="small"
                          onClick={() =>
                            editor(
                              t("仅解除禁止"),
                              endpoint,
                              [
                                {
                                  ...changeReason,
                                  hint: t("仅恢复仍然有效的用户组资格。"),
                                },
                              ],
                              {},
                              {
                                action: "unblock",
                                user_id: row.user_id,
                                access_revision: row.access.revision,
                              },
                            )
                          }
                        >
                          {t("仅解除禁止")}
                        </Button>
                      )}
                      {expired && !disabled && (
                        <Button
                          size="small"
                          onClick={() =>
                            editor(
                              t("重新授予"),
                              endpoint,
                              [accessDeadline],
                              {},
                              {
                                action: "grant",
                                user_id: row.user_id,
                                access_revision: row.access.revision,
                              },
                            )
                          }
                        >
                          {t("重新授予")}
                        </Button>
                      )}
                      <Button
                        size="small"
                        color={blocked ? "primary" : "error"}
                        onClick={() =>
                          ask(
                            blocked ? t("授予访问资格") : t("撤销应用访问"),
                            endpoint,
                            {
                              action: blocked ? "restore" : "revoke",
                              user_id: row.user_id,
                              access_revision: row.access.revision,
                            },
                            () =>
                              `${t("用户名")} · ${row.username} · ${blocked ? t("恢复并授予永久直接资格。") : t("禁止所有来源访问此应用。")}`,
                          )
                        }
                      >
                        {blocked
                          ? t("恢复访问")
                          : expired
                            ? t("禁止访问")
                            : t("撤销")}
                      </Button>
                    </>
                  );
                }
              : undefined
          }
        />
        <PaginationFooter
          page={data.page}
          totalPages={data.total_pages}
          count={data.rows.length}
        />
      </Panel>
    </>
  );
}
