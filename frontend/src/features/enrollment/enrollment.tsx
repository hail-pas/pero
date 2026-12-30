import { Alert, Button, Stack, Typography } from "@mui/material";
import { useState } from "react";
import { Link as RouterLink } from "react-router-dom";
import { errorText } from "@/api/client";
import type { Values, ViewDataMap } from "@/api/contracts";
import { AuthLayout } from "@/components/auth-layout";
import { phoneField, usernameField } from "@/components/forms/fields";
import { FieldsForm, type Field } from "@/components/forms/fields-form";
import { Heading, Panel } from "@/components/page";
import { tenantRole } from "@/features/organizations/labels";
import { t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { date } from "@/shared/format";
import { useAction } from "@/shared/use-action";
import { admissionStatus } from "./status";

const emailField: Field = {
  name: "email",
  label: "邮箱",
  type: "email",
  autoComplete: "email",
};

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
  const canAct = data.can_act;
  const contact = data.phone || data.email;
  const loginQuery = `redirect=%2Fsso%2Fregister&flow=${encodeURIComponent(data.flow)}`;
  const loginHref = `/sso/register/login?${loginQuery}`;
  const methods = data.allowed_methods.filter(
    (method) => !data.social || method === "email",
  );
  const channel = methods.includes(preferredChannel)
    ? preferredChannel
    : methods.includes("phone")
      ? "phone"
      : "email";
  const socialProviders = data.providers.map((p) => (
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
  const passwordRequirements = [
    policy.require_uppercase && t("大写字母"),
    policy.require_lowercase && t("小写字母"),
    policy.require_digit && t("数字"),
    policy.require_special && t("特殊字符"),
  ].filter((requirement) => typeof requirement === "string");
  const passwordHint = [
    t("密码长度为 {{min}}–{{max}} 个字符。", {
      min: policy.min_length,
      max: policy.max_length,
    }),
    passwordRequirements.length > 0 &&
      t("密码需包含{{requirements}}。", {
        requirements: new Intl.ListFormat(locale).format(passwordRequirements),
      }),
  ]
    .filter(Boolean)
    .join(" ");
  function onFormBusyChange(submitting: boolean) {
    setFormBusy(submitting);
    if (submitting) clearError();
  }
  const joining = !!data.tenant_role && !data.tenant_invitation;
  const finish = joining ? "join_organization" : "finalize";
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
      submit={(values) => submit({ ...values, action: finish })}
      label={t(joining ? "创建账号并加入组织" : "创建账号")}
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
  const title =
    data.tenant_invitation || joining
      ? data.tenant_name
        ? t("组织邀请 · {{name}}", { name: data.tenant_name })
        : t("组织邀请")
      : data.group_invitation
        ? t("用户组邀请")
        : data.app_name
          ? t("应用注册 · {{name}}", { name: data.app_name })
          : t("账户注册");
  let description: string | undefined;
  if (joining && data.tenant_role && !terminal) {
    description = t(
      "确认后将以{{role}}身份加入此组织。已有账户需本人登录，新账户须通过平台准入。",
      { role: tenantRole(data.tenant_role) },
    );
  } else if (data.tenant_invitation) {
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
                onClick={() => perform(finish)}
              >
                {t(
                  joining || (data.tenant_invitation && !data.already_admitted)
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
