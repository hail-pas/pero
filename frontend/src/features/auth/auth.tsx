import FingerprintOutlined from "@mui/icons-material/FingerprintOutlined";
import MailOutlineRounded from "@mui/icons-material/MailOutlineRounded";
import PersonOutlineRounded from "@mui/icons-material/PersonOutlineRounded";
import SmartphoneRounded from "@mui/icons-material/SmartphoneRounded";
import { Alert, Box, Button, Divider, Stack, Typography } from "@mui/material";
import { useState } from "react";
import { Link as RouterLink, useLocation } from "react-router-dom";
import { errorText } from "@/api/client";
import type { ViewEnvelope, AuthView, Values } from "@/api/contracts";
import { AuthLayout } from "@/components/auth-layout";
import { phoneField, newPasswordFields } from "@/components/forms/fields";
import { FieldsForm, type Field } from "@/components/forms/fields-form";
import { ProviderIcon } from "@/components/provider-icon";
import { Segment } from "@/components/segment";
import { t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { useAction } from "@/shared/use-action";
import { AuthorizationScopes } from "./authorization-scopes";
import { DeviceAuthorization } from "./device-authorization";
import { passkeysSupported, usePasskey } from "./use-passkey";

const loginMethods = {
  username: ["用户名", PersonOutlineRounded],
  email: ["邮箱", MailOutlineRounded],
  phone: ["手机号", SmartphoneRounded],
} as const;

type IdentifierType = keyof typeof loginMethods;

export function Auth({
  page,
  mutate,
}: {
  page: ViewEnvelope<AuthView>;
  mutate: Actions["mutate"];
}) {
  useLocale();
  const { view, data } = page;
  const location = useLocation();
  const [method, setMethod] = useState<IdentifierType>("username");
  const [showFeedback, setShowFeedback] = useState(true);
  const {
    busy: actionBusy,
    error: actionFailure,
    run,
    clearError,
  } = useAction();
  const [formBusy, setFormBusy] = useState(false);
  const runAction = (
    values: Parameters<typeof mutate>[1],
    endpoint = location.pathname,
  ) => run(() => mutate(endpoint, values));
  const login = view === "LoginView" || view === "AccountLoginView",
    forgot = view === "ForgotPasswordView",
    reset = view === "ResetPasswordView";
  const identifierType = forgot && method === "username" ? "email" : method;
  const resetUnavailable =
    reset &&
    ["missing_token", "invalid_token", "token_already_used"].includes(
      data.error,
    );
  const done = view === "EndSessionView",
    error = ["ErrorView", "ForbiddenView"].includes(view);
  let title =
    view === "AppAccessDeniedView"
      ? t(data.expired ? "授权请求已失效" : "应用访问")
      : view === "SelectAccountView"
        ? t("选择账号")
        : login
          ? t("欢迎回来")
          : forgot
            ? t("找回密码")
            : reset
              ? t("设置新密码")
              : view === "ConsentView"
                ? t("授权应用访问")
                : view === "SocialLinkView"
                  ? t("关联已有账户")
                  : view === "ConfirmLogoutView"
                    ? t("确认退出登录")
                    : done
                      ? t("你已安全退出")
                      : t("暂时无法访问");
  let content: React.ReactNode;
  if (view === "DeviceView") {
    title = t("设备登录");
    content = <DeviceAuthorization data={data} mutate={mutate} />;
  } else if (view === "AppAccessDeniedView") {
    const recover = (action: string, request_id?: string) =>
      runAction(
        { action, token: data.token, request_id },
        "/oauth2/authorize/access",
      );
    const pending = data.application?.status === "pending" && !data.granted;
    content = (
      <Stack spacing={2}>
        <Alert
          severity={data.granted ? "success" : pending ? "info" : "warning"}
        >
          {data.expired
            ? t(
                "本次授权已过期、已结束或登录账号已变化。请返回原应用重新发起登录。",
              )
            : data.granted
              ? t("应用访问已开通")
              : data.tenant_unavailable
                ? t("当前账号无法访问本次授权指定的工作空间。")
                : pending
                  ? t("申请待审批")
                  : t("账号 {{0}} 尚无 {{1}} 的访问资格。", {
                      "0": data.username,
                      "1": data.app_name,
                    })}
        </Alert>
        {!data.expired && (
          <>
            {data.application?.status === "rejected" && !data.granted && (
              <Alert severity="warning">
                {t("已拒绝")}
                {data.application.reason && ` · ${data.application.reason}`}
              </Alert>
            )}
            {data.application?.status === "closed" && !data.granted && (
              <Typography color="text.secondary">{t("申请已关闭")}</Typography>
            )}
            {data.admission_error && (!pending || data.opens_immediately) && (
              <Stack spacing={1} sx={{ alignItems: "flex-start" }}>
                <Alert severity="warning">
                  {errorText(data.admission_error)}
                </Alert>
                <Button component={RouterLink} to="/account/profile">
                  {t("个人资料")}
                </Button>
              </Stack>
            )}
            {!data.granted &&
              !pending &&
              !data.tenant_unavailable &&
              !data.can_request &&
              !data.admission_error && (
                <Typography color="text.secondary">
                  {t("请联系管理员开通此应用权限，完成后回到本页重试。")}
                </Typography>
              )}
            {data.app_id && !data.diagnostic && (
              <Button
                component={RouterLink}
                target="_blank"
                rel="noopener noreferrer"
                to={`/account/applications?app=${data.app_id}`}
              >
                {t("查看我的准入条件")}
              </Button>
            )}
            {data.can_request &&
              !data.granted &&
              (!pending || data.opens_immediately) && (
                <Button
                  variant="contained"
                  disabled={actionBusy}
                  onClick={() => recover("join")}
                >
                  {data.opens_immediately ? t("开通访问") : t("申请访问")}
                </Button>
              )}
            {pending && (
              <Button
                disabled={actionBusy}
                onClick={() => recover("withdraw", data.application?.id)}
              >
                {t("撤回申请")}
              </Button>
            )}
            <Button
              variant="contained"
              disabled={actionBusy}
              onClick={() => recover("retry")}
            >
              {t("已获得权限，重新尝试")}
            </Button>
            {!data.diagnostic && (
              <Button
                variant="outlined"
                disabled={actionBusy}
                onClick={() => recover("other")}
              >
                {t("登录其他账号")}
              </Button>
            )}
            <Button
              color="inherit"
              disabled={actionBusy}
              onClick={() => recover("cancel")}
            >
              {t("取消并返回个人中心")}
            </Button>
          </>
        )}
        {data.expired && (
          <Button
            component={RouterLink}
            to="/account/applications"
            variant="contained"
          >
            {t("返回个人中心")}
          </Button>
        )}
        {data.expired && data.login_url && (
          <Button component="a" href={data.login_url} variant="outlined">
            {t("返回应用登录")}
          </Button>
        )}
      </Stack>
    );
  } else if (view === "SelectAccountView") {
    content = (
      <Stack spacing={2}>
        <Typography>{t("请选择继续使用当前账号，或登录其他账号。")}</Typography>
        {data.username && (
          <Button
            variant="contained"
            disabled={actionBusy || formBusy}
            onClick={() =>
              runAction({
                action: "current",
                token: data.token,
                redirect: data.redirect,
              })
            }
          >
            {t("继续使用 {{0}}", { "0": data.username })}
          </Button>
        )}
        <Button
          variant="outlined"
          disabled={actionBusy || formBusy}
          onClick={() =>
            runAction({
              action: "other",
              token: data.token,
              redirect: data.redirect,
            })
          }
        >
          {t("登录其他账号")}
        </Button>
      </Stack>
    );
  } else if (login || forgot || reset) {
    const loginRedirect = "redirect" in data ? data.redirect : "";
    const authorizationRequestId =
      view === "LoginView" ? data.auth_request_id : null;
    const registrationLogin = loginRedirect === "/sso/register";
    const registrationFlow = "flow" in data ? data.flow : null;
    const socialParams = new URLSearchParams();
    if (loginRedirect) socialParams.set("redirect", loginRedirect);
    if (authorizationRequestId) {
      socialParams.set("auth_request_id", authorizationRequestId);
    }
    if (view === "AccountLoginView" && data.mfa_recovery) {
      socialParams.set("mfa_recovery", "1");
    }
    if (registrationLogin && registrationFlow) {
      socialParams.set("existing", "true");
      socialParams.set("flow", registrationFlow);
    }
    const socialQuery = socialParams.size ? `?${socialParams}` : "";
    const providers = login ? data.providers : [];
    const registrationRecovery = "registration" in data && data.registration;
    const registrationUrl =
      view === "AccountLoginView" && data.mfa_recovery
        ? null
        : "registration_url" in data
          ? data.registration_url
          : "/sso/register?entry=platform";
    const identifierLabel = t(loginMethods[identifierType][0]);
    const identifierField: Field =
      identifierType === "phone"
        ? {
            ...phoneField,
            phoneMode: "international",
            required: true,
            autoComplete: login ? "username" : "tel",
          }
        : {
            name: "identifier",
            label: identifierLabel,
            type: identifierType === "email" ? "email" : "text",
            autoComplete: forgot ? "email" : "username",
            placeholder: t("输入{{0}}", { "0": identifierLabel }),
            required: true,
          };
    const fields: Field[] = login
      ? [
          identifierField,
          {
            name: "password",
            label: t("密码"),
            placeholder: t("输入密码"),
            labelAction: (
              <RouterLink to="/sso/forgot-password">
                {t("忘记密码？")}
              </RouterLink>
            ),
            type: "password",
            required: true,
            autoComplete: "current-password",
          },
        ]
      : forgot
        ? [identifierField]
        : newPasswordFields(t("重置密码会移除该账户的所有通行密钥。"));
    content = (
      <>
        {forgot && (
          <Alert severity="info" sx={{ mb: 3 }}>
            {t(
              "已验证邮箱或手机号可用于设置或重置本地密码，此操作不会关闭双重验证。",
            )}
          </Alert>
        )}
        {showFeedback && "success" in data && data.success && (
          <Alert severity="success" sx={{ mb: 3 }}>
            {forgot
              ? t("如果账户可恢复，你将收到重置密码的通知。")
              : t("密码已更新，请返回登录。")}
          </Alert>
        )}
        {(login || forgot) && (
          <Segment
            underline
            label={t(forgot ? "恢复方式" : "登录方式")}
            value={identifierType}
            onChange={(next) => {
              if (next === identifierType) return;
              setMethod(next);
              setShowFeedback(false);
            }}
            disabled={actionBusy || formBusy}
            options={Object.entries(loginMethods)
              .filter(([value]) => !forgot || value !== "username")
              .map(([value, [label, Icon]]) => ({
                value: value as IdentifierType,
                label: (
                  <>
                    <Icon />
                    {t(label)}
                  </>
                ),
              }))}
          />
        )}
        {resetUnavailable && (
          <Stack spacing={2}>
            <Alert severity="error">{errorText(data.error)}</Alert>
            <Button
              component={RouterLink}
              to="/sso/forgot-password"
              variant="contained"
              color="inherit"
            >
              {t("重新申请重置链接")}
            </Button>
          </Stack>
        )}
        {!resetUnavailable && !(reset && "success" in data && data.success) && (
          <FieldsForm
            fullWidthSubmit
            key={view}
            serverError={showFeedback ? data.error : ""}
            errorScope={login || forgot ? identifierType : undefined}
            onBusyChange={(busy) => {
              setFormBusy(busy);
              if (busy) clearError();
            }}
            fields={fields}
            submit={async ({ phone, ...values }) => {
              setShowFeedback(true);
              await mutate(
                reset ? location.pathname : location.pathname + location.search,
                {
                  ...values,
                  ...((login || forgot) && identifierType === "phone"
                    ? { identifier: phone }
                    : {}),
                  identifier_type: identifierType,
                  redirect: loginRedirect,
                  flow: registrationFlow,
                  auth_request_id: authorizationRequestId,
                },
              );
            }}
            label={
              login ? t("登录") : forgot ? t("发送恢复通知") : t("保存新密码")
            }
          />
        )}
        {login && data.passkey_enabled && (
          <PasskeyLogin
            disabled={actionBusy || formBusy}
            mutate={mutate}
            values={{
              csrf_token: data.csrf_token,
              redirect: loginRedirect,
              auth_request_id: authorizationRequestId,
              flow: registrationFlow,
              mfa_recovery: view === "AccountLoginView" && data.mfa_recovery,
            }}
          />
        )}
        <Stack
          direction="row"
          sx={{ justifyContent: "center", alignItems: "center", mt: 1 }}
        >
          {login && registrationUrl && !registrationLogin && (
            <Typography variant="body2" color="text.secondary">
              {t("还没有账户？")}
            </Typography>
          )}
          {(registrationRecovery ||
            registrationLogin ||
            !login ||
            registrationUrl) && (
            <Button
              component={RouterLink}
              to={
                registrationRecovery || registrationLogin
                  ? "/sso/register"
                  : (login && registrationUrl) || "/sso/login"
              }
              size="small"
            >
              {registrationRecovery || registrationLogin
                ? t("返回本次注册流程")
                : login
                  ? t("创建账户")
                  : t("返回登录")}
            </Button>
          )}
        </Stack>
        {providers.length > 0 && (
          <>
            <Divider sx={{ my: 3 }}>{t("其他登录方式")}</Divider>
            <Stack
              direction="row"
              sx={{ justifyContent: "center", flexWrap: "wrap", gap: 1 }}
            >
              {providers.map((p) => (
                <Button
                  key={p.key}
                  component="a"
                  disabled={formBusy}
                  href={`/sso/social/${encodeURIComponent(p.key)}/login${socialQuery}`}
                  variant="outlined"
                  color="inherit"
                  sx={{
                    flex: "1 1 120px",
                    minWidth: 44,
                    minHeight: 44,
                    maxWidth: "100%",
                    px: 1,
                    gap: 1,
                    "&.Mui-focusVisible": {
                      outline: "2px solid",
                      outlineColor: "primary.main",
                      outlineOffset: 2,
                    },
                    "&.Mui-disabled img": { opacity: 0.4 },
                  }}
                >
                  <ProviderIcon icon={p.icon} />
                  <Box component="span" sx={{ overflowWrap: "anywhere" }}>
                    {p.name}
                  </Box>
                </Button>
              ))}
            </Stack>
          </>
        )}
      </>
    );
  } else if (view === "ConsentView") {
    content = (
      <>
        {data.first_login && (
          <Alert severity="info" sx={{ mb: 2 }}>
            {t("同意后将为当前账号开通「{{0}}」，本次使用个人空间登录。", {
              "0": data.app_name,
            })}
          </Alert>
        )}
        {data.diagnostic && (
          <Alert severity="info" sx={{ mb: 2 }}>
            {t("这是接入诊断，不会修改业务授权或退出其他设备。")}
          </Alert>
        )}
        {!data.diagnostic && data.session_takeover && (
          <Typography color="warning.main" sx={{ mb: 2 }}>
            {t(
              "需要确认应用登录。继续后可能退出此应用的其他设备，不影响其他应用。",
            )}
          </Typography>
        )}
        <Typography color="text.secondary" sx={{ mb: 3 }}>
          <strong>{data.client_name}</strong> {t("请求以下权限。你当前以")}{" "}
          {data.user_name} {t("登录。")}
        </Typography>
        <Box sx={{ mb: 3 }}>
          <AuthorizationScopes scopes={data.scopes} />
        </Box>
        <FieldsForm
          fullWidthSubmit
          fields={[]}
          label={
            data.diagnostic
              ? t("允许本次诊断")
              : data.session_takeover
                ? t("确认并继续登录")
                : data.first_login
                  ? t("开通并同意")
                  : t("允许访问")
          }
          disabled={actionBusy}
          onBusyChange={(busy) => {
            setFormBusy(busy);
            if (busy) clearError();
          }}
          submit={() =>
            mutate("/sso/consent", {
              action: data.session_takeover ? "allow_takeover" : "allow",
              request_token: data.request_token,
            })
          }
          footer={
            <Button
              color="inherit"
              disabled={actionBusy || formBusy}
              onClick={() =>
                runAction(
                  {
                    action: "deny",
                    request_token: data.request_token,
                  },
                  "/sso/consent",
                )
              }
            >
              {t("拒绝授权")}
            </Button>
          }
        />
      </>
    );
  } else if (view === "SocialLinkView")
    content = (
      <>
        <Alert severity="info" sx={{ mb: 3 }}>
          {data.provider_name} {t("登录信息与已有账户")}
          {data.account_email} {t("一致。")}
          {data.has_password &&
            !data.can_confirm &&
            t("输入该账户密码以关联。")}
        </Alert>
        {data.can_confirm || data.has_password ? (
          <FieldsForm
            fullWidthSubmit
            serverError={data.error}
            fields={
              data.can_confirm
                ? []
                : [
                    {
                      name: "password",
                      label: t("已有账户密码"),
                      autoComplete: "current-password",
                      type: "password",
                      required: true,
                    },
                  ]
            }
            label={t("确认关联")}
            submit={({ password }) =>
              mutate("/sso/social/link", {
                nonce: data.nonce,
                password: data.can_confirm ? undefined : password,
              })
            }
          />
        ) : (
          <>
            <Alert severity="info" sx={{ mb: 3 }}>
              {t(
                "此账户尚未设置密码。请使用原登录方式进入账户，设置本地密码后，重新发起本次第三方登录以完成关联。",
              )}
            </Alert>
            <Button
              component={RouterLink}
              to="/account/login?redirect=%2Faccount%2Fchange-password"
              fullWidth
              variant="contained"
              color="inherit"
            >
              {t("登录原账户并设置密码")}
            </Button>
          </>
        )}
      </>
    );
  else if (view === "ConfirmLogoutView")
    content = (
      <>
        <Typography color="text.secondary" sx={{ mb: 3 }}>
          {t("确认退出当前账户？退出后，你需要重新登录才能继续访问。")}
        </Typography>
        <FieldsForm
          fullWidthSubmit
          fields={[]}
          label={t("确认退出")}
          submit={() =>
            mutate("/oauth2/session/end", {
              confirm: "yes",
              session_id: data.session_id,
              id_token_hint: data.id_token_hint,
              post_logout_redirect_uri: data.post_logout_redirect_uri,
              state: data.state,
            })
          }
        />
        <Button
          component={RouterLink}
          to="/account/profile"
          fullWidth
          sx={{ mt: 2 }}
        >
          {t("取消并返回个人中心")}
        </Button>
      </>
    );
  else
    content = (
      <>
        <Alert severity={done ? "success" : "warning"} sx={{ mb: 3 }}>
          {done
            ? t("当前登录会话已退出。")
            : view === "ForbiddenView"
              ? t("你的账户没有此工作空间的管理权限。")
              : errorText(
                  view === "ErrorView" ? data.code || "404" : "404",
                  true,
                )}
        </Alert>
        <Button
          component={RouterLink}
          to="/"
          fullWidth
          variant="contained"
          color="inherit"
        >
          {t("返回首页")}
        </Button>
      </>
    );
  return (
    <AuthLayout>
      <Typography component="h1" variant="h3">
        {title}
      </Typography>
      {(login || error) && (
        <Typography className="auth-description" color="text.secondary">
          {login ? t("登录你的 Pero 账户") : t("检查访问地址或联系管理员。")}
        </Typography>
      )}
      {actionFailure && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {actionFailure}
        </Alert>
      )}
      {content}
    </AuthLayout>
  );
}

function PasskeyLogin({
  values,
  mutate,
  disabled,
}: {
  values: Values;
  mutate: Actions["mutate"];
  disabled: boolean;
}) {
  const { busy, error, start } = usePasskey(mutate);
  if (!passkeysSupported) return null;
  return (
    <Stack sx={{ mt: 1.5, gap: 1 }}>
      <Button
        variant="outlined"
        startIcon={<FingerprintOutlined />}
        sx={{ minHeight: 44 }}
        disabled={busy || disabled}
        onClick={() => start(values)}
      >
        {t("使用通行密钥登录")}
      </Button>
      {error && <Alert severity="error">{error}</Alert>}
    </Stack>
  );
}
