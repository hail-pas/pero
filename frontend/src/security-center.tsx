import { Passkeys, PasskeyReauth } from "./passkeys";
import { ProviderIcon } from "./components/provider-icon";
import { useAction } from "./use-action";
import { AuthLayout } from "./components/auth-layout";
import { AccountClosure, SecurityOverview } from "./security-overview";
import HistoryOutlined from "@mui/icons-material/HistoryOutlined";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { AdminPermissions } from "./admin-permissions";
import {
  Alert,
  Box,
  Button,
  Card,
  Divider,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import {
  useLocation,
  useSearchParams,
  Link as RouterLink,
} from "react-router-dom";
import { FieldsForm } from "./forms";
import {
  Copyable,
  Heading,
  PaginationFooter,
  Panel,
  type Actions,
} from "./shared";
import { DataList, ListIdentity } from "./components/data-list";
import { Label } from "./components/label";
import { UserPicker, type UserLookup } from "./components/user-picker";
import type { ViewDataMap, UserOption } from "./contracts";
import { t, useLocale } from "./i18n";
import { errorText, fetchApi, readJson, RequestError } from "./api";

export function isStandaloneSecurity(
  pathname: string,
  { pending, recovery, required, enabled }: ViewDataMap["SecurityView"],
) {
  return (
    pending || recovery || (required && !enabled) || pathname === "/sso/mfa"
  );
}

export function SecurityCenter({
  data: d,
  mutate,
  ask,
  editor,
}: { data: ViewDataMap["SecurityView"] } & Actions) {
  useLocale();
  const { pathname, search } = useLocation();
  const [formBusy, setBusy] = useState(false);
  const oidc = useAction();
  const busy = formBusy || oidc.busy;
  const errorRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (d.error) errorRef.current?.focus();
  }, [d.error]);
  const reauth = pathname === "/account/reauth";
  const standalone = isStandaloneSecurity(pathname, d);
  const mfaVerification = d.mfa_verification;
  const mfaOnly = mfaVerification?.mfa_only;
  const reauthMfaRequired = d.reauth_mfa_required;
  const reauthCodeFields = reauthMfaRequired
    ? [
        {
          name: "code",
          label: t("验证器验证码"),
          autoComplete: "one-time-code",
          required: true,
        },
      ]
    : [];
  const challengeExpired = d.error === "mfa_challenge_expired";
  const primaryReauth = reauth && !mfaOnly && !challengeExpired;
  const reauthUrl = `/account/reauth?${new URLSearchParams({ redirect: pathname + search })}`;
  const loginUrl = (redirect: string, recover = false) =>
    `/account/login?${new URLSearchParams({
      force: "1",
      ...(recover ? { mfa_recovery: "1" } : {}),
      redirect,
    })}`;
  const recoveryLoginUrl = loginUrl(
    `/sso/mfa?${new URLSearchParams({ redirect: d.redirect })}`,
    true,
  );
  const submit = (
    action: string,
    values: Record<string, string | boolean | number | null | undefined> = {},
  ) =>
    mutate(pathname, {
      ...values,
      action,
      redirect: d.redirect,
      mfa_challenge:
        action === "verify" || action === "reauth"
          ? mfaVerification?.token
          : undefined,
    });
  const verifyOidc = (key: string) =>
    oidc.run(() =>
      mutate(`/account/reauth/${encodeURIComponent(key)}`, {
        redirect: d.redirect,
      }),
    );
  const overview =
    !standalone &&
    !reauth &&
    !mfaVerification &&
    !d.codes.length &&
    !challengeExpired;
  const [managing, setManaging] = useState(false);
  const showOverview = overview && !d.secret;
  const showSetup = !showOverview || managing;
  const formSection = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (managing) formSection.current?.focus();
  }, [managing]);
  const form = (
    <div
      id="authenticator-form"
      ref={formSection}
      tabIndex={-1}
      className="security-form"
      hidden={!showSetup}
    >
      {d.required && !d.enabled && (
        <Alert severity="warning" sx={{ mb: 3 }}>
          {t("管理员必须启用双重验证后才能继续。")}
        </Alert>
      )}
      {d.recovery && (
        <Alert severity="warning" sx={{ mb: 3 }}>
          {t("恢复码已使用，请重新绑定验证器以恢复账户访问。")}
        </Alert>
      )}
      {challengeExpired ? (
        <Button
          component={RouterLink}
          to={pathname + search}
          replace
          variant="contained"
        >
          {t("重新发起验证")}
        </Button>
      ) : !!d.codes.length ? (
        <Panel title={t("保存恢复码")}>
          <Alert severity="warning">
            {t("恢复码仅显示一次，请离线保存。每个恢复码只能使用一次。")}
          </Alert>
          <Copyable value={d.codes.join("\n")} block />
          <Button component={RouterLink} to={d.redirect}>
            {t("已保存，继续")}
          </Button>
        </Panel>
      ) : primaryReauth ? (
        <Card component="section" sx={{ p: { xs: 2, sm: 3 }, mb: 2 }}>
          {d.passkey_reauth === null && (
            <Alert severity="warning" sx={{ mb: 2 }}>
              {t("通行密钥暂不可用，请重试或使用其他验证方式。")}
            </Alert>
          )}
          {d.passkey_reauth && (
            <PasskeyReauth
              key={d.redirect}
              data={d}
              mutate={mutate}
              disabled={busy}
              onBusyChange={setBusy}
            />
          )}
          {d.oidc_reauth_ready ? (
            <FieldsForm
              disabled={busy}
              onBusyChange={setBusy}
              fields={reauthCodeFields}
              fullWidthSubmit
              submit={(v) => submit("reauth", v)}
              label={t("验证并继续")}
            />
          ) : !d.has_password && !d.providers.length ? (
            <Stack spacing={2}>
              <Alert severity={d.passkey_reauth ? "info" : "warning"}>
                {t(
                  d.passkey_reauth
                    ? "无法使用通行密钥时，可通过已验证联系方式设置本地密码。未配置恢复方式时，请联系管理员。"
                    : "请通过已验证联系方式设置本地密码，再登录完成身份验证。未配置恢复方式时，请联系管理员。",
                )}
              </Alert>
              <Button component={RouterLink} to="/sso/forgot-password">
                {t("设置或找回密码")}
              </Button>
            </Stack>
          ) : (
            <Stack spacing={2.5}>
              {d.has_password && (
                <Stack
                  component="section"
                  spacing={2}
                  aria-labelledby="password-title"
                >
                  <Typography component="h2" variant="h6" id="password-title">
                    {t("密码验证")}
                  </Typography>
                  <FieldsForm
                    disabled={busy}
                    onBusyChange={setBusy}
                    fields={[
                      {
                        name: "password",
                        label: t("当前密码"),
                        type: "password",
                        autoComplete: "current-password",
                        required: true,
                      },
                      ...reauthCodeFields,
                    ]}
                    fullWidthSubmit
                    label={t("验证并继续")}
                    submit={(v) => submit("reauth", v)}
                  />
                </Stack>
              )}
              {d.has_password && !!d.providers.length && (
                <Divider sx={{ typography: "body2", color: "text.secondary" }}>
                  {t("或")}
                </Divider>
              )}
              {!!d.providers.length && (
                <Stack
                  component="section"
                  spacing={1.5}
                  aria-labelledby="oidc-title"
                >
                  <Box>
                    <Typography component="h2" variant="h6" id="oidc-title">
                      {t("OIDC 账号验证")}
                    </Typography>
                    <Typography
                      variant="body2"
                      color="text.secondary"
                      sx={{ mt: 0.5 }}
                    >
                      {t(
                        reauthMfaRequired
                          ? "选择已绑定的账号，登录后再输入验证器验证码。"
                          : "选择已绑定的账号继续。",
                      )}
                    </Typography>
                  </Box>
                  {oidc.error && <Alert severity="error">{oidc.error}</Alert>}
                  {d.providers.map((p) => (
                    <Button
                      key={p.key}
                      variant="outlined"
                      size="large"
                      color="inherit"
                      disabled={busy}
                      startIcon={<ProviderIcon icon={p.icon} />}
                      sx={{ overflowWrap: "anywhere" }}
                      onClick={() => verifyOidc(p.key)}
                    >
                      {p.name}
                    </Button>
                  ))}
                </Stack>
              )}
            </Stack>
          )}
        </Card>
      ) : mfaVerification ? (
        <>
          <Panel title={t("双重验证")}>
            <FieldsForm
              disabled={busy}
              onBusyChange={setBusy}
              fields={[
                {
                  name: "code",
                  label: t("验证器验证码"),
                  autoComplete: "one-time-code",
                  required: true,
                },
              ]}
              label={t("验证并继续")}
              fullWidthSubmit={reauth}
              submit={(v) => submit("verify", v)}
            />
          </Panel>
          {d.pending && (
            <Panel title={t("无法使用验证器？")}>
              {mfaVerification.recovery_requires_login ? (
                <Button component={RouterLink} to={recoveryLoginUrl}>
                  {t("登录后使用恢复码")}
                </Button>
              ) : (
                <FieldsForm
                  disabled={busy}
                  onBusyChange={setBusy}
                  fields={[
                    { name: "code", label: t("恢复码"), required: true },
                  ]}
                  submit={(v) => submit("recover", v)}
                  label={t("使用恢复码")}
                />
              )}
              <Alert severity="info" sx={{ mt: 2 }}>
                {t(
                  "验证器和恢复码均丢失时，请联系管理员核验身份，申请临时恢复码。管理员不会索取密码或验证器密钥。",
                )}
              </Alert>
            </Panel>
          )}
        </>
      ) : !d.enabled || d.recovery ? (
        <Panel title={t("设置验证器")}>
          {d.secret ? (
            <Stack spacing={2.5}>
              <Typography>
                {t("扫描二维码或在验证器中手动输入密钥，再输入验证码确认。")}
              </Typography>
              <Box
                component="img"
                src={`data:image/png;base64,${d.qr}`}
                alt={t("验证器二维码")}
                sx={{ width: 220, maxWidth: "100%", alignSelf: "center" }}
              />
              <Copyable value={d.secret} block />
              <FieldsForm
                disabled={busy}
                onBusyChange={setBusy}
                fields={[
                  { name: "code", label: t("验证器验证码"), required: true },
                ]}
                submit={(v) => submit("enable", v)}
                label={t("启用双重验证")}
              />
            </Stack>
          ) : (
            <FieldsForm
              disabled={busy}
              onBusyChange={setBusy}
              fields={[]}
              submit={() => submit("setup")}
              label={t("开始设置")}
            />
          )}
        </Panel>
      ) : (
        <>
          <Panel title={t("双重验证已启用")}>
            <Stack spacing={3}>
              <FieldsForm
                disabled={busy}
                onBusyChange={setBusy}
                fields={[
                  { name: "code", label: t("验证器验证码"), required: true },
                ]}
                submit={(v) => submit("codes", v)}
                label={t("重新生成恢复码")}
              />
              {!d.required && (
                <FieldsForm
                  disabled={busy}
                  onBusyChange={setBusy}
                  fields={[
                    {
                      name: "code",
                      label: t("验证器验证码"),
                      required: true,
                    },
                  ]}
                  submit={(v) => submit("disable", v)}
                  label={t("关闭双重验证")}
                  submitColor="warning"
                />
              )}
            </Stack>
          </Panel>
        </>
      )}
    </div>
  );
  const content = (
    <>
      <Heading
        action={
          overview && (
            <Button
              component={RouterLink}
              to="/account/activity"
              variant="outlined"
              color="inherit"
              startIcon={<HistoryOutlined />}
            >
              {t("登录记录")}
            </Button>
          )
        }
        title={t(
          primaryReauth
            ? "重新验证身份"
            : standalone || mfaOnly || challengeExpired
              ? "双重验证"
              : "账户安全",
        )}
        description={t(
          primaryReauth
            ? "验证后将返回原页面，请再次确认操作。"
            : mfaOnly || challengeExpired
              ? "完成双重验证后继续。"
              : standalone
                ? "完成身份验证后继续登录。"
                : "管理验证器和账户恢复方式。",
        )}
      />
      {d.error && (
        <Alert ref={errorRef} tabIndex={-1} severity="error" sx={{ mb: 2 }}>
          {errorText(d.error)}
        </Alert>
      )}
      {!reauth && d.error === "reauth_required" && (
        <Button component={RouterLink} to={reauthUrl} sx={{ mb: 2 }}>
          {t("重新验证身份")}
        </Button>
      )}
      {showOverview && (
        <Passkeys data={d} mutate={mutate} ask={ask} editor={editor} />
      )}
      {showOverview ? (
        <SecurityOverview
          data={d}
          managing={managing}
          onSetup={() => submit("setup")}
          onManage={() => setManaging((expanded) => !expanded)}
        >
          {form}
        </SecurityOverview>
      ) : (
        form
      )}
      <Stack
        direction="row"
        sx={{
          flexWrap: "wrap",
          alignItems: "flex-end",
          gap: 1,
          ...(reauth && {
            justifyContent: "center",
            "& > a": { px: { xs: 0.5, sm: 1.5 } },
          }),
        }}
      >
        {standalone && mfaOnly && (
          <Button component={RouterLink} to="/account/profile">
            {t("返回个人中心")}
          </Button>
        )}
        {(d.pending || d.recovery) && (
          <FieldsForm
            disabled={busy}
            onBusyChange={setBusy}
            fields={[]}
            submitSize="medium"
            label={t("退出登录")}
            submit={() => mutate("/account/logout")}
          />
        )}
        {!standalone && (
          <>
            <Button
              component={RouterLink}
              to={
                reauth && reauthMfaRequired
                  ? recoveryLoginUrl
                  : loginUrl(d.redirect)
              }
            >
              {t(reauth && reauthMfaRequired ? "登录后使用恢复码" : "重新登录")}
            </Button>
            {!overview && (
              <Button component={RouterLink} to="/account/change-password">
                {t("管理密码")}
              </Button>
            )}
            {!reauth && d.error !== "reauth_required" && (
              <Button component={RouterLink} to={reauthUrl}>
                {t("重新验证身份")}
              </Button>
            )}
            <Button component={RouterLink} to="/account/profile">
              {t("返回个人中心")}
            </Button>
          </>
        )}
      </Stack>
      {showOverview && d.layout?.user_username && (
        <AccountClosure username={d.layout.user_username} ask={ask} />
      )}
    </>
  );
  if (standalone) return <AuthLayout wide>{content}</AuthLayout>;
  return reauth ? (
    <Box sx={{ maxWidth: 560, mx: "auto" }}>{content}</Box>
  ) : (
    content
  );
}
const searchAdmins: UserLookup = async (query, signal) => {
  const response = await fetchApi(
    `/dashboard/admins/users?q=${encodeURIComponent(query)}`,
    { signal },
  );
  if (!response.ok) throw new RequestError(String(response.status));
  const result = await readJson(response);
  if (
    !result ||
    typeof result !== "object" ||
    !("users" in result) ||
    !Array.isArray(result.users)
  )
    throw new RequestError("invalid_response");
  return result.users;
};

export function AdminRoles({
  data,
  mutate,
  ask,
}: { data: ViewDataMap["AdminRolesView"] } & Pick<Actions, "mutate" | "ask">) {
  useLocale();
  const [params, setParams] = useSearchParams();
  const [editing, setEditing] = useState<Record<string, HTMLButtonElement>>({});
  const returnFocus = useRef<HTMLButtonElement | null>(null);
  const [query, setQuery] = useState(params.get("q") || "");
  const [selected, setSelected] = useState<UserOption | null>(null);
  const [busy, setBusy] = useState(false);
  useLayoutEffect(() => {
    returnFocus.current?.focus();
    returnFocus.current = null;
  }, [editing]);

  function closePermissions(userId: string) {
    returnFocus.current = editing[userId];
    setEditing((previous) => {
      const next = { ...previous };
      delete next[userId];
      return next;
    });
  }

  function filter(name: string, value: string) {
    const next = new URLSearchParams(params);
    value ? next.set(name, value) : next.delete(name);
    next.delete("page");
    setEditing({});
    setParams(next);
  }
  return (
    <>
      <Heading
        title={t("管理员")}
        description={t(
          "超级管理员拥有所有权限；普通管理员按全局能力和具体应用分配权限。",
        )}
      />
      <Panel title={t("管理员列表")}>
        <Stack direction={{ xs: "column", sm: "row" }} sx={{ gap: 2, mb: 3 }}>
          <Box
            component="form"
            onSubmit={(e) => {
              e.preventDefault();
              filter("q", query);
            }}
            sx={{ width: { xs: "100%", sm: 320 } }}
          >
            <TextField
              fullWidth
              size="small"
              label={t("搜索用户名")}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </Box>
          <TextField
            select
            size="small"
            label={t("角色")}
            value={params.get("role") || ""}
            onChange={(e) => filter("role", e.target.value)}
            sx={{ minWidth: 180 }}
          >
            <MenuItem value="">{t("全部")}</MenuItem>
            <MenuItem value="super_admin">{t("超级管理员")}</MenuItem>
            <MenuItem value="admin">{t("普通管理员")}</MenuItem>
          </TextField>
        </Stack>
        <DataList
          label={t("管理员列表")}
          rows={data.rows}
          rowKey={(row) => row.user_id}
          columns={[
            {
              label: t("用户名"),
              render: (row) => <ListIdentity name={row.username} avatar={{}} />,
            },
            {
              label: t("角色"),
              render: (row) => (
                <Label
                  color={row.role === "super_admin" ? "primary" : "default"}
                >
                  {t(row.role === "super_admin" ? "超级管理员" : "普通管理员")}
                </Label>
              ),
            },
          ]}
          actions={(row) => (
            <>
              {row.role === "admin" && (
                <Button
                  aria-label={`${t("分配权限")} · ${row.username}`}
                  aria-expanded={Boolean(editing[row.user_id])}
                  disabled={Boolean(editing[row.user_id])}
                  size="small"
                  onClick={(event) => {
                    const trigger = event.currentTarget;
                    setEditing((previous) => ({
                      ...previous,
                      [row.user_id]: trigger,
                    }));
                  }}
                >
                  {t("分配权限")}
                </Button>
              )}
              <Button
                color="error"
                size="small"
                disabled={row.user_id === data.current_user_id}
                onClick={() =>
                  ask(
                    "移除管理员",
                    "/dashboard/admins",
                    { user_id: row.user_id, role: "remove" },
                    () =>
                      t("确认移除 {{0}} 的管理员权限？", { "0": row.username }),
                  )
                }
              >
                {t("移除管理员")}
              </Button>
            </>
          )}
          details={(row) =>
            row.role === "admin" &&
            editing[row.user_id] && (
              <AdminPermissions
                row={row}
                data={data}
                mutate={mutate}
                onClose={() => closePermissions(row.user_id)}
              />
            )
          }
        />
        <PaginationFooter
          totalPages={data.total_pages}
          page={data.page}
          count={data.rows.length}
        />
      </Panel>
      <Panel title={t("设置管理员角色")}>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          {t("不能修改自己的管理员角色，请由其他超级管理员操作。")}
        </Typography>
        <Box sx={{ maxWidth: 480 }}>
          <Box sx={{ mb: 3 }}>
            <UserPicker
              lookup={searchAdmins}
              value={selected}
              onChange={setSelected}
              disabled={busy}
              exclude={data.current_user_id}
              label={t("搜索并选择用户")}
              hint={t("输入用户名搜索，仅可选择匹配的用户。")}
            />
          </Box>
          <FieldsForm
            key={selected?.id}
            fields={[
              {
                name: "role",
                label: t("角色"),
                required: true,
                default: "admin",
                options: [
                  ["super_admin", t("超级管理员")],
                  ["admin", t("普通管理员")],
                ],
              },
            ]}
            disabled={!selected || selected.id === data.current_user_id}
            onBusyChange={setBusy}
            submit={async (v) => {
              await mutate("/dashboard/admins", {
                ...v,
                user_id: selected!.id,
              });
              setSelected(null);
            }}
          />
        </Box>
      </Panel>
    </>
  );
}
