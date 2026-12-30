import {
  Alert,
  Box,
  Button,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useState } from "react";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import { errorText } from "@/api/client";
import type { PortalApp, ViewDataMap } from "@/api/contracts";
import { Status } from "@/components/status";
import { accessDeadline } from "@/features/access/fields";
import { Sources } from "@/features/access/sources";
import { workspaceName } from "@/features/organizations/labels";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { date } from "@/shared/format";
import { useAction } from "@/shared/use-action";
import { endpoint, Open, Summary } from "./portal-item";

function FirstLogin({
  app,
  csrf,
  space,
  invitation,
  host,
}: {
  app: PortalApp;
  csrf: string;
  space: string;
  invitation?: string;
  host?: string | null;
}) {
  if (!host)
    return (
      <Typography variant="body2">
        {t("请从业务应用发起登录，或联系管理员配置空间登录入口。")}
      </Typography>
    );
  return (
    <form
      method="post"
      action={`${endpoint(app)}/start`}
      target="_blank"
      rel="noopener noreferrer"
    >
      <input type="hidden" name="csrf_token" value={csrf} />
      <input type="hidden" name="tenant_id" value={space} />
      {invitation && (
        <input type="hidden" name="invitation_id" value={invitation} />
      )}
      <Button type="submit" variant="contained">
        {t(invitation ? "继续进入应用" : "首次登录")} · {host}
      </Button>
    </form>
  );
}

function AccessSteps({
  app,
  csrf,
  ask,
}: {
  app: PortalApp;
  csrf: string;
  ask: Actions["ask"];
}) {
  const [params] = useSearchParams();
  const invited =
    app.invited?.id === params.get("invitation") ? app.invited : undefined;
  const canStart =
    invited &&
    (app.spaces.some((s) => s.id === invited.tenant_id) ||
      app.guidance?.some(
        (s) => s.id === invited.tenant_id && s.next === "login",
      ));
  return (
    <>
      {params.has("invitation") && !invited && (
        <Alert severity="warning">
          {t("原邀请入口已失效，请重新确认可用空间。")}
        </Alert>
      )}
      {invited && canStart && (
        <Stack spacing={1}>
          <Typography>{invited.name}</Typography>
          <FirstLogin
            app={app}
            csrf={csrf}
            space={invited.tenant_id}
            invitation={invited.id}
            host={invited.host}
          />
        </Stack>
      )}
      {app.guidance?.map((s) => {
        if (
          (s.next === "access" && s.kind === "personal") ||
          (canStart && s.id === invited?.tenant_id)
        )
          return null;
        const owner = s.next === "request";
        const label = owner ? "申请组织开通" : "通知组织所有者";
        return (
          <Stack key={s.id} spacing={1} sx={{ alignItems: "flex-start" }}>
            <Typography variant="body2">
              {workspaceName(s)} ·{" "}
              {t(
                {
                  login: "可通过首次登录开通",
                  access: "组织已准入，仍需个人应用资格",
                  request: "组织尚未开通此应用",
                  suggest: "请组织所有者申请开通",
                  sent: "已提醒组织所有者",
                  pending: "组织申请待审批",
                }[s.next],
              )}
            </Typography>
            {s.next === "access" && app.organization_only && (
              <Typography variant="body2">
                {t("请联系应用管理员授予访问资格。")}
              </Typography>
            )}
            {s.next === "login" && (
              <FirstLogin
                app={app}
                csrf={csrf}
                space={s.id}
                host={app.uses_client ? app.entry_host : null}
              />
            )}
            {(owner || s.next === "suggest") && (
              <Button
                variant="outlined"
                onClick={() =>
                  ask(
                    label,
                    `/account/tenants/${s.id}/applications/${app.id}`,
                    { action: owner ? "request" : "suggest" },
                    () =>
                      t("组织「{{name}}」 · 应用「{{app}}」", {
                        name: s.name,
                        app: app.name,
                      }),
                  )
                }
              >
                {t(label)}
              </Button>
            )}
          </Stack>
        );
      })}
      {app.organization_only && !app.has_space && !app.guidance?.length && (
        <Button component={Link} to="/account/requests">
          {t("请先加入组织，查看组织邀请")}
        </Button>
      )}
    </>
  );
}

function Launch({
  app,
  csrf,
  mutate,
}: {
  app: PortalApp;
  csrf: string;
  mutate: Actions["mutate"];
}) {
  const spaces = app.spaces;
  const { run, busy, error } = useAction();
  const [params] = useSearchParams();
  const requested = params.get("space");
  const [selection, select] = useState(
    requested
      ? (spaces.find((s) =>
          requested === "personal" ? s.kind === "personal" : s.id === requested,
        )?.id ?? "")
      : (app.default_tenant_id ??
          (!app.space_reselection_required && spaces.length === 1
            ? spaces[0].id
            : "")),
  );
  const space = spaces.some((s) => s.id === selection) ? selection : "";
  const pref = `${endpoint(app)}/preferences`;
  return (
    <Stack sx={{ gap: 1.5 }}>
      {app.entry_host && (
        <Typography variant="body2">
          {t(app.uses_client ? "空间登录入口" : "应用主页")} · {app.entry_host}
        </Typography>
      )}
      {app.uses_client ? (
        <>
          {(app.space_reselection_required || (requested && !space)) && (
            <Alert severity="warning">
              {errorText("portal_space_changed")}
            </Alert>
          )}
          {spaces.length > 0 && (
            <TextField
              select
              fullWidth
              label={t("选择空间")}
              value={space}
              onChange={(e) => select(e.target.value)}
            >
              {spaces.map((s) => (
                <MenuItem key={s.id} value={s.id}>
                  {workspaceName(s)}
                  {s.id === app.default_tenant_id ? ` · ${t("常用空间")}` : ""}
                </MenuItem>
              ))}
            </TextField>
          )}
          <Stack direction="row" sx={{ gap: 1, flexWrap: "wrap" }}>
            <Button
              disabled={
                busy ||
                !space ||
                !app.entry_host ||
                space === app.default_tenant_id
              }
              onClick={() =>
                run(() =>
                  mutate(
                    pref,
                    { action: "save_space", tenant_id: space },
                    { refreshOnly: "page" },
                  ),
                )
              }
            >
              {t("设为常用空间")}
            </Button>
            {(app.default_tenant_id || app.space_reselection_required) && (
              <Button
                disabled={busy}
                onClick={() =>
                  run(() =>
                    mutate(
                      pref,
                      { action: "clear_space" },
                      { refreshOnly: "page" },
                    ),
                  )
                }
              >
                {t("清除常用空间")}
              </Button>
            )}
          </Stack>
        </>
      ) : (
        spaces.length > 0 && (
          <Typography variant="body2">
            {t("可用空间")} · {spaces.map(workspaceName).join(" · ")}
          </Typography>
        )
      )}
      {error && <Alert severity="error">{error}</Alert>}
      <Open app={app} csrf={csrf} space={app.uses_client ? space : undefined} />
    </Stack>
  );
}
export function PortalDetail({
  app,
  data,
  actions,
}: {
  app: PortalApp;
  data: ViewDataMap["AdmissionView"];
  actions: Actions;
}) {
  const { run, busy, error } = useAction();
  const { mutate, editor, ask } = actions;
  const location = useLocation();
  const url = endpoint(app);
  const active = app.status === "active",
    disabled = app.status === "disabled",
    pending = app.request_status === "pending";
  const canApply = !disabled && !app.organization_only && app.self_service_open;
  const renew = !!app.access?.direct;
  const admission = (action: "renew" | "direct" | "join") => ({
    action,
    reminder_id: data.reminder_id,
  });
  return (
    <Stack sx={{ gap: 2, pt: 1, overflowWrap: "anywhere" }}>
      <Typography>
        {app.code} · {app.category || t("未分类")}
      </Typography>
      {app.description && <Typography>{app.description}</Typography>}
      <Summary app={app} />
      <Sources access={app.access} />
      {app.paused && !active && !disabled && (
        <Alert severity="warning">
          {t("平台已暂停新增访问，请稍后再试。")}
        </Alert>
      )}
      {!disabled && <AccessSteps app={app} csrf={data.csrf_token} ask={ask} />}
      {app.enforce_mfa && !data.mfa_enabled && !disabled && (
        <Alert severity="info">
          {t("此应用要求先设置验证器。")}{" "}
          <Button
            component={Link}
            to={`/account/security?redirect=${encodeURIComponent(location.pathname + location.search)}`}
          >
            {t("设置验证器")}
          </Button>
        </Alert>
      )}
      {active &&
        !(
          app.invited && app.spaces.some((s) => s.id === app.invited?.tenant_id)
        ) && (
          <Launch
            key={`${app.default_tenant_id}:${app.space_reselection_required}`}
            app={app}
            csrf={data.csrf_token}
            mutate={mutate}
          />
        )}
      {app.request_status && (
        <Box>
          <Typography variant="subtitle2">
            {t(app.request_intent === "renew" ? "申请续期" : "申请访问")} ·{" "}
            {t(
              pending
                ? "待审批"
                : app.request_status === "approved"
                  ? "已批准"
                  : app.request_status === "closed"
                    ? "申请已关闭"
                    : "已拒绝",
            )}
          </Typography>
          {app.request_until && (
            <Typography>
              {t("申请期限")} · {date(app.request_until)}
            </Typography>
          )}
          {app.request_reason && <Typography>{app.request_reason}</Typography>}
        </Box>
      )}
      {error && <Alert severity="error">{error}</Alert>}
      {disabled ? (
        <Alert severity="warning">{t("请联系管理员重新授权")}</Alert>
      ) : app.organization_only ? (
        !app.guidance?.length && (
          <Typography>{t("此应用仅支持组织空间。")}</Typography>
        )
      ) : app.request_retry_at ? (
        <Typography>
          {t("可重新申请时间")} · {date(app.request_retry_at)}
        </Typography>
      ) : app.admission_error ? (
        <Alert severity="warning">
          {errorText(app.admission_error)}{" "}
          <Button component={Link} to="/account/profile">
            {t("个人资料")}
          </Button>
        </Alert>
      ) : (
        !canApply &&
        !pending &&
        !active && <Typography>{t("此应用暂未开放自助申请。")}</Typography>
      )}
      <Stack direction="row" sx={{ gap: 1, flexWrap: "wrap" }}>
        {canApply &&
          (!active || app.organization_admission) &&
          (!pending || app.opens_immediately) && (
            <Button
              disabled={busy}
              variant="contained"
              onClick={() =>
                app.opens_immediately
                  ? run(() => mutate(url, admission("join")))
                  : editor(
                      "申请访问",
                      url,
                      [{ name: "request_note", label: "申请说明" }],
                      {},
                      admission("join"),
                    )
              }
            >
              {t(
                app.organization_admission
                  ? "申请个人空间访问"
                  : app.opens_immediately
                    ? "开通访问"
                    : "申请访问",
              )}
            </Button>
          )}
        {canApply && !pending && (!renew || app.access?.direct_until) && (
          <Button
            variant="outlined"
            onClick={() =>
              editor(
                renew ? "申请续期" : "申请临时访问",
                url,
                [
                  {
                    ...accessDeadline,
                    name: "requested_until",
                    required: true,
                    hint: renew
                      ? "续期必须晚于当前截止时间。"
                      : "独立授权不会随退组失效。",
                  },
                  { name: "request_note", label: "申请说明" },
                ],
                {},
                admission(renew ? "renew" : "direct"),
              )
            }
          >
            {t(renew ? "申请续期" : "申请临时访问")}
          </Button>
        )}
        {pending && (
          <Button
            disabled={busy}
            onClick={() =>
              run(() =>
                mutate(url, { action: "withdraw", request_id: app.request_id }),
              )
            }
          >
            {t("撤回申请")}
          </Button>
        )}
      </Stack>
      {active && (
        <>
          <Status
            value={app.enforce_mfa || app.require_mfa}
            label={t(
              app.enforce_mfa
                ? "应用要求双重验证"
                : app.require_mfa
                  ? "此应用已开启 MFA"
                  : "此应用未开启 MFA",
            )}
          />
          <Stack direction="row" sx={{ gap: 1, flexWrap: "wrap" }}>
            {!data.mfa_enabled && !app.enforce_mfa ? (
              <Button component={Link} to="/account/security">
                {t("设置验证器以开启 MFA")}
              </Button>
            ) : (
              !app.enforce_mfa && (
                <Button
                  disabled={busy}
                  onClick={() =>
                    run(() =>
                      mutate(`${url}/mfa`, {
                        action: app.require_mfa ? "disable_mfa" : "enable_mfa",
                      }),
                    )
                  }
                >
                  {t(app.require_mfa ? "关闭此应用的 MFA" : "开启此应用的 MFA")}
                </Button>
              )
            )}
            <Button
              color="error"
              onClick={() =>
                ask(
                  "退出应用",
                  url,
                  { action: "leave" },
                  "退出后，此应用的访问资格将被撤销。如需重新访问，请联系管理员恢复资格。",
                )
              }
            >
              {t("退出应用")}
            </Button>
          </Stack>
        </>
      )}
    </Stack>
  );
}
