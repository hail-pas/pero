import { useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  Link,
  useLocation,
  useNavigation,
  useSearchParams,
} from "react-router-dom";
import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  IconButton,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import StarOutlineRounded from "@mui/icons-material/StarOutlineRounded";
import StarRounded from "@mui/icons-material/StarRounded";
import { DataList, ListIdentity } from "./components/data-list";
import { Heading, Panel, Status, type Actions } from "./shared";
import { Sources } from "./enrollment";
import { MessageReturn } from "./inbox";
import { accessDeadline } from "./forms";
import { date, errorText } from "./api";
import { t } from "./i18n";
import { useAction } from "./use-action";
import type { PortalApp, PortalListing, ViewDataMap } from "./contracts";

type Page = ViewDataMap["AdmissionView"];
const tabs = [
  ["all", "全部应用"],
  ["active", "已开通"],
  ["available", "可申请"],
  ["pending", "待审批"],
  ["favorites", "我的收藏"],
  ["recent", "最近打开"],
];
const endpoint = (app: PortalListing) => `/account/applications/${app.id}`;
function Summary({ app }: { app: PortalListing }) {
  return (
    <Stack sx={{ alignItems: "flex-start", gap: 0.5 }}>
      <Status
        value={app.status}
        label={t(
          app.status === "active"
            ? "已开通"
            : app.status === "disabled"
              ? "已停用"
              : "尚未加入",
        )}
      />
      {app.request_status === "pending" && (
        <Status value="pending_approval" label={t("申请待审批")} />
      )}
      {app.expiring && (
        <Typography variant="caption" color="warning.main">
          {t("个人资格将在 24 小时内结束")} · {date(app.access?.until)}
          {app.access?.organization && ` · ${t("仍可通过组织访问")}`}
        </Typography>
      )}
      {app.notice && (
        <Alert
          severity="info"
          sx={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
        >
          {app.notice}
        </Alert>
      )}
    </Stack>
  );
}
function Open({
  app,
  csrf,
  space,
}: {
  app: PortalListing;
  csrf: string;
  space?: string;
}) {
  if (!app.entry_host)
    return (
      <Typography variant="caption">
        {errorText("portal_entry_unavailable")}
      </Typography>
    );
  if (!app.has_space)
    return (
      <Typography variant="caption">
        {t("没有可用空间，请检查组织成员身份与应用准入。")}
      </Typography>
    );
  return (
    <form
      action={`${endpoint(app)}/open`}
      method="post"
      target="_blank"
      rel="noopener noreferrer"
    >
      <input type="hidden" name="csrf_token" value={csrf} />
      {space && <input type="hidden" name="tenant_id" value={space} />}
      <Button
        disabled={!!app.uses_client && !space}
        // A noopener tab cannot report completion. Suppress repeated events
        // from the same gesture, not a deliberate later attempt.
        onClick={(event) => {
          if (event.detail > 1) event.preventDefault();
        }}
        onKeyDown={(event) => {
          if (event.repeat && (event.key === "Enter" || event.key === " "))
            event.preventDefault();
        }}
        title={app.entry_host}
        variant="contained"
        type="submit"
      >
        {t("打开应用")}
      </Button>
    </form>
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
  const spaces = app.spaces ?? [];
  const { run, busy, error } = useAction();
  const [selection, select] = useState(
    app.default_tenant_id ??
      (!app.space_reselection_required && spaces.length === 1
        ? spaces[0].id
        : ""),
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
          {app.space_reselection_required && (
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
                  {s.kind === "personal" ? t("个人空间") : s.name}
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
                  mutate(pref, { action: "save_space", tenant_id: space }),
                )
              }
            >
              {t("设为常用空间")}
            </Button>
            {(app.default_tenant_id || app.space_reselection_required) && (
              <Button
                disabled={busy}
                onClick={() =>
                  run(() => mutate(pref, { action: "clear_space" }))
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
            {t("可用空间")} ·{" "}
            {spaces
              .map((s) => (s.kind === "personal" ? t("个人空间") : s.name))
              .join(" · ")}
          </Typography>
        )
      )}
      {error && <Alert severity="error">{error}</Alert>}
      <Open app={app} csrf={csrf} space={app.uses_client ? space : undefined} />
    </Stack>
  );
}
function Detail({
  app,
  data,
  actions,
}: {
  app: PortalApp;
  data: Page;
  actions: Actions;
}) {
  const { run, busy, error } = useAction();
  const { mutate, editor, ask } = actions;
  const url = endpoint(app);
  const active = app.status === "active",
    disabled = app.status === "disabled",
    pending = app.request_status === "pending";
  const canApply = !disabled && !app.organization_only && app.self_service_open;
  const renew = !!app.access?.direct;
  // A legacy backend must reject the action rather than silently ignore the reminder.
  const admission = (action: "renew" | "direct" | "join") =>
    data.reminder_id
      ? { action: `reminder_${action}`, reminder_id: data.reminder_id }
      : { action };
  return (
    <Stack sx={{ gap: 2, pt: 1, overflowWrap: "anywhere" }}>
      <Typography>
        {app.code} · {app.category || t("未分类")}
      </Typography>
      {app.description && <Typography>{app.description}</Typography>}
      <Summary app={app} />
      <Sources access={app.access} />
      {active && (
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
        <Typography>{t("此应用仅支持组织空间。")}</Typography>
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
              onClick={() => run(() => mutate(url, admission("join")))}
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
            value={app.require_mfa}
            label={t(app.require_mfa ? "此应用已开启 MFA" : "此应用未开启 MFA")}
          />
          <Stack direction="row" sx={{ gap: 1, flexWrap: "wrap" }}>
            {!data.mfa_enabled && !app.require_mfa ? (
              <Button component={Link} to="/account/security">
                {t("设置验证器以开启 MFA")}
              </Button>
            ) : (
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
// Keep the server clock and the browser's monotonic clock in separate domains.
// An older catalogue without a timestamp uses the original local-clock fallback.
export function portalRefreshAt(data: Page, recent: boolean) {
  const now = data.observed_at ? Date.parse(data.observed_at) : Date.now();
  const day = 86_400_000;
  let next = Infinity;
  const consider = (value?: string | null, offset = 0) => {
    if (!value) return;
    const at = Date.parse(value) + offset;
    if (at > now && at < next) next = at;
  };
  const inspect = (row: PortalListing) => {
    consider(row.notice_change);
    consider(row.access?.until);
    if (!row.expiring) consider(row.access?.until, -day);
    consider(row.access?.direct_until);
    consider(row.request_retry_at);
    if (row.request_status === "pending")
      consider(row.request_expiry ?? row.request_until);
    if (recent) consider(row.last_opened_at, 30 * day);
  };
  data.rows.forEach(inspect);
  if (data.selected_app) inspect(data.selected_app);
  for (const group of data.selected_app?.access?.groups ?? [])
    consider(group.until);
  if (Number.isFinite(next)) return performance.now() + (next - now) + 200;
}

export function ApplicationPortal({
  data,
  ...actions
}: { data: Page } & Actions) {
  const [params, setParams] = useSearchParams();
  const location = useLocation();
  const { run, busy, error } = useAction();
  const app = params.get("app");
  const reminder = params.get("reminder");
  const q = params.get("q") ?? "";
  const tab = params.get("tab") || "all";
  const page = data.page ?? 1;
  const navigation = useNavigation();
  const navigating = navigation.state !== "idle";
  const [draft, setDraft] = useState<string>();
  const search = draft ?? q;
  const anchor = useRef<HTMLButtonElement | null>(null);
  const change = (name: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(name, value);
    else next.delete(name);
    if (name !== "page" && name !== "app") next.delete("page");
    next.delete("reminder");
    next.delete("launch_error");
    setParams(next, {
      preventScrollReset: name === "app",
      replace: name === "q" || (name === "app" && !value),
      state: location.state,
    });
  };
  useLayoutEffect(() => {
    // A previous navigation may finish between two keystrokes. Only release
    // the local draft once the router has committed that exact value.
    if (draft === undefined || app) return;
    if (draft === q) {
      if (!navigating) setDraft(undefined);
      return;
    }
    if (navigation.location) {
      const { pathname, search } = navigation.location;
      if (
        pathname !== location.pathname ||
        (new URLSearchParams(search).get("q") ?? "") === draft
      )
        return;
    }
    const timer = setTimeout(() => change("q", draft), 250);
    return () => clearTimeout(timer);
  }, [
    draft,
    q,
    params,
    navigating,
    navigation.location,
    location.pathname,
    app,
  ]);
  useEffect(() => {
    if (!app && anchor.current) {
      anchor.current.focus({ preventScroll: true });
      anchor.current = null;
    }
  }, [app]);
  const selected =
    app &&
    data.selected_app?.id === app &&
    (!reminder || data.reminder_id === reminder)
      ? data.selected_app
      : null;
  const close = () => change("app", "");
  const launchError = params.get("launch_error");
  return (
    <>
      <Heading
        title={t("我的应用")}
        description={t("打开已授权的应用，或申请新的访问权限。")}
        action={
          <Button component={Link} to="/account/requests" variant="outlined">
            {t("我的申请与邀请")}
          </Button>
        }
      />
      {error && <Alert severity="error">{error}</Alert>}
      <Stack direction={{ xs: "column", sm: "row" }} sx={{ gap: 2, mb: 2 }}>
        <TextField
          fullWidth
          label={t("搜索应用")}
          value={search}
          slotProps={{ htmlInput: { maxLength: 100 } }}
          onChange={(e) => setDraft(e.target.value)}
        />
        <TextField
          select
          label={t("应用分类")}
          disabled={navigating}
          sx={{ minWidth: 200 }}
          value={params.get("category") || "all"}
          onChange={(e) =>
            change("category", e.target.value === "all" ? "" : e.target.value)
          }
        >
          <MenuItem value="all">{t("全部分类")}</MenuItem>
          <MenuItem value="none">{t("未分类")}</MenuItem>
          {data.categories?.map((c) => (
            <MenuItem key={c.id} value={c.id}>
              {c.name}
            </MenuItem>
          ))}
        </TextField>
      </Stack>
      <Box
        inert={navigating || search !== q}
        aria-busy={navigating || search !== q}
      >
        <Stack direction="row" sx={{ gap: 1, flexWrap: "wrap", mb: 2 }}>
          {tabs.map(([value, label]) => (
            <Button
              key={value}
              aria-pressed={tab === value}
              variant={tab === value ? "contained" : "outlined"}
              onClick={() => change("tab", value)}
            >
              {t(label)}
            </Button>
          ))}
        </Stack>
        <Panel title={t("应用访问资格")}>
          <DataList
            label={t("我的应用")}
            rows={data.rows}
            rowKey={(a) => a.id}
            emptyText="暂无可用应用"
            columns={[
              {
                label: t("应用"),
                render: (a) => (
                  <Stack direction="row" sx={{ gap: 1, alignItems: "center" }}>
                    {a.status === "active" && (
                      <IconButton
                        aria-label={t(a.favorite ? "取消收藏" : "收藏应用")}
                        disabled={busy}
                        onClick={() =>
                          run(() =>
                            actions.mutate(`${endpoint(a)}/preferences`, {
                              action: a.favorite ? "unfavorite" : "favorite",
                            }),
                          )
                        }
                      >
                        {a.favorite ? (
                          <StarRounded color="warning" />
                        ) : (
                          <StarOutlineRounded />
                        )}
                      </IconButton>
                    )}
                    <ListIdentity
                      name={a.name}
                      secondary={`${a.code} · ${a.category || t("未分类")}`}
                      avatar={{ src: a.logo_url, variant: "rounded" }}
                    />
                  </Stack>
                ),
              },
              { label: t("状态"), render: (a) => <Summary app={a} /> },
            ]}
            actions={(a) => (
              <>
                {a.status === "active" && !a.uses_client && (
                  <Open app={a} csrf={data.csrf_token} />
                )}
                <Button
                  onClick={(e) => {
                    anchor.current = e.currentTarget;
                    change("app", a.id);
                  }}
                >
                  {t(
                    a.uses_client && a.status === "active"
                      ? "选择空间"
                      : "应用详情",
                  )}
                </Button>
              </>
            )}
          />
          {(page > 1 || data.has_next) && (
            <Stack
              direction="row"
              sx={{ alignItems: "center", justifyContent: "center", gap: 2 }}
            >
              <Button
                disabled={page <= 1}
                onClick={() => change("page", String(page - 1))}
              >
                {t("上一页")}
              </Button>
              {page}
              <Button
                disabled={!data.has_next}
                onClick={() => change("page", String(page + 1))}
              >
                {t("下一页")}
              </Button>
            </Stack>
          )}
        </Panel>
      </Box>
      <Dialog
        open={!!app}
        fullWidth
        maxWidth="sm"
        onClose={close}
        aria-labelledby="portal-title"
      >
        <DialogTitle id="portal-title">
          {selected?.name ?? t("应用详情")}
        </DialogTitle>
        <DialogContent dividers>
          {reminder && <MessageReturn />}
          {launchError &&
            [
              "portal_open_failed",
              "portal_entry_unavailable",
              "portal_space_changed",
            ].includes(launchError) && (
              <Alert severity="error">{errorText(launchError)}</Alert>
            )}
          {selected ? (
            <Detail
              key={selected.id}
              app={selected}
              data={data}
              actions={actions}
            />
          ) : (
            <Alert severity="warning">{t("当前应用或提醒已不可用。")}</Alert>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={close}>{t("关闭详情")}</Button>
        </DialogActions>
      </Dialog>
    </>
  );
}
