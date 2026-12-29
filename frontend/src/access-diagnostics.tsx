import {
  Alert,
  Autocomplete,
  Box,
  Button,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { date, errorText, request, RequestError } from "./api";
import type {
  AccessReport,
  DiagnosticChoice as Choice,
  ViewDataMap,
} from "./contracts";
import { t } from "./i18n";
import { isSuper } from "./permissions";
import { Heading, MetaGrid, Panel, tenantRole } from "./shared";

type Page = ViewDataMap["AccessDiagnosticsView"];
const path = "/dashboard/access-diagnostics";
const unavailable = "诊断暂不可用，请重试。";
// The same operator can return with a different role or a new set of scoped grants.
export function diagnosticScope(layout: Page["layout"]) {
  return JSON.stringify([
    layout.inbox_scope ?? layout.user_username,
    layout.admin_access,
  ]);
}
async function load(
  params: URLSearchParams,
  signal: AbortSignal,
  scope: string,
) {
  const page = await request(`${path}?${params}`, undefined, { signal });
  if (
    page.view !== "AccessDiagnosticsView" ||
    diagnosticScope(page.data.layout) !== scope
  )
    throw new RequestError("forbidden", 403);
  return page.data;
}
function scopeInvalid(error: unknown) {
  return (
    error instanceof RequestError && [401, 403, 404].includes(error.status ?? 0)
  );
}
function Picker({
  kind,
  scope,
  label,
  value,
  app,
  disabled,
  onChange,
  onFailure,
}: {
  kind: "user" | "app" | "tenant";
  scope: string;
  label: string;
  value: Choice | null;
  app?: Choice | null;
  disabled?: boolean;
  onChange: (choice: Choice | null) => void;
  onFailure: (error: unknown) => void;
}) {
  const [query, setQuery] = useState<string>(),
    [open, setOpen] = useState(false),
    [loading, setLoading] = useState(false);
  const [options, setOptions] = useState<Choice[]>([]),
    [more, setMore] = useState(false),
    [error, setError] = useState("");
  const [after, setAfter] = useState("");
  function close() {
    setOpen(false);
    setQuery(undefined);
    setAfter("");
    setOptions([]);
    setMore(false);
  }
  useEffect(() => {
    if (!open || disabled) return;
    const controller = new AbortController();
    const { signal } = controller;
    const params = new URLSearchParams({ search: kind, q: query ?? "" });
    if (app) params.set("app_id", app.id);
    if (after) params.set("after", after);
    setLoading(true);
    setError("");
    setMore(false);
    setOptions([]);
    const timer = setTimeout(() => {
      load(params, signal, scope)
        .then((page) => {
          if (signal.aborted) return;
          setOptions(page.options);
          setMore(page.more);
        })
        .catch((e: unknown) => {
          if (!signal.aborted) {
            setError(unavailable);
            onFailure(e);
          }
        })
        .finally(() => {
          if (!signal.aborted) setLoading(false);
        });
    }, 200);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [app, open, query, after, kind, scope, disabled, onFailure]);
  return (
    <Box sx={{ minWidth: 0, flex: 1 }}>
      <Autocomplete
        size="small"
        value={value}
        disabled={disabled}
        open={open}
        onOpen={() => setOpen(true)}
        disableCloseOnSelect
        onClose={close}
        inputValue={query ?? value?.label ?? ""}
        options={
          more && options.length
            ? [...options, { id: "", label: t("下一页"), system: false }]
            : options
        }
        filterOptions={(rows) => rows}
        getOptionKey={(option) => option.id}
        getOptionLabel={(option) => option.label}
        isOptionEqualToValue={(a, b) => a.id === b.id}
        loading={loading}
        loadingText={t("正在搜索…")}
        noOptionsText={error ? t(error) : t("暂无匹配结果")}
        onInputChange={(_, text, reason) => {
          if (reason === "input" || reason === "clear") {
            if (value) onChange(null);
            setOptions([]);
            setQuery(text);
            setAfter("");
          }
        }}
        onChange={(_, option) => {
          // UUIDs are nonempty. Keep the next-page action in the listbox so
          // keyboard and pointer selection both preserve focus and search text.
          if (option?.id === "") {
            setAfter(options[options.length - 1].id);
            return;
          }
          close();
          onChange(option);
        }}
        renderInput={(params) => (
          <TextField
            {...params}
            label={t(label)}
            error={!!error}
            helperText={error ? t(error) : undefined}
          />
        )}
      />
    </Box>
  );
}

export function AccessDiagnostics({ data }: { data: Page }) {
  const [app, setApp] = useState(data.app),
    [user, setUser] = useState(data.user),
    [tenant, setTenant] = useState(data.tenant);
  const [report, setReport] = useState(data.result),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null),
    target = useRef<HTMLDivElement>(null);
  const full = isSuper(data.layout);
  const scope = diagnosticScope(data.layout);
  const [invalidated, setInvalidated] = useState(false);
  const clearEvidence = useCallback(() => {
    pending.current?.abort();
    setBusy(false);
    setReport(null);
  }, []);
  const handleFailure = useCallback(
    (e: unknown) => {
      clearEvidence();
      if (scopeInvalid(e)) {
        setApp(null);
        setUser(null);
        setTenant(null);
        setInvalidated(true);
      }
    },
    [clearEvidence],
  );
  useEffect(() => () => pending.current?.abort(), []);
  useEffect(() => {
    if (report) target.current?.focus();
  }, [report]);
  // An in-page selection may not be in the URL refreshed on focus. Membership
  // can change even when the operator's permission revision stays the same.
  const snapshot = useRef(data);
  useEffect(() => {
    if (snapshot.current === data) return;
    snapshot.current = data;
    if (report || busy) void run(report?.group_page);
  }, [data]);
  function clear() {
    clearEvidence();
    setError("");
  }
  async function run(groupPage = 1) {
    if (!user || !app) return;
    clear();
    setBusy(true);
    const controller = new AbortController();
    pending.current = controller;
    const params = new URLSearchParams({
      app_id: app.id,
      user_id: user.id,
      group_page: String(groupPage),
    });
    if (tenant) params.set("tenant_id", tenant.id);
    try {
      const page = await load(params, controller.signal, scope);
      if (controller.signal.aborted) return;
      if (
        !page.result ||
        (page.result.decision === "member_only") === full ||
        page.app?.id !== app.id ||
        page.user?.id !== user.id ||
        page.tenant?.id !== tenant?.id
      )
        throw new RequestError("forbidden", 403);
      setApp(page.app);
      setUser(page.user);
      setTenant(page.tenant);
      setReport(page.result);
    } catch (e) {
      if (!controller.signal.aborted) {
        handleFailure(e);
        setError(unavailable);
      }
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  if (invalidated)
    return (
      <Alert severity="warning">
        {t("对象不可用或访问权限已变更，请刷新页面。")}
      </Alert>
    );
  return (
    <>
      <Heading
        title={t("访问诊断")}
        description={t(
          "只读检查 Pero 准入，不包含业务系统内部权限。不会登录、开通资格或签发令牌。",
        )}
      />
      <Panel
        title={t("诊断对象")}
        description={
          full
            ? t("未选择组织时检查个人空间；系统应用不使用空间。")
            : t("仅显示本应用可见的成员资格，不判断组织、会话或最终准入。")
        }
      >
        <Stack spacing={2}>
          <Stack direction={{ xs: "column", md: "row" }} spacing={2}>
            <Picker
              kind="app"
              label="诊断应用"
              value={app}
              scope={scope}
              onFailure={handleFailure}
              onChange={(a) => {
                clear();
                if (!full && app) setUser(null);
                setApp(a);
                setTenant(null);
              }}
            />
            <Picker
              kind="user"
              label="诊断用户"
              value={user}
              app={app}
              disabled={!full && !app}
              scope={scope}
              onFailure={handleFailure}
              onChange={(u) => {
                clear();
                setUser(u);
                setTenant(null);
              }}
            />
            {full && app && !app.system && (
              <Picker
                kind="tenant"
                label="诊断组织"
                value={tenant}
                app={app}
                scope={scope}
                onFailure={handleFailure}
                onChange={(v) => {
                  clear();
                  setTenant(v);
                }}
              />
            )}
          </Stack>
          <Stack direction="row" spacing={1}>
            <Button
              variant="contained"
              disabled={!app || !user || busy}
              onClick={() => run()}
            >
              {busy ? t("正在诊断…") : t("开始诊断")}
            </Button>
            {busy && <Button onClick={clear}>{t("取消")}</Button>}
          </Stack>
          {error && <Alert severity="error">{t(error)}</Alert>}
        </Stack>
      </Panel>
      {report && app && user && (
        <Box
          ref={target}
          tabIndex={-1}
          sx={{ overflowWrap: "anywhere", scrollMarginTop: 90 }}
        >
          <Evidence report={report} app={app} user={user} onPage={run} />
        </Box>
      )}
    </>
  );
}

function guidance(r: AccessReport) {
  if (r.decision === "member_only")
    return t("仅显示本应用可见的成员资格，不判断组织、会话或最终准入。");
  if (!r.account_active || !r.app_active)
    return t("先核对账号和应用的启用状态。");
  if (r.blocked)
    return r.withdrawn
      ? t("用户已主动退出。恢复前请确认用户意愿。")
      : t("明确禁止或用户退出覆盖所有来源，需有权管理员恢复。");
  if (r.decision === "apply")
    return r.can_apply
      ? t("请用户在“我的应用”申请访问。")
      : t("请组织所有者申请应用准入。获批后仍需有效的应用资格。");
  if (r.first_login === "personal")
    return t("首次个人登录需由用户同意授权，诊断不会开通。");
  if (r.first_login === "organization")
    return t("用户需通过组织空间交互登录，届时重新核验成员资格。");
  if (r.first_login === "super_admin")
    return t("超级管理员需完成双重验证并同意授权。");
  if (r.decision === "allowed")
    return t("从业务应用发起登录，业务权限由应用另行检查。");
  if (r.active && r.mfa_required) return t("用户需在目标会话完成双重验证。");
  if (!r.eligible) return t("请核对空间模式、成员身份和组织准入。");
  if (r.email_condition) return errorText(r.email_condition);
  if (r.request === "pending") return t("已有待审申请，请等待审批。");
  return t("请检查授权期限、申请策略及重提间隔，或联系有权管理员。");
}

function Evidence({
  report: r,
  app,
  user,
  onPage,
}: {
  report: AccessReport;
  app: Choice;
  user: Choice;
  onPage: (page: number) => void;
}) {
  const full = r.decision !== "member_only",
    s = r.space;
  const enabled = (v?: boolean) => (v ? t("已启用") : t("已停用"));
  const end = (v: string | null) => (v ? date(v) : t("永久有效"));
  const status = (v?: string | null) =>
    ({
      pending: t("待审批"),
      approved: t("已批准"),
      rejected: t("已拒绝"),
      closed: t("申请已结束"),
      withdrawn: t("已撤回"),
    })[v ?? ""] ?? "—";
  const title = {
    allowed: "当前可进入",
    conditional: "满足附加条件后可进入",
    denied: "当前拒绝访问",
    apply: "可以申请访问",
    member_only: "成员资格摘要",
  }[r.decision];
  const direct: Record<string, string> = {
    admin: "管理员",
    approval: "已批准",
    invitation: "邀请",
    self_service: "自助注册",
    super_admin: "超级管理员",
  };
  return (
    <>
      <Panel
        title={t(title)}
        description={`${date(r.checked_at)} · ${user.label} / ${app.label} / ${s?.name ?? "—"}`}
      >
        <Stack spacing={2}>
          <Alert
            severity={
              r.decision === "allowed"
                ? "success"
                : r.decision === "denied"
                  ? "warning"
                  : "info"
            }
          >
            {guidance(r)}
          </Alert>
          <Typography variant="body2">
            {t("会话状态未知。诊断不使用管理员或其他设备的验证结果。")}
          </Typography>
          <MetaGrid
            columns={3}
            items={[
              [t("应用启停"), enabled(r.app_active)],
              [
                t("资格来源"),
                r.blocked
                  ? t("已禁止")
                  : r.origin === "explicit"
                    ? t("显式资格")
                    : r.origin === "organization"
                      ? t("组织资格")
                      : t("无有效来源"),
              ],
              [
                t("合并显式截止"),
                r.explicit_until || (r.origin === "explicit" && !r.blocked)
                  ? end(r.explicit_until)
                  : "—",
              ],
              [
                t("直接授权"),
                r.direct
                  ? `${t(direct[r.direct])} · ${end(r.direct_until)} ${r.direct_active ? "" : t("已过期")}`
                  : "—",
              ],
            ]}
          />
          {full && (
            <MetaGrid
              columns={3}
              items={[
                [t("账号启停"), enabled(r.account_active)],
                [
                  t("应用双重验证"),
                  r.mfa_required ? t("需要验证") : t("不要求验证"),
                ],
                [
                  t("空间类型"),
                  app.system
                    ? "—"
                    : r.tenant_mode === "both"
                      ? t("个人及组织")
                      : r.tenant_mode === "organization"
                        ? t("组织空间")
                        : t("个人空间"),
                ],
              ]}
            />
          )}
          {s && (
            <MetaGrid
              columns={3}
              items={[
                [
                  t("空间状态"),
                  s.status === "deleted"
                    ? t("已删除")
                    : enabled(s.status === "active"),
                ],
                [
                  t("空间成员身份"),
                  s.membership === "active" && s.role
                    ? tenantRole(s.role)
                    : t("不是有效成员"),
                ],
                [
                  t("空间准入条件"),
                  r.eligible ? t("符合条件") : t("不符合条件"),
                ],
              ]}
            />
          )}
          {s?.kind === "organization" && (
            <MetaGrid
              columns={3}
              items={[
                [
                  t("组织准入规则"),
                  r.organization_access === "open"
                    ? t("允许所有组织")
                    : s.granted
                      ? t("已开通")
                      : t("未开通"),
                ],
                [t("组织申请状态"), status(s.request)],
                [
                  t("组织成员首次登录自动开通应用资格"),
                  enabled(r.organization_auto_access),
                ],
                [
                  t("显式到期后组织资格"),
                  r.organization_fallback
                    ? t("保留当前组织准入")
                    : t("无已激活的组织资格"),
                ],
              ]}
            />
          )}
          {full && !app.system && (
            <MetaGrid
              columns={3}
              items={[
                [
                  t("个人申请策略"),
                  r.paused
                    ? t("紧急暂停")
                    : r.tenant_mode === "organization" || r.policy === "managed"
                      ? t("管理员开通")
                      : r.policy === "approval"
                        ? t("需审批")
                        : t("自助开通"),
                ],
                [t("申请状态"), status(r.request)],
                [
                  t("首次登录自动开通"),
                  r.first_login === "organization"
                    ? t("组织空间")
                    : r.first_login === "personal"
                      ? t("个人空间")
                      : r.first_login === "super_admin"
                        ? t("超级管理员")
                        : t("无首登候选"),
                ],
                [
                  t("个人申请邮箱条件"),
                  r.email_condition
                    ? errorText(r.email_condition)
                    : t("符合条件"),
                ],
              ]}
            />
          )}
          <Stack direction="row" sx={{ flexWrap: "wrap" }}>
            <Button component={Link} to={`/dashboard/apps/${app.id}/members`}>
              {t("应用成员")}
            </Button>
            {full && (
              <Button component={Link} to={`/dashboard/users/${user.id}`}>
                {t("用户管理")}
              </Button>
            )}
            {full && s?.kind === "organization" && (
              <Button component={Link} to={`/dashboard/tenants/${s.id}`}>
                {t("租户管理")}
              </Button>
            )}
          </Stack>
        </Stack>
      </Panel>
      <Panel
        title={t("用户组")}
        description={t(
          "组资格取成员期限与应用绑定期限的较早者；显式资格取所有有效来源的最晚截止。",
        )}
      >
        <Stack spacing={2}>
          {!r.groups.length && <Typography>{t("暂无匹配记录")}</Typography>}
          {r.groups.map((g, i) => (
            <Box key={i}>
              <Typography variant="subtitle2">
                {g.name ?? t("用户组")} ·{" "}
                {!g.enabled
                  ? t("已停用")
                  : g.live
                    ? end(g.deadline)
                    : `${t("已过期")} · ${end(g.deadline)}`}
              </Typography>
              {full && (
                <Typography variant="body2">
                  {t("成员截止：{{member}} · 应用绑定截止：{{app}}", {
                    member: end(g.member_until),
                    app: end(g.binding_until),
                  })}
                </Typography>
              )}
            </Box>
          ))}
          <Stack direction="row">
            {r.group_page > 1 && (
              <Button onClick={() => onPage(r.group_page - 1)}>
                {t("上一页")}
              </Button>
            )}
            {r.more_groups && (
              <Button onClick={() => onPage(r.group_page + 1)}>
                {t("下一页")}
              </Button>
            )}
          </Stack>
        </Stack>
      </Panel>
    </>
  );
}
