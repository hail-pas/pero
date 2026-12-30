import {
  Alert,
  Button,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useLayoutEffect, useRef, useState } from "react";
import {
  Link as RouterLink,
  useRevalidator,
  useSearchParams,
} from "react-router-dom";
import { errorText } from "@/api/client";
import type { ViewDataMap } from "@/api/contracts";
import { Copyable } from "@/components/copyable";
import { FieldsForm } from "@/components/forms/fields-form";
import { Heading, Panel } from "@/components/page";
import { breakdown } from "@/features/dashboard/stage-breakdown";
import { workspaceName } from "@/features/organizations/labels";
import { t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { can, isSuper } from "@/shared/permissions";
import { clientFieldsFor, deviceGrant, recommendedClient } from "./fields";

function GrantGuide({
  device,
  confidential,
}: {
  device: boolean;
  confidential: boolean;
}) {
  const command = `python3 examples/oauth-clients/${device ? "device" : "service"}.py client.json`;
  return (
    <Panel title={device ? t("独立设备联调") : t("独立服务联调")}>
      <Stack spacing={2}>
        {device && (
          <Alert severity="warning">
            {t(
              "只使用隔离账号和专用客户端。设备登录可能首次开通应用、占用设备名额或替换旧会话。",
            )}
          </Alert>
        )}
        <Typography>
          {t(
            "请在仓库根目录将上方配置另存为 client.json，核对 issuer 和端点。先检查 Discovery，再运行示例。默认只申请第一项权限。",
          )}
        </Typography>
        <Typography>
          {confidential
            ? t(
                "仅在隔离服务端环境注入 PERO_CLIENT_SECRET，切勿写入配置或命令。",
              )
            : t("公开设备请先移除 PERO_CLIENT_SECRET。")}
        </Typography>
        <Copyable value={`${command} --check`} />
        <Copyable value={command} />
        <Typography>
          {device
            ? t(
                "使用独立浏览器打开验证地址，核对短码、账号和权限，选择空间并确认。成功时领取一次，按配置刷新并撤销。拒绝或过期后需重新发起。",
              )
            : t(
                "仅使用专用测试客户端。成功时自查主体、受众、有效期和权限，撤销后再次自查为无效。此流程不创建用户会话。",
              )}
        </Typography>
      </Stack>
    </Panel>
  );
}

function remedy(code: string) {
  if (code.startsWith("device_"))
    return t("请使用完整设备授权和至少一项非 svc. 用户权限。");
  if (code.startsWith("service_"))
    return t(
      "请使用专用机密服务客户端，仅授予 client_credentials、必要的 svc. 权限和 60 至 900 秒有效期。",
    );
  if (code === "discovery" || code === "verification_uri")
    return t("请检查服务端 issuer 和验证地址，使用 HTTPS 或本机回环地址。");
  if (
    ["app_active", "client_active", "signing_key", "credentials"].includes(code)
  )
    return t(
      "请检查应用与客户端状态、签名密钥及客户端类型；公开设备不得使用密钥。",
    );
}

function checkText(code: string) {
  const messages: Record<string, string> = {
    discovery: t("受信 Discovery 地址格式有效"),
    credentials: t("密钥与客户端类型匹配"),
    device_grant: t("用户客户端已启用完整设备授权"),
    device_scopes: t("设备权限范围有效"),
    verification_uri: t("验证地址格式有效"),
    service_grant: t("仅允许机密服务客户端使用服务授权"),
    service_scopes: t("服务权限均为明确的 svc. 权限"),
    service_ttl: t("令牌有效期为 60 至 900 秒"),
    app_active: t("应用已启用"),
    signing_key: t("存在有效签名密钥"),
    client_active: t("客户端已启用"),
    openid: t("允许 openid 范围"),
    code_grant: t("允许授权码流程"),
    pkce: t("已要求 PKCE（S256）"),
    redirects: t("回调地址格式有效"),
    membership: t("当前测试账号拥有此应用访问资格"),
    test_callback: t("已登记诊断回调地址"),
  };
  return Object.hasOwn(messages, code) ? messages[code] : t("未知检查项");
}
export function Integration({
  data: d,
  editor,
  mutate,
}: { data: ViewDataMap["IntegrationView"] } & Actions) {
  useLocale();
  const [params, setParams] = useSearchParams();
  const revalidator = useRevalidator();
  const [template, setTemplate] = useState("confidential");
  const canManage = can(d.layout, "clients.manage", d.app.id);
  const extended = isSuper(d.layout) && !d.app.system;
  const type =
    !extended && (template === "device" || template === "service")
      ? "confidential"
      : template;
  const [chosen, setChosen] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const tenants = d.diagnostic_tenants;
  const selected =
    tenants.length === 1
      ? tenants[0]
      : tenants.find((tenant) => tenant.id === chosen);
  const tested = tenants.find((tenant) => tenant.id === d.test_tenant_id);
  const workspace = (tenant: (typeof tenants)[number]) =>
    `${tenant.kind === "organization" ? `${t("组织空间")} · ` : ""}${workspaceName(tenant)} (${tenant.id})`;
  const c = d.clients.find((c) => c.id === d.selected_client);
  const base = `/dashboard/apps/${d.app.id}/integration`;
  // Invalidate immediately: the router may still be loading the next client.
  const revision = useRef(0);
  // Revalidation can replace the default client without changing the route.
  useLayoutEffect(
    () => () => {
      revision.current++;
    },
    [],
  );
  function diagnose(values: Parameters<Actions["mutate"]>[1]) {
    const current = ++revision.current;
    return mutate(base, values, undefined, () => current === revision.current);
  }
  const issuer = d.issuer.replace(/\/+$/, "");
  const browser = c?.grant_types.includes("authorization_code");
  const device = !!c?.grant_types.includes(deviceGrant);
  const service = c?.purpose === "service";
  const configuration = c
    ? {
        issuer: d.issuer,
        discovery_url: `${issuer}/.well-known/openid-configuration`,
        client_id: c.identifier,
        token_endpoint_auth_method:
          c.type === "public" ? "none" : "client_secret_basic",
        scope: c.scopes.join(" "),
        grant_types: c.grant_types,
        token_endpoint: issuer + "/api/oauth2/token",
        ...(c.purpose === "service"
          ? {
              subject: "service:" + c.id,
              introspection_endpoint: issuer + "/api/oauth2/introspect",
              audience: "urn:pero:app:" + d.app.id,
              expires_in: c.access_token_ttl_seconds,
            }
          : {}),
        ...(service || device
          ? { revocation_endpoint: issuer + "/api/oauth2/revoke" }
          : {}),
        ...(device
          ? {
              verification_uri: d.grant_checks.verification_uri,
              device_authorization_endpoint:
                issuer + "/api/oauth2/device_authorization",
            }
          : {}),
        ...(browser
          ? {
              redirect_uris: c.redirect_uris.filter(
                (u) => u !== d.callback_uri,
              ),
              response_type: "code",
              code_challenge_method: "S256",
            }
          : {}),
      }
    : null;
  return (
    <>
      <Heading
        title={t("接入向导与诊断")}
        description={d.app.name}
        back={`/dashboard/apps/${d.app.id}`}
        backLabel={t("返回应用详情")}
      />
      {d.error === "integration_test_expired" && (
        <Button component={RouterLink} to={base} sx={{ mb: 2 }}>
          {t("重新开始诊断")}
        </Button>
      )}
      {d.error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {errorText(d.error)}
        </Alert>
      )}
      {d.test_success && (
        <Alert severity="success" sx={{ mb: 2 }}>
          {d.test_tenant_id && (
            <Typography sx={{ overflowWrap: "anywhere" }}>
              {t("已验证空间：{{0}}", {
                "0": tested ? workspace(tested) : d.test_tenant_id,
              })}
            </Typography>
          )}
          {t(
            "诊断成功：授权回调、state、PKCE、令牌兑换、ID Token 签名与 nonce、访问令牌在线状态均已通过。",
          )}
        </Alert>
      )}
      {canManage && (
        <Panel
          title={t("1. 选择客户端类型并创建")}
          description={t("选择应用运行方式，使用推荐配置快速创建客户端。")}
        >
          <Stack spacing={2}>
            <TextField
              select
              label={t("应用运行方式")}
              value={type}
              onChange={(e) => setTemplate(e.target.value)}
            >
              <MenuItem value="confidential">
                {t("服务端 Web 应用（可保管密钥）")}
              </MenuItem>
              <MenuItem value="public">
                {t("浏览器 SPA（不保管密钥）")}
              </MenuItem>
              {extended && (
                <MenuItem value="device">
                  {t("设备授权（无浏览器设备）")}
                </MenuItem>
              )}
              {extended && (
                <MenuItem value="service">
                  {t("服务调用（机密客户端）")}
                </MenuItem>
              )}
            </TextField>
            {type === "device" ? (
              <Typography>
                {t(
                  "设备默认公开且不使用密钥。只申请必要的用户权限，不使用 svc. 权限。",
                )}
              </Typography>
            ) : type === "service" ? (
              <Typography>
                {t(
                  "仅在受信服务端保管密钥。填写所需的 svc. 权限，以逗号分隔。",
                )}
              </Typography>
            ) : (
              <>
                <Typography variant="body2">
                  {t(
                    "两种类型均使用授权码和 PKCE。密钥只存放在业务服务端；SPA 不使用客户端密钥。",
                  )}
                </Typography>
                <Typography variant="body2">
                  {t(
                    "创建时填写业务回调地址；需要运行本站诊断时，额外保留下方诊断回调地址。",
                  )}
                </Typography>
              </>
            )}
            <Stack
              direction="row"
              spacing={1}
              sx={{ flexWrap: "wrap", gap: 1 }}
            >
              <Button
                variant="contained"
                color="primary"
                onClick={() =>
                  editor(
                    "新建 OAuth 客户端",
                    "/dashboard/clients/new",
                    clientFieldsFor(isSuper(d.layout), d.app.system),
                    recommendedClient(type, d.callback_uri),
                    { app_id: d.app.id },
                  )
                }
              >
                {t("使用推荐配置创建客户端")}
              </Button>
            </Stack>
          </Stack>
        </Panel>
      )}
      <Panel
        action={
          <Button
            color="inherit"
            disabled={revalidator.state !== "idle"}
            onClick={() => {
              revision.current++;
              void revalidator.revalidate();
            }}
          >
            {t("刷新客户端列表")}
          </Button>
        }
        title={t(
          canManage ? "2. 获取接入配置与检查结果" : "获取接入配置与检查结果",
        )}
      >
        <Stack spacing={2}>
          {d.clients.length > 0 ? (
            <TextField
              select
              label={t("OAuth 客户端")}
              value={c?.id || ""}
              onChange={(e) => {
                revision.current++;
                setChosen("");
                const next = new URLSearchParams(params);
                next.set("client", e.target.value);
                next.delete("test");
                next.delete("test_error");
                setParams(next);
              }}
            >
              {d.clients.map((c) => (
                <MenuItem key={c.id} value={c.id}>
                  {c.name || c.identifier}
                </MenuItem>
              ))}
            </TextField>
          ) : (
            <Typography>{t("请先创建客户端。")}</Typography>
          )}
          {c && (
            <Stack spacing={0.5}>
              <Typography variant="subtitle2">
                {t("所选客户端 · 本实例最近 15 分钟")}
              </Typography>
              {d.token_activity ? (
                <>
                  <Typography variant="body2">
                    {t(
                      "令牌请求成功 {{success}} / {{total}}，成功率 {{rate}}",
                      {
                        success: d.token_activity.success,
                        total: d.token_activity.terminals,
                        rate:
                          d.token_activity.success_rate === null
                            ? "—"
                            : (d.token_activity.success_rate * 100).toFixed(1) +
                              "%",
                      },
                    )}
                  </Typography>
                  {breakdown(d.token_activity)}
                </>
              ) : (
                <Typography>{t("采集暂不可用")}</Typography>
              )}
              {!service && (
                <Typography variant="body2">
                  {t("有效客户端会话")} · {d.active_sessions ?? "—"}
                </Typography>
              )}
              <Typography variant="caption" color="text.secondary">
                {t(
                  "仅统计通过客户端校验的请求。等待和退避单列，重启后从头计数。",
                )}
              </Typography>
            </Stack>
          )}
          {configuration && (
            <Copyable value={JSON.stringify(configuration, null, 2)} />
          )}
          {d.checks.map((check) => (
            <Alert
              key={check.code}
              severity={check.passed ? "success" : "warning"}
            >
              {check.passed
                ? checkText(check.code)
                : t("检查未通过：{{0}}", { "0": checkText(check.code) })}
              {!check.passed && (
                <Typography variant="body2">{remedy(check.code)}</Typography>
              )}
            </Alert>
          ))}
          {browser && (
            <>
              <Typography variant="body2">
                {t(
                  "回调必须与登记地址完全一致。state、nonce 和 PKCE verifier 应由接入应用逐次生成并绑定本次登录。",
                )}
              </Typography>
              <Typography variant="body2">
                {t(
                  "缺少访问资格时，请先在应用成员页面授予测试账号资格；授权不会自动添加成员。",
                )}
              </Typography>
            </>
          )}
          <Button component={RouterLink} to={`/dashboard/apps/${d.app.id}`}>
            {t(canManage ? "返回应用修改配置" : "返回应用详情")}
          </Button>
        </Stack>
      </Panel>
      {extended && c && (device || service) && (
        <GrantGuide device={device} confidential={c.type === "confidential"} />
      )}
      {c && browser && (
        <Panel
          title={t(canManage ? "3. 运行授权与令牌诊断" : "运行授权与令牌诊断")}
        >
          <Stack spacing={2}>
            <Alert severity="info">
              {t(
                "这是认证中心内部诊断。通过后仍需在业务应用验证真实回调、Cookie 和退出流程；不能替代业务应用验收。",
              )}
            </Alert>
            <Typography>
              {t(
                "请将此地址额外登记到所选客户端的回调列表，诊断完成后可移除：",
              )}
            </Typography>
            <Copyable value={d.callback_uri} />
            {!d.app.system && tenants.length === 0 ? (
              <>
                <Alert severity="warning">
                  {t(
                    "暂无可用空间。请检查测试账号的应用资格、组织成员身份及组织应用准入。诊断不会开通权限。",
                  )}
                </Alert>
                <Stack direction="row" sx={{ flexWrap: "wrap" }}>
                  {can(d.layout, "apps.members.read", d.app.id) && (
                    <Button
                      component={RouterLink}
                      to={`/dashboard/apps/${d.app.id}/members`}
                    >
                      {t("检查应用成员")}
                    </Button>
                  )}
                  {isSuper(d.layout) && (
                    <Button component={RouterLink} to="/dashboard/tenants">
                      {t("检查组织准入")}
                    </Button>
                  )}
                </Stack>
              </>
            ) : !d.test_ready ? (
              <>
                {!d.app.system && (
                  <TextField
                    select
                    required
                    label={t("诊断空间")}
                    value={selected?.id ?? ""}
                    disabled={submitting}
                    onChange={(event) => setChosen(event.target.value)}
                    helperText={!selected && t("请选择要验证的空间。")}
                  >
                    {tenants.map((tenant) => (
                      <MenuItem
                        key={tenant.id}
                        value={tenant.id}
                        sx={{ whiteSpace: "normal", overflowWrap: "anywhere" }}
                      >
                        {workspace(tenant)}
                      </MenuItem>
                    ))}
                  </TextField>
                )}
                <FieldsForm
                  key={`${c.id}:${selected?.id ?? ""}`}
                  fields={[]}
                  disabled={
                    revalidator.state !== "idle" || (!d.app.system && !selected)
                  }
                  onBusyChange={setSubmitting}
                  label={t("开始测试登录")}
                  submit={() =>
                    diagnose({
                      action: "start",
                      client_id: c.id,
                      ...(selected && { tenant_id: selected.id }),
                    })
                  }
                />
              </>
            ) : (
              <>
                <Alert severity="success" sx={{ overflowWrap: "anywhere" }}>
                  {tested && <Typography>{workspace(tested)}</Typography>}
                  {t(
                    "授权回调已收到。继续兑换令牌并验证签名；客户端密钥不会保存。",
                  )}
                </Alert>
                <FieldsForm
                  key={d.test}
                  disabled={revalidator.state !== "idle"}
                  fields={
                    c.type === "public"
                      ? []
                      : [
                          {
                            name: "client_secret",
                            autoComplete: "off",
                            label: t("客户端密钥"),
                            type: "password",
                            required: true,
                          },
                        ]
                  }
                  label={t("兑换并验证令牌")}
                  submit={(v) =>
                    diagnose({
                      ...v,
                      action: "finish",
                      client_id: c.id,
                      test: d.test,
                    })
                  }
                />
              </>
            )}
            <Typography variant="caption">
              {t(
                "诊断有效期为 10 分钟，绑定当前账号和会话。不会显示令牌，也不会保留可用的测试刷新令牌。",
              )}
            </Typography>
          </Stack>
        </Panel>
      )}
      <Panel title={t("接入排查清单")}>
        <Stack spacing={1}>
          <Typography>
            {t("invalid_redirect_uri：检查协议、域名、端口、路径和末尾斜杠。")}
          </Typography>
          <Typography>
            {t(
              "invalid_client：核对客户端类型、密钥和认证方式，不要同时发送 Basic 和表单密钥。",
            )}
          </Typography>
          <Typography>
            {t(
              "invalid_grant：重新发起授权；授权码只能使用一次，并须匹配原回调和 PKCE verifier。",
            )}
          </Typography>
          <Typography>
            {t(
              "invalid_scope / access_denied：检查允许范围、应用成员资格和应用启用状态。",
            )}
          </Typography>
          <Typography>
            {t(
              "业务服务每次受保护请求应在线校验令牌；503 保留会话并提示稍后重试，失效令牌才清除登录态。",
            )}
          </Typography>
        </Stack>
      </Panel>
    </>
  );
}
