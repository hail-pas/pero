import { RequestError } from "@/api/client";
import type { Values, ClientSummary, PortalCategory } from "@/api/contracts";
import { textField } from "@/components/forms/fields";
import type { Field, FieldOptions } from "@/components/forms/fields-form";

function isPositiveInt32(value: number) {
  return Number.isInteger(value) && value > 0 && value <= 2147483647;
}

const positiveInteger = (value: Values[string]) => {
  return isPositiveInt32(Number(value)) ? undefined : "请输入有效的正整数";
};
export const hasOpenid = (values: Values) =>
  String(values.scopes ?? "")
    .split(",")
    .map((scope) => scope.trim())
    .includes("openid");
const organizationMode = (values: Values) =>
  values.tenant_mode === "organization" || values.tenant_mode === "both";

function categoryOptions(
  categories: PortalCategory[] = [],
  current?: Values[string],
): FieldOptions {
  const options: FieldOptions = [["", "未分类"]];
  for (const { id, name } of categories) options.push([id, () => name]);
  if (current && !categories.some((c) => c.id === current))
    options.push([String(current), "原分类已停用（保留关联）", true]);
  return options;
}
export const appFields = (
  categories: PortalCategory[],
  current: Values[string],
  labelAction: React.ReactNode,
): Field[] => [
  {
    ...textField("code", "应用标识", true),
    hint: "用于生成回调地址和区分应用，创建后不可修改。",
  },
  {
    ...textField("name", "应用名称", true),
    validate: (value) =>
      Array.from(String(value).trim()).length > 512
        ? "应用名称不能超过 512 个字符。"
        : undefined,
  },
  {
    name: "category_id",
    label: "应用分类",
    labelAction,
    span: "full",
    options: categoryOptions(categories, current),
  },
  { ...textField("homepage_url", "应用主页"), span: "full" },
  { ...textField("logo_url", "Logo URL"), span: "full" },
  { ...textField("description", "应用说明"), multiline: true },
  {
    name: "session_limit_mode",
    label: "设备登录限制",
    group: "登录与访问",
    required: true,
    default: "limited",
    options: [
      ["unlimited", "关闭限制"],
      ["limited", "限制设备数量"],
    ],
    hint: "关闭限制后，同一账号可在任意数量设备上登录；限制模式会按应用维度保留最新会话。",
  },
  {
    name: "max_sessions",
    label: "最大登录设备数",
    group: "登录与访问",
    type: "number",
    required: true,
    default: 1,
    min: 1,
    step: 1,
    visibleWhen: (values) => values.session_limit_mode === "limited",
    requiredWhen: (values) => values.session_limit_mode === "limited",
    validate: positiveInteger,
    hint: "达到上限后，确认登录将退出最早的设备。减少额度会保留最新设备。",
  },
  {
    name: "tenant_mode",
    label: "租户模式",
    group: "登录与访问",
    required: true,
    options: [
      ["personal", "个人空间"],
      ["organization", "组织空间"],
      ["both", "个人及组织"],
    ],
    hint: "个人空间仅允许个人身份访问；组织空间仅限组织成员；个人及组织允许两种工作空间。选择后会展开组织准入设置。",
  },
  {
    name: "organization_access",
    label: "组织准入规则",
    group: "组织设置",
    required: true,
    options: [
      ["open", "所有符合条件的组织"],
      ["restricted", "仅明确授权的组织"],
    ],
    default: "open",
    visibleWhen: organizationMode,
    requiredWhen: organizationMode,
    hint: "仅控制组织是否能进入该应用，业务角色与数据权限仍由业务系统管理。",
  },
  {
    name: "organization_auto_access",
    label: "组织成员首次登录自动开通应用资格",
    group: "组织设置",
    type: "checkbox",
    default: false,
    visibleWhen: organizationMode,
    hint: "仅对有效组织成员生效；不会赋予个人空间访问资格。管理员明确撤销的用户仍需人工恢复。",
  },
];

export function appValues(values: Values, original: Values): Values {
  const { session_limit_mode, max_sessions, ...rest } = values;
  const unlimited = session_limit_mode === "unlimited";
  const limit = unlimited ? 0 : Number(max_sessions);
  if (!unlimited && !isPositiveInt32(limit))
    throw new RequestError("invalid_limited_sessions");
  // Do not overwrite a concurrent category change when the user only edited app details.
  if (rest.category_id === (original.category_id ?? ""))
    delete rest.category_id;
  return {
    ...rest,
    max_sessions: limit,
    portal_revision: original.portal_revision,
  };
}

export const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code";
const browserGrant = "authorization_code,refresh_token";
const browserScopes = "openid,profile,email";
const userTokenTtl = 7200;
const serviceDefaults = {
  client_type: "confidential",
  scopes: "",
  require_pkce: false,
  access_token_ttl: 300,
};

export function recommendedClient(type: string, callback: string): Values {
  if (type === "service")
    return { ...serviceDefaults, grant_types: "client_credentials" };
  if (type === "device")
    return {
      client_type: "public",
      grant_types: `${deviceGrant},refresh_token`,
      scopes: "openid",
      require_pkce: false,
    };
  return {
    client_type: type,
    require_pkce: true,
    scopes: browserScopes,
    grant_types: browserGrant,
    redirect_uris: callback,
  };
}

const codeGrant = (v: Values) =>
  String(v.grant_types ?? "")
    .split(",")
    .some((g) => g.trim() === "authorization_code");
const machineGrant = (v: Values) => v.grant_types === "client_credentials";

function grantChanges(grant: Values[string], previous: Values): Values {
  const changes: Values = codeGrant({ grant_types: grant })
    ? { require_pkce: true }
    : {
        login_uri: "",
        redirect_uris: "",
        post_logout_redirect_uris: "",
        require_pkce: false,
      };
  if (grant === "client_credentials")
    return {
      ...changes,
      ...serviceDefaults,
      service_introspection_enabled: false,
    };
  if (machineGrant(previous))
    return {
      ...changes,
      scopes: "openid,profile",
      access_token_ttl: userTokenTtl,
    };
  return changes;
}

const clientFields: Field[] = [
  {
    ...textField("login_uri", "Login URI"),
    visibleWhen: codeGrant,
    group: "基本信息",
    span: "full",
  },
  {
    ...textField("identifier", "Client ID", true),
    autoComplete: "username",
    group: "基本信息",
  },
  { ...textField("name", "客户端名称"), group: "基本信息" },
  {
    name: "client_type",
    label: "客户端类型",
    disabledWhen: machineGrant,
    relatedChanges: (value, previous) =>
      value === "public" && "service_introspection_enabled" in previous
        ? { service_introspection_enabled: false }
        : {},
    group: "基本信息",
    options: [
      ["confidential", "机密客户端"],
      ["public", "公开客户端"],
    ],
    default: "confidential",
    hint: "机密客户端由服务端保管密钥；公开客户端（SPA、移动应用）不使用密钥，必须配合 PKCE。",
  },
  {
    ...textField("redirect_uris", "回调地址"),
    requiredWhen: codeGrant,
    visibleWhen: codeGrant,
    group: "授权配置",
    multiline: true,
    span: "full",
    hint: "每行一个完整 URI。公开客户端可将自己控制的域名倒写为私有 Scheme，例如 com.example.app:/callback。",
  },
  {
    ...textField("post_logout_redirect_uris", "退出回调地址"),
    visibleWhen: codeGrant,
    group: "授权配置",
    multiline: true,
    span: "full",
    hint: "每行一个完整 URI。公开客户端可将自己控制的域名倒写为私有 Scheme，例如 com.example.app:/callback。",
  },
  {
    name: "machine_notice",
    type: "notice",
    group: "授权配置",
    label:
      "服务调用仅限机密客户端。填写以 svc. 开头的权限，令牌有效期为 60 到 900 秒。",
    visibleWhen: machineGrant,
  },
  {
    ...textField("scopes", "权限范围"),
    requiredWhen: machineGrant,
    group: "授权配置",
    default: browserScopes,
  },
  {
    name: "grant_types",
    label: "授权类型",
    relatedChanges: grantChanges,
    options: [
      [browserGrant, "授权码与刷新令牌"],
      ["authorization_code", "授权码"],
      [`${deviceGrant},refresh_token`, "设备授权与刷新令牌"],
      [deviceGrant, "设备授权"],
      [
        `authorization_code,${deviceGrant},refresh_token`,
        "授权码、设备授权与刷新令牌",
      ],
      [`authorization_code,${deviceGrant}`, "授权码与设备授权"],
      ["client_credentials", "服务调用"],
    ],
    group: "授权配置",
    default: browserGrant,
  },
  {
    name: "service_introspection_enabled",
    label: "允许校验本应用服务令牌",
    group: "授权配置",
    type: "checkbox",
    visibleWhen: (v) => !machineGrant(v) && v.client_type === "confidential",
  },
  {
    name: "require_pkce",
    label: "要求 PKCE",
    group: "授权配置",
    type: "checkbox",
    default: true,
    visibleWhen: (values) =>
      codeGrant(values) && values.client_type !== "public",
  },
  {
    name: "access_token_ttl",
    label: "Access Token 有效期（秒）",
    group: "令牌有效期",
    type: "number",
    default: userTokenTtl,
    min: 1,
    step: 1,
    validate: positiveInteger,
  },
  {
    name: "refresh_token_ttl",
    visibleWhen: (v) => String(v.grant_types).includes("refresh_token"),
    label: "Refresh Token 有效期（秒）",
    group: "令牌有效期",
    type: "number",
    default: 2592000,
    min: 1,
    step: 1,
    validate: positiveInteger,
  },
  {
    name: "id_token_ttl",
    label: "ID Token 有效期（秒）",
    group: "令牌有效期",
    type: "number",
    default: 7200,
    min: 1,
    step: 1,
    validate: positiveInteger,
    visibleWhen: hasOpenid,
    hint: "仅在权限范围包含 openid 时签发 ID Token。",
  },
];
// Keep both creation entry points and the edit form aligned with client policy.
export function clientFieldsFor(
  superAdmin: boolean,
  system: boolean,
  client?: ClientSummary,
): Field[] {
  const service = client?.purpose === "service";
  const canCreateService = !client && superAdmin && !system;
  return clientFields
    .filter((field) => {
      if (field.name === "identifier") return !client;
      if (field.name === "service_introspection_enabled")
        return superAdmin && !system && !service;
      return true;
    })
    .map((field) => {
      if (
        client?.account_sync_enabled &&
        !superAdmin &&
        (field.name === "scopes" || field.name === "client_type")
      )
        return {
          ...field,
          disabled: true,
          hint: "账户同步已启用，请由超级管理员调整类型和 scope。",
        };
      if (field.name !== "grant_types" || !Array.isArray(field.options))
        return field;
      const options = field.options.filter(([grant]) => {
        if (grant === "client_credentials") return service || canCreateService;
        return !service && !(system && grant.includes("device_code"));
      });
      return {
        ...field,
        options,
        required: true,
        disabled: service,
        default: client ? "" : field.default,
      };
    });
}
