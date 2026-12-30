import type { Values } from "@/api/contracts";
import { textField } from "@/components/forms/fields";
import type { Field } from "@/components/forms/fields-form";
import { hasOpenid } from "@/features/applications/fields";

const oidcOnly = (values: Values) => values.kind === "oidc";
const enabledProvider = (values: Values) => Boolean(values.enabled);
export const providerFields: Field[] = [
  {
    ...textField("code", "提供方标识", true),
    group: "基本信息",
    hint: "用于区分登录渠道和生成回调地址，例如 google 或 microsoft；创建后不可修改。",
  },
  {
    ...textField("name", "显示名称", true),
    group: "基本信息",
    hint: "用户在登录页看到的名称，例如“公司 Microsoft 账号”。",
  },
  {
    name: "kind",
    label: "协议类型",
    group: "基本信息",
    presetAdvanced: true,
    options: [
      ["oidc", "OpenID Connect"],
      ["oauth2", "OAuth 2.0"],
      ["wechat", "微信"],
    ],
    default: "oidc",
    hint: "按服务商接入文档选择；使用预设时已自动选好，创建后不可修改。",
  },
  {
    ...textField("client_id", "Client ID"),
    group: "协议配置",
    requiredWhen: enabledProvider,
    hint: "从服务商应用控制台复制应用 ID；微信对应 AppID。启用登录前必须填写。",
  },
  {
    ...textField("client_secret", "Client Secret"),
    group: "协议配置",
    type: "password",
    hint: "从服务商应用控制台复制密钥，微信对应 AppSecret；是否必填以服务商要求为准，编辑时留空保留原密钥。",
  },
  {
    ...textField("issuer", "Issuer"),
    group: "协议配置",
    visibleWhen: oidcOnly,
    requiredWhen: (values) => oidcOnly(values) && enabledProvider(values),
    presetAdvanced: true,
    hint: "OIDC 身份签发者的完整地址，须与服务商元数据中的 issuer 一致，启用 OIDC 时必填。",
  },
  {
    ...textField("authorization_endpoint", "授权端点"),
    group: "协议配置",
    requiredWhen: enabledProvider,
    presetAdvanced: true,
    hint: "浏览器跳转到服务商登录和授权的地址；预设已填好，自定义接入请查阅服务商文档。",
  },
  {
    ...textField("token_endpoint", "令牌端点"),
    group: "协议配置",
    requiredWhen: enabledProvider,
    presetAdvanced: true,
    hint: "服务器用授权码换取令牌的地址，由服务商提供。",
  },
  {
    ...textField("userinfo_endpoint", "UserInfo 端点"),
    group: "协议配置",
    requiredWhen: enabledProvider,
    presetAdvanced: true,
    hint: "获取登录用户身份和资料的接口地址，启用登录前必须填写。",
  },
  {
    ...textField("jwks_uri", "JWKS URI"),
    group: "协议配置",
    visibleWhen: oidcOnly,
    requiredWhen: enabledProvider,
    presetAdvanced: true,
    hint: "服务商公布 ID Token 验签公钥的地址，仅 OIDC 需要，启用 OIDC 时必填。",
  },
  {
    ...textField("scopes", "权限范围"),
    group: "协议配置",
    validate: (_, values) =>
      enabledProvider(values) && oidcOnly(values) && !hasOpenid(values)
        ? "启用 OIDC 时，权限范围必须包含 openid。"
        : undefined,
    default: "openid,profile,email",
    presetAdvanced: true,
    hint: "申请读取的用户资料权限，以英文逗号分隔。OIDC 必须包含 openid，微信网站扫码登录使用 snsapi_login。",
  },
  {
    name: "allow_registration",
    label: "允许此身份源参与注册",
    group: "账户策略",
    type: "checkbox",
    hint: "允许新用户通过此渠道注册，仍受系统和应用注册策略限制；关闭后仅供已有账号登录或绑定。",
  },
  {
    name: "enabled",
    label: "启用此身份提供方",
    group: "账户策略",
    type: "checkbox",
    default: true,
    hint: "开启后会出现在登录页；暂未填齐配置时可关闭，先保存为草稿。",
  },
  {
    ...textField("icon", "图标"),
    group: "高级选项",
    advanced: true,
    options: [
      ["", "默认图标"],
      ...[
        "google",
        "github",
        "gitlab",
        "microsoft",
        "wechat",
        "oidc",
        "oauth2",
      ].map((icon) => [icon, icon]),
    ],
    hint: "可选，登录按钮使用的图标；留空使用通用图标。",
  },
  {
    ...textField("settings", "扩展配置 JSON"),
    group: "高级选项",
    multiline: true,
    default: "{}",
    advanced: true,
    visibleWhen: (values) => values.kind !== "wechat",
    hint: "可选，通常保留 {}。例如 GitHub 可设置 emails_endpoint 获取邮箱；预设已包含所需配置。",
  },
];

export const keyFields: Field[] = [
  { ...textField("kid", "Key ID", true), group: "密钥信息" },
  {
    name: "algorithm",
    label: "签名算法",
    group: "密钥信息",
    options: ["RS256"].map((x) => [x, x]),
    default: "RS256",
  },
  {
    ...textField("public_key_pem", "公钥 PEM", true),
    group: "密钥材料",
    multiline: true,
    span: "full",
  },
  {
    ...textField("private_key_pem", "私钥 PEM"),
    group: "密钥材料",
    multiline: true,
    span: "full",
  },
  {
    ...textField("certificate_pem", "证书 PEM"),
    group: "密钥材料",
    multiline: true,
    span: "full",
  },
  {
    name: "not_before",
    label: "生效时间",
    group: "有效期与状态",
    hint: "RFC 3339，例如 2026-10-22T00:00:00Z",
  },
  {
    name: "expires_at",
    label: "过期时间",
    group: "有效期与状态",
    hint: "RFC 3339；可留空",
  },
  {
    name: "active",
    label: "立即激活",
    group: "有效期与状态",
    type: "checkbox",
  },
];
