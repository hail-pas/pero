import { textField } from "@/components/forms/fields";
import type { Field } from "@/components/forms/fields-form";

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
