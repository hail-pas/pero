import type { Values } from "@/api/contracts";
import type { Field } from "@/components/forms/fields-form";

const needsInvitationEmail = (values: Values) =>
  values.delivery !== "account_link";
export const invitationEmailField: Field = {
  name: "email",
  label: "邀请邮箱",
  type: "email",
  required: true,
  visibleWhen: needsInvitationEmail,
};
const invitationDeliveryField: Field = {
  name: "delivery",
  label: "交付方式",
  default: "email",
  span: "full",
  options: [
    ["email", "通过邮件发送"],
    ["manual", "手动分享链接（指定邮箱）"],
    ["account_link", "手动分享开户链接"],
  ],
};
const invitationTargetFields = ["delivery", "email"];

function needsInvitationException(values: Values, domains: string[]) {
  if (!domains.length) return false;
  if (!needsInvitationEmail(values)) return true;
  const domain = String(values.email ?? "")
    .trim()
    .match(/^[^\s@]+@(\[[a-f\d:.]+\]|[^\s@:/\\?#%]+)$/i)?.[1];
  if (!domain) return false;
  try {
    return !domains.includes(new URL(`https://${domain}`).hostname);
  } catch {
    return false;
  }
}

export function invitationExceptionFields(
  domains: string[],
  accountLink = false,
): Field[] {
  const visible = (values: Values) =>
    accountLink
      ? domains.length > 0
      : needsInvitationException(values, domains);
  return [
    {
      name: "account_link_exception_notice",
      label: "此链接不绑定邮箱，需勾选域名例外并填写理由才能签发。",
      type: "notice",
      visibleWhen: (values) =>
        visible(values) && (accountLink || !needsInvitationEmail(values)),
    },
    {
      name: "domain_exception",
      label: "允许此邀请超出域名限制",
      type: "checkbox",
      visibleWhen: visible,
      clearOnChange: invitationTargetFields,
      validate: (value) =>
        !value ? "请勾选域名例外后再创建邀请。" : undefined,
    },
    {
      name: "reason",
      label: accountLink && !domains.length ? "邀请说明" : "域名例外理由",
      visibleWhen: accountLink ? undefined : visible,
      requiredWhen: visible,
      clearOnChange: invitationTargetFields,
    },
  ];
}

export function invitationFields(domains: string[]): Field[] {
  return [
    invitationDeliveryField,
    invitationEmailField,
    ...invitationExceptionFields(domains),
    {
      name: "invitation_note",
      label: "邀请说明",
      visibleWhen: (values) => !needsInvitationException(values, domains),
    },
  ];
}

export function invitationValues(values: Values, domains: string[]): Values {
  const exception = needsInvitationException(values, domains);
  return {
    delivery: values.delivery,
    email: needsInvitationEmail(values) ? values.email : undefined,
    domain_exception: exception ? values.domain_exception : undefined,
    reason: exception ? values.reason : values.invitation_note,
  };
}

export function invitationEmails(value: string) {
  return [
    ...new Set(
      value
        .split(/[\n,，]/)
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean),
    ),
  ];
}
