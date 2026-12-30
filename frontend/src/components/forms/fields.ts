import { errorText } from "@/api/client";
import { t } from "@/i18n";
import type { Field } from "./fields-form";

export function dateRangeFields(from = "开始时间", to = "结束时间"): Field[] {
  return [
    { name: "from", label: from, type: "datetime-local" },
    {
      name: "to",
      label: to,
      type: "datetime-local",
      validate: (end, { from }) =>
        from && end && String(from) > String(end)
          ? "结束时间不能早于开始时间。"
          : undefined,
    },
  ];
}

export function newPasswordFields(hint?: string): Field[] {
  return [
    {
      name: "new_password",
      label: t("新密码"),
      type: "password",
      required: true,
      autoComplete: "new-password",
      hint,
    },
    {
      name: "confirm_password",
      label: t("确认新密码"),
      type: "password",
      required: true,
      autoComplete: "new-password",
      validate: (value, values) =>
        value && value !== values.new_password
          ? t("两次输入的密码不一致")
          : undefined,
    },
  ];
}

export const usernameField: Field = {
  name: "username",
  label: "用户名",
  required: true,
  autoComplete: "username",
  hint: "使用 3–64 个字符，可包含英文字母、数字、下划线和连字符。",
  validate: (value) => {
    const username = String(value ?? "").trim();
    if (/[^a-zA-Z0-9_-]/.test(username))
      return () => errorText("username_chars_invalid");
    if (username.length < 3 || username.length > 64)
      return () => errorText("username_length_invalid");
  },
};

export const exactUsernameField: Field = {
  ...usernameField,
  label: "完整用户名",
  autoComplete: "off",
  hint: undefined,
};

export const textField = (
  name: string,
  label: string,
  required = false,
): Field => ({
  name,
  label,
  required,
});

export const phoneField: Field = {
  name: "phone",
  label: "手机号",
  type: "tel",
};
export const userFields: Field[] = [
  { ...textField("username", "用户名", true), group: "基本信息" },
  { ...textField("nickname", "昵称"), group: "基本信息" },
  { ...textField("email", "邮箱"), group: "联系方式", type: "email" },
  { ...phoneField, group: "联系方式" },
  {
    ...textField("avatar_url", "头像 URL"),
    group: "基本信息",
    type: "url",
    span: "full",
  },
];
