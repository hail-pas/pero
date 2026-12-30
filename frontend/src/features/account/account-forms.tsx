import { Alert } from "@mui/material";
import { useLocation, useNavigate } from "react-router-dom";
import type { ViewDataMap } from "@/api/contracts";
import { newPasswordFields } from "@/components/forms/fields";
import { FieldsForm } from "@/components/forms/fields-form";
import { Heading, Panel } from "@/components/page";
import { t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";

export function ChangePassword({
  data,
  mutate,
  follow,
}: {
  data: ViewDataMap["ChangePasswordView"];
  mutate: Actions["mutate"];
  follow: (target: string) => void;
}) {
  useLocale();
  const { pathname: path } = useLocation();
  return (
    <>
      <Heading
        title={t("账户安全")}
        description={t("管理登录密码，保护你的账户。")}
      />
      <Panel title={data.has_password ? t("修改密码") : t("设置本地密码")}>
        <Alert severity="info" sx={{ mb: 3 }}>
          {t("保存新密码后，所有登录会话将退出，你需要重新登录。")}
        </Alert>
        <FieldsForm
          fields={[
            ...(data.has_password
              ? [
                  {
                    name: "old_password",
                    autoComplete: "current-password",
                    label: t("当前密码"),
                    type: "password",
                    required: true,
                  },
                ]
              : []),
            ...newPasswordFields(),
          ]}
          submit={(values) =>
            mutate(path, values, () => follow("/account/login"))
          }
        />
      </Panel>
    </>
  );
}

export function VerifyContact({
  data,
  mutate,
}: {
  data: ViewDataMap["VerifyContactView"];
  mutate: Actions["mutate"];
}) {
  useLocale();
  const navigate = useNavigate();
  return (
    <>
      <Heading
        title={t("验证联系方式")}
        description={t("验证码已发送至 {{0}}", { "0": data.masked_value })}
      />
      <Panel title={t("输入验证码")}>
        <FieldsForm
          fields={[{ name: "code", label: t("验证码"), required: true }]}
          submit={(values) =>
            mutate(
              "/account/profile/verify-contact",
              { ...values, nonce: data.nonce },
              () => navigate("/account/profile"),
            )
          }
          label={t("确认验证")}
        />
      </Panel>
    </>
  );
}
