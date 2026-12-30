import CheckCircleRounded from "@mui/icons-material/CheckCircleRounded";
import { Stack, Typography } from "@mui/material";
import { t } from "@/i18n";

export function AuthorizationScopes({ scopes }: { scopes: string[] }) {
  const labels = new Map([
    ["openid", t("确认你的身份")],
    ["profile", t("读取基本资料")],
    ["email", t("读取邮箱信息")],
    ["phone", t("读取手机号")],
    ["tenant.manage", t("代表你管理组织和成员")],
  ]);
  return (
    <Stack spacing={1}>
      {scopes.map((scope) => (
        <Stack direction="row" spacing={1} key={scope}>
          <CheckCircleRounded color="primary" fontSize="small" />
          <Typography sx={{ overflowWrap: "anywhere" }}>
            {labels.get(scope) ?? scope}
          </Typography>
        </Stack>
      ))}
    </Stack>
  );
}
