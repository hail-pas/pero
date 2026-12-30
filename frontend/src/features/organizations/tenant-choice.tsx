import { Box, Button, Stack, Typography } from "@mui/material";
import { Link as RouterLink } from "react-router-dom";
import type { ViewDataMap } from "@/api/contracts";
import { AuthLayout } from "@/components/auth-layout";
import { Heading } from "@/components/page";
import { t, useLocale } from "@/i18n";
import { workspaceName } from "./labels";

export function TenantChoice({
  data,
}: {
  data: ViewDataMap["TenantChoiceView"];
}) {
  useLocale();
  return (
    <AuthLayout>
      <Heading
        title={t("选择工作空间")}
        description={t("本次授权将限定在选择的个人或组织空间内。")}
      />
      <Box component="form" method="post" action="/oauth2/authorize/tenant">
        <input type="hidden" name="csrf_token" value={data.csrf_token} />
        <input type="hidden" name="token" value={data.token} />
        <Stack spacing={1.5}>
          {data.choices.length === 0 ? (
            <Typography color="text.secondary">
              {t(
                "当前没有可访问的工作空间。请先加入一个允许使用此应用的组织，或联系管理员开通准入。",
              )}
            </Typography>
          ) : (
            data.choices.map((option) => (
              <Button
                fullWidth
                key={option.id}
                variant="outlined"
                type="submit"
                name="tenant_id"
                value={option.id}
                sx={{ overflowWrap: "anywhere" }}
              >
                {workspaceName(option)}
                {option.kind === "organization" && ` · ${t("组织")}`}
              </Button>
            ))
          )}
        </Stack>
      </Box>
      {data.choices.length === 0 && (
        <Button component={RouterLink} to="/account/tenants" sx={{ mt: 2 }}>
          {t("管理我的组织")}
        </Button>
      )}
    </AuthLayout>
  );
}
