import { Stack, Typography } from "@mui/material";
import type { AccessSummary } from "@/api/contracts";
import { t } from "@/i18n";
import { accessExpiry } from "./expiry";

export function Sources({ access: a }: { access?: AccessSummary | null }) {
  if (!a) return <>—</>;
  return (
    <Stack sx={{ gap: 0.25 }}>
      {a.origin === "blocked" && (
        <Typography variant="body2">
          {a.groups.length ? t("解除禁止后恢复以下组授权") : t("已禁止")}
        </Typography>
      )}
      {a.direct && (
        <Typography variant="body2">
          {t("直接授权")} · {accessExpiry(a.direct_until)}
        </Typography>
      )}
      {a.groups.map((g, i) => (
        <Typography key={i} variant="body2">
          {g.name ?? t("用户组")} · {accessExpiry(g.until)}
        </Typography>
      ))}
      {a.organization && (
        <Typography variant="caption">{t("组织自动准入")}</Typography>
      )}
      {a.origin === "none" && (
        <Typography variant="caption">{t("无有效来源")}</Typography>
      )}
      {a.origin === "explicit" && (a.direct || a.groups.length > 0) && (
        <Typography variant="caption" color="text.secondary">
          {t("显式访问期限")} · {accessExpiry(a.until)}
        </Typography>
      )}
    </Stack>
  );
}
