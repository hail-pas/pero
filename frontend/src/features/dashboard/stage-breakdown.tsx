import { Typography } from "@mui/material";
import type { StageReport } from "@/api/contracts";
import { t } from "@/i18n";

const reasons = {
  rejected: "认证拒绝",
  restricted: "准入限制",
  rate_limited: "限流",
  dependency: "依赖故障",
  expired: "过期或超时",
  cancelled: "用户取消",
  unknown: "未知结果",
  pending: "等待设备确认",
  slow_down: "设备退避",
} as const;
export function breakdown(row: StageReport) {
  const values = (Object.keys(reasons) as (keyof typeof reasons)[]).filter(
    (key) => row[key] > 0,
  );
  return values.length
    ? values.map((k) => (
        <Typography key={k} component="div" variant="body2">
          {t(reasons[k])} · {row[k]}
        </Typography>
      ))
    : "—";
}
