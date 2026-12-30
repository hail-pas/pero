import { t, useLocale } from "@/i18n";
import { lower } from "@/shared/format";
import { Label } from "./label";

const statusMap: Record<
  string,
  { label: string; color: "success" | "warning" | "info" | "error" | "default" }
> = {
  active: { label: "已启用", color: "success" },
  enabled: { label: "已启用", color: "success" },
  true: { label: "已启用", color: "success" },
  locked: { label: "已锁定", color: "warning" },
  pending: { label: "待处理", color: "warning" },
  pending_approval: { label: "待审批", color: "warning" },
  pending_verification: { label: "待验证", color: "warning" },
  ready: { label: "待完成", color: "info" },
  completed: { label: "已完成", color: "success" },
  accepted: { label: "已加入", color: "success" },
  approved: { label: "已批准", color: "success" },
  rejected: { label: "已拒绝", color: "error" },
  withdrawn: { label: "已撤回", color: "default" },
  closed: { label: "申请已关闭", color: "default" },
  blocked: { label: "组织已停用", color: "warning" },
  disabled: { label: "已停用", color: "default" },
  false: { label: "已停用", color: "default" },
  expired: { label: "已过期", color: "default" },
  deleted: { label: "已删除", color: "error" },
  revoked: { label: "已撤销", color: "error" },
};

export function Status({ value, label }: { value: unknown; label?: string }) {
  useLocale();
  const key = lower(value);
  if (Object.hasOwn(statusMap, key)) {
    const status = statusMap[key];
    return (
      <Label
        color={status.color}
        sx={{
          borderRadius: 4,
          px: 1.1,
          "&::before": {
            content: '""',
            width: 6,
            height: 6,
            borderRadius: "50%",
            bgcolor: "currentColor",
          },
        }}
      >
        {label ?? t(status.label)}
      </Label>
    );
  }
  return <Label>{label ?? t("未知状态")}</Label>;
}
