import { t } from "@/i18n";

export function admissionStatus(status: string) {
  const labels: Record<string, string> = {
    pending_verification: t("待验证联系方式"),
    pending_approval: t("待审批"),
    ready: t("待完成"),
    completed: t("已完成"),
    rejected: t("已拒绝"),
    revoked: t("已撤销"),
    expired: t("已过期"),
    active: t("可访问"),
    disabled: t("已停用"),
  };
  return labels[status] || t("未知状态");
}
