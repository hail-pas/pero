import { Button } from "@mui/material";
import type { Delivery } from "@/api/contracts";
import { Label } from "@/components/label";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { date } from "@/shared/format";

export const statuses: Record<
  string,
  [string, "success" | "info" | "warning" | "default"]
> = {
  queued: ["待投递", "info"],
  retrying: ["重试中", "warning"],
  delivered: ["发送服务已接收", "success"],
  expired: ["已过期", "default"],
  cancelled: ["已取消", "default"],
};
const errors: Record<string, string> = {
  smtp_delivery_failed: "SMTP 投递失败",
  notification_disabled: "发送渠道未配置",
  http_error: "发送服务拒绝请求",
  transport_error: "发送服务连接失败",
  timeout: "发送请求超时",
  invalid_payload: "通知内容格式不正确",
  invalid_recipient: "收件地址无效",
  invalid_message: "无法生成通知内容",
  smtp_invalid_from: "SMTP 发件地址无效",
  smtp_invalid_configuration: "SMTP 配置无效",
  smtp_not_configured: "SMTP 未配置",
  smtp_invalid_security: "SMTP 加密方式无效",
  smtp_missing_password: "SMTP 缺少认证密码",
  sms_invalid_configuration: "短信服务配置无效",
  sms_not_configured: "短信服务未配置",
  invalid_endpoint: "通知回调地址无效",
  database_error: "无法读取发送所需的数据",
  signing_unavailable: "通知签名暂不可用",
  delivery_failed: "通知投递失败",
};
export const kinds: Record<string, string> = {
  verify_contact: "联系方式验证",
  reset_password: "密码重置",
  mfa_enabled: "启用双重验证",
  mfa_changed: "更换双重验证",
  mfa_recovery: "双重验证恢复",
  new_login: "登录成功提醒",
  password_changed: "密码已变更",
  password_reset_completed: "密码恢复已完成",
  admin_password_reset: "管理员重置密码",
  contact_changed: "联系方式已变更",
  identity_linked: "第三方身份已绑定",
  identity_unlinked: "第三方身份已解绑",
  enrollment: "注册与邀请",
  enrollment_rejected: "申请已拒绝",
  tenant_invitation: "组织邀请",
  app_access_expiring: "应用访问即将到期",
  sessions_revoked: "登录会话已撤销",
  "sync.requested": "请求同步",
  "membership.granted": "已授予应用访问资格",
  "membership.revoked": "已撤销应用访问资格",
  "account.updated": "账户资料已更新",
  "account.status_changed": "账户状态已变更",
  "account.deleted": "账户已注销",
  "tenant.membership.changed": "租户成员资格已变更",
};

export function deliveryError(code: string | null) {
  if (!code) return "—";
  return t(Object.hasOwn(errors, code) ? errors[code] : "通知投递失败");
}

function statusLabel({ status }: Delivery) {
  const [label, tone] = Object.hasOwn(statuses, status)
    ? statuses[status]
    : (["未知状态", "default"] as const);
  return <Label color={tone}>{t(label)}</Label>;
}

export function statusColumns() {
  return [
    { label: t("投递状态"), render: statusLabel },
    { label: t("尝试次数"), render: (row: Delivery) => row.attempts },
  ];
}
export function clientColumns() {
  return [
    ...statusColumns(),
    {
      label: t("最近结果"),
      render: (row: Delivery) => deliveryError(row.last_error),
    },
    { label: t("时间"), render: (row: Delivery) => date(row.created_at) },
  ];
}

export function retryButton(
  ask: Actions["ask"],
  endpoint: string,
  row: Delivery,
  refreshOnly: "page" | (() => void),
  enabled = true,
) {
  return (
    <Button
      size="small"
      sx={{ whiteSpace: "nowrap" }}
      disabled={!enabled || !row.can_retry}
      onClick={() =>
        ask(
          "立即重试",
          `${endpoint}/${row.id}/retry`,
          {},
          "立即调度原通知重试，沿用原幂等键和有效期。",
          { refreshOnly },
        )
      }
    >
      {t("立即重试")}
    </Button>
  );
}
