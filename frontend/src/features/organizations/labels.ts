import { t } from "@/i18n";

export function workspaceName(space: { kind: string; name: string }) {
  return space.kind === "personal" ? t("个人空间") : space.name;
}

export function tenantRole(role: string) {
  const labels: Record<string, string> = {
    owner: "所有者",
    admin: "管理员",
    member: "成员",
  };
  return t(Object.hasOwn(labels, role) ? labels[role] : "未知角色");
}

export function tenantStatus(status: string) {
  const labels: Record<string, string> = {
    active: "正常",
    disabled: "已停用",
    deleted: "已删除",
  };
  return t(Object.hasOwn(labels, status) ? labels[status] : "未知状态");
}
