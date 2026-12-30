import type { ListView, FormView, DetailView } from "@/api/contracts";
import { t } from "@/i18n";
import { lower } from "@/shared/format";

const resources = {
  AppListView: "apps",
  AppDetailView: "apps",
  AppFormView: "apps",
  UserListView: "users",
  UserDetailView: "users",
  UserFormView: "users",
  ProviderListView: "providers",
  ProviderDetailView: "providers",
  ProviderFormView: "providers",
} as const satisfies Record<ListView | FormView | DetailView, string>;

export function managementKind(view: ListView | FormView | DetailView) {
  return resources[view];
}

export const names = {
  apps: "应用",
  users: "用户",
  providers: "身份提供方",
};

export const managementTitles = {
  apps: { create: "新建应用", edit: "编辑应用" },
  users: { create: "新建用户", edit: "编辑用户" },
  providers: { create: "新建身份提供方", edit: "编辑身份提供方" },
};

export function providerKind(value: string) {
  switch (lower(value)) {
    case "local":
      return t("本地账户");
    case "wechat":
      return t("微信");
    case "oidc":
      return "OpenID Connect";
    case "oauth2":
      return "OAuth 2.0";
    default:
      return t("未知协议");
  }
}
