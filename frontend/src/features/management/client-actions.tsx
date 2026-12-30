import MoreHorizRounded from "@mui/icons-material/MoreHorizRounded";
import { Button, Menu, MenuItem, Typography } from "@mui/material";
import { useState } from "react";
import type { ClientSummary } from "@/api/contracts";
import { clientFieldsFor } from "@/features/applications/fields";
import { labelValue, t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { date, lower } from "@/shared/format";

export function ClientActions({
  client,
  superAdmin,
  allowed,
  ask,
  editor,
  system,
}: {
  client: ClientSummary;
  superAdmin: boolean;
  allowed: (permission: string) => boolean;
  ask: Actions["ask"];
  editor: Actions["editor"];
  system: boolean;
}) {
  useLocale();
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const close = () => setAnchor(null);
  const confidential = lower(client.type) === "confidential";
  const service = client.purpose === "service";
  if (!superAdmin && (service || client.service_introspection_enabled))
    return null;
  const canManage = allowed("clients.manage");
  const canRotate =
    confidential &&
    allowed("clients.secret.rotate") &&
    (!client.account_sync_enabled || superAdmin);
  const enabled = lower(client.status) === "active";
  const canToggle =
    canManage && (!client.account_sync_enabled || enabled || superAdmin);
  const secondary = [
    canManage && !service
      ? {
          key: "backchannel",
          label: t("应用注销通知"),
          onClick: () =>
            editor(
              "应用注销通知",
              `/dashboard/clients/${client.id}/backchannel-logout`,
              [
                {
                  name: "backchannel_logout_uri",
                  label: "Back-channel Logout 地址",
                  hint: "应用接收注销令牌的 HTTPS 地址；留空停用",
                },
              ],
              { backchannel_logout_uri: client.backchannel_logout_uri || "" },
            ),
        }
      : null,
    !system && !service && superAdmin && confidential
      ? {
          key: "sync",
          label: t("账户生命周期同步"),
          onClick: () =>
            editor(
              "账户生命周期同步",
              `/dashboard/clients/${client.id}/account-sync`,
              [
                {
                  name: "account_sync_enabled",
                  label: "授权查询账户、租户和成员",
                  type: "checkbox",
                  hint: "请确认客户端密钥由可信服务持有。资料字段按客户端 scope 返回。",
                },
                {
                  name: "account_sync_uri",
                  label: "账户同步地址",
                  hint: "可选填接收签名事件的 HTTPS 地址。设置地址后会推送现有成员的同步事件。",
                  visibleWhen: (values) => values.account_sync_enabled === true,
                },
              ],
              {
                account_sync_enabled: client.account_sync_enabled,
                account_sync_uri: client.account_sync_uri || "",
              },
            ),
        }
      : null,
    canRotate
      ? {
          key: "credentials",
          label: t("凭据策略"),
          onClick: () =>
            editor(
              "凭据策略",
              `/dashboard/clients/${client.id}/credentials`,
              [
                {
                  name: "owner",
                  label: "负责人或团队",
                  hint: "仅填写内部名称，不要填写密钥或联系方式。",
                },
                {
                  name: "days",
                  label: "密钥有效天数",
                  type: "number",
                  min: 0,
                  max: 365,
                  step: 1,
                  required: true,
                  hint: "0 表示不设到期时间。修改天数或签发新密钥时重新计时，已过期须先轮换。",
                },
              ],
              {
                owner: client.credential_owner,
                days: client.secret_ttl_days,
              },
              { revision: client.credential_revision },
            ),
        }
      : null,
    client.previous_secret_expires_at && canRotate
      ? {
          key: "retire",
          label: t("停用旧密钥"),
          onClick: () =>
            ask(
              "立即停用旧密钥",
              `/dashboard/clients/${client.id}/retire-secret`,
            ),
        }
      : null,
    canRotate
      ? {
          key: "rotate",
          label: t("平滑轮换密钥"),
          onClick: () =>
            editor(
              "平滑轮换密钥",
              `/dashboard/clients/${client.id}/rotate-secret`,
              [
                {
                  name: "grace_seconds",
                  label: "旧密钥保留时间",
                  options: [
                    ["3600", "1 小时"],
                    ["86400", "24 小时"],
                    ["604800", "7 天"],
                  ],
                },
              ],
              { grace_seconds: "86400" },
            ),
        }
      : null,
    canRotate
      ? {
          key: "reset",
          label: t("紧急重置密钥"),
          danger: true,
          onClick: () =>
            ask(
              "重置客户端密钥",
              `/dashboard/clients/${client.id}/reset-secret`,
              {},
              "现有密钥将立即失效，使用该密钥的应用需要更新配置。",
            ),
        }
      : null,
    canToggle
      ? {
          key: "toggle",
          label: t(enabled ? "停用" : "启用"),
          onClick: () =>
            ask(
              enabled ? "停用" : "启用",
              `/dashboard/clients/${client.id}/set-enabled`,
              { enabled: !enabled },
            ),
        }
      : null,
  ].filter((item): item is NonNullable<typeof item> => !!item);
  return (
    <>
      {canManage && (
        <Button
          size="small"
          variant="outlined"
          color="inherit"
          onClick={() =>
            editor(
              "编辑 OAuth 客户端",
              `/dashboard/clients/${client.id}/edit`,
              clientFieldsFor(superAdmin, system, client),
              {
                name: client.name,
                client_type: lower(client.type),
                login_uri: client.login_uri || "",
                redirect_uris: client.redirect_uris.join("\n"),
                post_logout_redirect_uris:
                  client.post_logout_redirect_uris.join("\n"),
                scopes: client.scopes.join(","),
                service_introspection_enabled:
                  client.service_introspection_enabled,
                grant_types: client.grant_types.join(","),
                require_pkce: client.require_pkce,
                access_token_ttl: client.access_token_ttl_seconds,
                refresh_token_ttl: client.refresh_token_ttl_seconds,
                id_token_ttl: client.id_token_ttl_seconds,
              },
            )
          }
        >
          {t("编辑配置")}
        </Button>
      )}
      {secondary.length > 0 && (
        <>
          <Button
            size="small"
            color="inherit"
            startIcon={<MoreHorizRounded />}
            aria-haspopup="menu"
            aria-expanded={!!anchor}
            onClick={(e) => setAnchor(e.currentTarget)}
          >
            {t("更多操作")}
          </Button>
          <Menu
            anchorEl={anchor}
            open={!!anchor}
            onClose={close}
            slotProps={{ paper: { sx: { minWidth: 200 } } }}
          >
            {secondary.map((item) => (
              <MenuItem
                key={item.key}
                onClick={() => {
                  close();
                  item.onClick();
                }}
                sx={
                  "danger" in item && item.danger
                    ? { color: "error.main" }
                    : undefined
                }
              >
                {item.label}
              </MenuItem>
            ))}
          </Menu>
        </>
      )}
      {client.previous_secret_expires_at && (
        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ flexBasis: "100%" }}
        >
          {labelValue("旧密钥到期", date(client.previous_secret_expires_at))}
        </Typography>
      )}
    </>
  );
}
