import { useEffect, useState } from "react";
import { Link as RouterLink, useLocation, useNavigate } from "react-router-dom";
import {
  Alert,
  Badge,
  Button,
  Chip,
  IconButton,
  Stack,
  Typography,
} from "@mui/material";
import { NotificationsOutlined } from "@mui/icons-material";
import { date, request } from "./api";
import { t } from "./i18n";
import { Heading, Panel, type Actions } from "./shared";
import type { ViewDataMap } from "./contracts";
import { useAction } from "./use-action";

const path = "/account/messages";
const changed = "pero-inbox-changed";
const titles: Record<string, string> = {
  tenant_invitation: "收到组织邀请",
  app_request_approved: "应用访问申请已通过",
  app_request_rejected: "应用访问申请未通过",
  tenant_app_approved: "组织应用申请已通过",
  tenant_app_rejected: "组织应用申请未通过",
  app_access_expiring: "显式访问资格即将到期",
  password_changed: "登录密码已更改",
  password_reset_completed: "登录密码已重置，原有通行密钥已清除",
  admin_password_reset: "管理员已重置你的密码，原有通行密钥已清除",
  contact_changed: "联系方式已变更",
  mfa_enabled: "已启用双重验证",
  mfa_changed: "双重验证方式已更改",
  mfa_recovery: "已启动双重验证恢复",
  identity_linked: "已绑定新的登录方式",
  identity_unlinked: "已解绑登录方式",
  sessions_revoked: "登录会话已撤销",
  passkey_added: "已添加通行密钥",
  passkey_removed: "已移除通行密钥",
};

function destination(kind: string) {
  if (kind === "app_access_expiring") return "/account/applications";
  if (kind.startsWith("tenant_") || kind.startsWith("app_request_"))
    return "/account/requests";
  if (kind === "sessions_revoked") return "/account/sessions";
  if (kind.startsWith("identity_")) return "/account/identities";
  return "/account/security";
}

export function InboxBell() {
  const [count, setCount] = useState(0);
  const { key } = useLocation();
  useEffect(() => {
    let controller: AbortController | undefined;
    const refresh = async () => {
      if (document.hidden) return;
      controller?.abort();
      const { signal } = (controller = new AbortController());
      try {
        const result = await request(path + "/summary", undefined, { signal });
        if (!signal.aborted)
          setCount(!result.view ? (result.data?.unread_count ?? 0) : 0);
      } catch {
        if (!signal.aborted) setCount(0);
      }
    };
    void refresh();
    const timer = setInterval(refresh, 30000);
    document.addEventListener("visibilitychange", refresh);
    window.addEventListener(changed, refresh);
    return () => {
      controller?.abort();
      clearInterval(timer);
      document.removeEventListener("visibilitychange", refresh);
      window.removeEventListener(changed, refresh);
    };
  }, [key]);
  return (
    <IconButton
      component={RouterLink}
      to={path}
      aria-label={t("站内消息，{{0}} 条未读", { "0": count })}
    >
      <Badge badgeContent={count} color="error">
        <NotificationsOutlined />
      </Badge>
    </IconButton>
  );
}

export function Inbox({
  data,
  mutate,
}: { data: ViewDataMap["AccountMessagesView"] } & Actions) {
  const { busy, error, run } = useAction();
  const navigate = useNavigate();
  const firstPage = !new URLSearchParams(useLocation().search).has("before");
  const update = (action: string, id: string) =>
    run(async () => {
      await mutate(path, { action, id });
      window.dispatchEvent(new Event(changed));
    });
  const box = data.archived ? "archived" : data.unread ? "unread" : "all";
  const link = (tab: string, before?: string) => {
    const query = new URLSearchParams();
    if (tab !== "all") query.set(tab, "true");
    if (before) query.set("before", before);
    return path + (query.size ? "?" + query : "");
  };
  return (
    <>
      <Heading
        title={t("站内消息")}
        description={t("查看安全变更、组织邀请和应用申请结果。")}
        action={
          firstPage && !data.archived && data.rows.length > 0 ? (
            <Button
              disabled={busy}
              onClick={() => update("read_all", data.rows[0].id)}
            >
              {t("全部标为已读")}
            </Button>
          ) : undefined
        }
      />
      {error && <Alert severity="error">{error}</Alert>}
      <Panel
        title={
          <Stack direction="row" spacing={1}>
            {["all", "unread", "archived"].map((tab) => (
              <Button
                key={tab}
                component={RouterLink}
                to={link(tab)}
                variant={box === tab ? "contained" : "text"}
              >
                {t(
                  tab === "all"
                    ? "收件箱"
                    : tab === "unread"
                      ? "未读"
                      : "已归档",
                )}
              </Button>
            ))}
          </Stack>
        }
      >
        {!data.rows.length && (
          <Typography color="text.secondary">{t("暂无消息")}</Typography>
        )}
        {data.rows.map((item) => (
          <Stack
            key={item.id}
            direction={{ xs: "column", sm: "row" }}
            sx={{ py: 2, borderBottom: 1, borderColor: "divider", gap: 1 }}
          >
            <Stack
              sx={{ flex: 1, minWidth: 0, overflowWrap: "anywhere", gap: 0.5 }}
            >
              <Typography variant="subtitle2">
                {t(titles[item.kind] ?? "账户通知")}{" "}
                {item.unread && (
                  <Chip size="small" color="primary" label={t("未读")} />
                )}{" "}
                {!item.current && <Chip size="small" label={t("已结束")} />}
              </Typography>
              <Typography variant="body2">
                {[
                  item.tenant_name,
                  item.app_name,
                  item.deadline && date(item.deadline),
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                {date(item.created_at)}
              </Typography>
            </Stack>
            <Stack direction="row" sx={{ alignItems: "center", gap: 1 }}>
              {item.current && (
                <Button
                  size="small"
                  disabled={busy}
                  onClick={() => {
                    const target = destination(item.kind);
                    if (item.unread) {
                      void run(() =>
                        mutate(path, { action: "read", id: item.id }, () =>
                          navigate(target),
                        ),
                      );
                    } else {
                      navigate(target);
                    }
                  }}
                >
                  {t("查看")}
                </Button>
              )}
              {item.unread && (
                <Button
                  size="small"
                  disabled={busy}
                  onClick={() => update("read", item.id)}
                >
                  {t("标为已读")}
                </Button>
              )}
              <Button
                size="small"
                disabled={busy}
                onClick={() =>
                  update(data.archived ? "restore" : "archive", item.id)
                }
              >
                {t(data.archived ? "移回收件箱" : "归档")}
              </Button>
            </Stack>
          </Stack>
        ))}
        {data.more && (
          <Button component={RouterLink} to={link(box, data.rows.at(-1)?.id)}>
            {t("下一页")}
          </Button>
        )}
      </Panel>
    </>
  );
}
