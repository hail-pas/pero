import { useLayoutEffect, useRef, useState } from "react";
import { useInboxSummary } from "./use-inbox-summary";
import {
  Link as RouterLink,
  useLocation,
  useNavigate,
  useNavigation,
} from "react-router-dom";
import {
  Alert,
  Badge,
  Button,
  Chip,
  IconButton,
  Stack,
  Typography,
} from "@mui/material";
import NotificationsOutlined from "@mui/icons-material/NotificationsOutlined";
import { date } from "./api";
import { t } from "./i18n";
import { Heading, Panel, type Actions } from "./shared";
import type { ViewDataMap } from "./contracts";
import { useAction } from "./use-action";

const path = "/account/messages";
type Message = ViewDataMap["AccountMessagesView"]["rows"][number];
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

function destination(item: Message) {
  if (!item.current || !Object.hasOwn(titles, item.kind)) return;
  const id = item.target_id && encodeURIComponent(item.target_id);
  switch (item.target) {
    case "application":
      return (
        item.kind === "app_access_expiring" &&
        id &&
        `/account/applications?app=${id}&reminder=${encodeURIComponent(item.id)}`
      );
    case "invitation":
      return (
        item.kind === "tenant_invitation" &&
        id &&
        `/account/requests?invitation=${id}`
      );
    case "request":
      return (
        (item.kind.startsWith("app_request_") ||
          item.kind.startsWith("tenant_app_")) &&
        id &&
        `/account/requests?request=${id}`
      );
    case "sessions":
      return "/account/sessions";
    case "identities":
      return "/account/identities";
    case "profile":
      return "/account/profile";
    case "password":
      return "/account/change-password";
    case "security":
      return "/account/security";
  }
}

export function MessageReturn() {
  const { state, search, pathname } = useLocation();
  const from: unknown = state?.inbox;
  const query = new URLSearchParams(search);
  const direct =
    (pathname === "/account/requests" &&
      (query.has("request") || query.has("invitation"))) ||
    (pathname === "/account/applications" && query.has("reminder"));
  if (typeof from !== "string" && !direct) return null;
  return (
    <Button
      component={RouterLink}
      to={path + (typeof from === "string" && from.startsWith("?") ? from : "")}
      state={{ message: state?.message }}
    >
      {t("返回站内消息")}
    </Button>
  );
}

export function InboxBell({ scope }: { scope?: string }) {
  const { count, stale } = useInboxSummary(scope);
  const label =
    count === undefined
      ? t("站内消息，未读数未知")
      : t(
          stale
            ? "站内消息，{{0}} 条未读，摘要暂不可用"
            : "站内消息，{{0}} 条未读",
          { "0": count },
        );
  return (
    <IconButton
      component={RouterLink}
      to={path}
      aria-label={label}
      title={label}
    >
      <Badge
        badgeContent={count ?? "?"}
        color={stale ? "warning" : "error"}
        showZero={stale}
      >
        <NotificationsOutlined />
      </Badge>
    </IconButton>
  );
}

function focusMessage(node: HTMLDivElement | null) {
  node?.focus();
  node?.scrollIntoView({ block: "center" });
}

export function Inbox({
  data,
  mutate,
}: { data: ViewDataMap["AccountMessagesView"] } & Actions) {
  const { busy, error, run } = useAction();
  const navigate = useNavigate();
  const { search, state } = useLocation();
  // The old folder stays mounted until the next route's loader finishes.
  const navigation = useNavigation();
  const current = useRef(true);
  useLayoutEffect(() => {
    current.current = navigation.state === "idle";
    return () => {
      current.current = false;
    };
  }, [navigation.state]);
  const firstPage = !new URLSearchParams(search).has("before");
  const [failedTarget, setFailedTarget] = useState<{
    id: string;
    target: string;
  }>();
  const continuation =
    failedTarget &&
    data.rows.some(
      (item) =>
        item.id === failedTarget.id &&
        destination(item) === failedTarget.target,
    )
      ? failedTarget
      : undefined;
  const update = (action: string, id: string, target?: string) =>
    run(async () => {
      setFailedTarget(undefined);
      const snapshot = action === "read_snapshot" ? data.snapshot : undefined;
      try {
        await mutate(
          path,
          { action, id, snapshot },
          target
            ? () => navigate(target, { state: { inbox: search, message: id } })
            : undefined,
          () => current.current,
        );
      } catch (failure) {
        if (target) setFailedTarget({ id, target });
        throw failure;
      }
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
              onClick={() =>
                update(
                  data.snapshot ? "read_snapshot" : "read_all",
                  data.rows[0].id,
                )
              }
            >
              {t("全部标为已读")}
            </Button>
          ) : undefined
        }
      />
      {error && (
        <Alert
          severity="error"
          action={
            continuation && (
              <Button
                component={RouterLink}
                to={continuation.target}
                state={{ inbox: search, message: continuation.id }}
              >
                {t("继续查看")}
              </Button>
            )
          }
        >
          {failedTarget && t("未能标记已读。")} {error}
        </Alert>
      )}
      {data.rows.some((item) => item.current && item.target === undefined) && (
        <Alert severity="info">{t("请刷新页面或升级服务后定位原记录。")}</Alert>
      )}
      {!firstPage && (
        <Button component={RouterLink} to={link(box)}>
          {t("返回首屏")}
        </Button>
      )}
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
        {data.rows.map((item) => {
          const target = destination(item);
          return (
            <Stack
              key={item.id}
              tabIndex={-1}
              ref={state?.message === item.id ? focusMessage : undefined}
              direction={{ xs: "column", sm: "row" }}
              sx={{ py: 2, borderBottom: 1, borderColor: "divider", gap: 1 }}
            >
              <Stack
                sx={{
                  flex: 1,
                  minWidth: 0,
                  overflowWrap: "anywhere",
                  gap: 0.5,
                }}
              >
                <Typography variant="subtitle2">
                  {t(
                    Object.hasOwn(titles, item.kind)
                      ? titles[item.kind]
                      : "账户通知",
                  )}{" "}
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
                {target && (
                  <Button
                    size="small"
                    disabled={busy}
                    onClick={() => {
                      if (item.unread) void update("read", item.id, target);
                      else
                        void navigate(target, {
                          state: { inbox: search, message: item.id },
                        });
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
          );
        })}
        {data.more && (
          <Button component={RouterLink} to={link(box, data.rows.at(-1)?.id)}>
            {t("下一页")}
          </Button>
        )}
      </Panel>
    </>
  );
}
