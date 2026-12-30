import NotificationsOutlined from "@mui/icons-material/NotificationsOutlined";
import { Badge, Button, IconButton } from "@mui/material";
import { Link as RouterLink, useLocation } from "react-router-dom";
import { t } from "@/i18n";
import { useInboxSummary } from "./use-inbox-summary";

export const inboxPath = "/account/messages";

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
      to={
        inboxPath +
        (typeof from === "string" && from.startsWith("?") ? from : "")
      }
      state={{ message: state?.message }}
    >
      {t("返回站内消息")}
    </Button>
  );
}

export function InboxBell({ scope }: { scope: string }) {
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
      to={inboxPath}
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
