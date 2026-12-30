import { Stack } from "@mui/material";
import type { ReactNode } from "react";
import type { ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { Label } from "@/components/label";
import { t } from "@/i18n";
import { deviceName } from "@/shared/device-name";
import { date } from "@/shared/format";

type Session = ViewDataMap["SessionListView"]["rows"][number];
type AppSession = Session["app_sessions"][number];

export function SessionList({
  label,
  currentLabel,
  rows,
  actions,
  appActions,
}: {
  label: string;
  currentLabel: string;
  rows: Session[];
  actions: (session: Session) => ReactNode;
  appActions: (app: AppSession, session: Session) => ReactNode;
}) {
  return (
    <DataList
      label={label}
      rows={rows}
      rowKey={(session) => session.id}
      emptyText="暂无有效会话"
      columns={[
        {
          label: t("设备"),
          render: (session) => (
            <ListIdentity name={deviceName(session.user_agent)} />
          ),
        },
        {
          label: t("状态"),
          render: (session) => (
            <Stack direction="row" sx={{ flexWrap: "wrap", gap: 0.5 }}>
              {session.current && <Label color="primary">{currentLabel}</Label>}
              {session.authentication_pending ? (
                <Label color="warning">{t("待完成身份验证")}</Label>
              ) : !session.current ? (
                <Label color="success">{t("已完成身份验证")}</Label>
              ) : null}
            </Stack>
          ),
        },
        { label: t("IP 地址"), render: (session) => session.ip || "—" },
        { label: t("登录时间"), render: (session) => date(session.created_at) },
        {
          label: t("最近活动"),
          render: (session) => date(session.last_seen_at),
        },
        { label: t("到期时间"), render: (session) => date(session.expires_at) },
      ]}
      actions={actions}
      details={(session) =>
        session.app_sessions.length > 0 && (
          <DataList
            label={t("应用会话")}
            rows={session.app_sessions}
            rowKey={(app) => app.id}
            columns={[
              {
                label: t("应用"),
                render: (app) => (
                  <ListIdentity
                    name={
                      app.session_kind === "device"
                        ? app.app_name + " · " + t("设备登录")
                        : app.app_name
                    }
                  />
                ),
              },
              {
                label: t("最大登录设备数"),
                render: (app) =>
                  app.max_sessions === 0 ? t("不限制") : app.max_sessions,
              },
              { label: t("登录时间"), render: (app) => date(app.created_at) },
            ]}
            actions={(app) => appActions(app, session)}
          />
        )
      }
    />
  );
}
