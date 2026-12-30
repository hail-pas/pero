import "./dashboard.css";
import AppsOutlined from "@mui/icons-material/AppsOutlined";
import ArrowForwardRounded from "@mui/icons-material/ArrowForwardRounded";
import ArrowOutwardRounded from "@mui/icons-material/ArrowOutwardRounded";
import CalendarTodayOutlined from "@mui/icons-material/CalendarTodayOutlined";
import CheckRounded from "@mui/icons-material/CheckRounded";
import ChevronRightRounded from "@mui/icons-material/ChevronRightRounded";
import GroupsOutlined from "@mui/icons-material/GroupsOutlined";
import InboxOutlined from "@mui/icons-material/InboxOutlined";
import PersonAddAltOutlined from "@mui/icons-material/PersonAddAltOutlined";
import ShowChartRounded from "@mui/icons-material/ShowChartRounded";
import WorkspacesOutlined from "@mui/icons-material/WorkspacesOutlined";
import {
  Alert,
  Box,
  Button,
  Card,
  Chip,
  ListItemButton,
  Stack,
  Typography,
} from "@mui/material";
import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Approvals, SignInDay, ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { Label } from "@/components/label";
import { Heading, Panel } from "@/components/page";
import { Segment } from "@/components/segment";
import { appRequestsLink } from "@/features/access/pending-approvals";
import { t, useLocale } from "@/i18n";
import { date } from "@/shared/format";
import { canReviewAppRequests, can } from "@/shared/permissions";

function queueRows({ approvals, approval_apps }: Approvals) {
  const rows = approval_apps.map((app) => ({
    title: app.name,
    count: approvals.apps[app.id],
    icon: <AppsOutlined />,
    to: appRequestsLink(app.id),
    kind: t("应用访问申请"),
  }));
  if (approvals.registrations)
    rows.push({
      title: t("注册与邀请"),
      count: approvals.registrations,
      icon: <PersonAddAltOutlined />,
      to: "/dashboard/registration?status=pending_approval#pending-approvals",
      kind: t("注册申请"),
    });
  if (approvals.tenants)
    rows.push({
      title: t("租户管理"),
      count: approvals.tenants,
      icon: <WorkspacesOutlined />,
      to: "/dashboard/tenants#pending-approvals",
      kind: t("组织应用申请"),
    });
  return rows.sort(
    (a, b) => b.count - a.count || a.title.localeCompare(b.title),
  );
}

function QueuePanel({ rows }: { rows: ReturnType<typeof queueRows> }) {
  const count = rows.reduce((sum, row) => sum + row.count, 0);
  return (
    <Panel
      title={
        <>
          {t("待办审批")} <Chip size="small" label={count} />
        </>
      }
      description={t("选择待办事项，查看并处理申请。")}
    >
      {rows.length ? (
        rows.slice(0, 3).map((row) => (
          <ListItemButton
            key={row.to}
            component={Link}
            to={row.to}
            className="queue-row"
          >
            <span className="icon-tile">{row.icon}</span>
            <Box sx={{ flex: 1, minWidth: 0 }}>
              <Typography variant="subtitle2">{row.title}</Typography>
              <Typography variant="caption" color="text.secondary">
                {row.kind} · {t("待审批 {{0}} 项", { "0": row.count })}
              </Typography>
            </Box>
            <ChevronRightRounded fontSize="small" />
          </ListItemButton>
        ))
      ) : (
        <Stack className="queue-empty">
          <span className="icon-tile mint">
            <CheckRounded />
          </span>
          <Typography variant="body2">{t("所有申请均已处理")}</Typography>
        </Stack>
      )}
      <Button
        component={Link}
        to="/dashboard/approvals"
        className="queue-more"
        fullWidth
        endIcon={<ArrowForwardRounded />}
      >
        {t("查看全部申请")}
      </Button>
    </Panel>
  );
}

function Metric({
  label,
  value,
  detail,
  icon,
  tone,
  to,
}: {
  label: string;
  value: string;
  detail: string;
  icon: ReactNode;
  tone: string;
  to: string;
}) {
  return (
    <Link to={to} className="metric">
      <span className="metric-label">
        <span className={"icon-tile " + tone}>{icon}</span>
        {label}
        <ChevronRightRounded />
      </span>
      <strong>{value}</strong>
      <small>{detail}</small>
    </Link>
  );
}

function Trend({ days }: { days: SignInDay[] }) {
  const { locale } = useLocale();
  const values = days.map((d) => d.success + d.failure);
  const step = Math.max(1, Math.ceil(Math.max(...values, 0) / 3));
  const points = values.map((v, i) => [
    (100 * i) / Math.max(1, values.length - 1),
    100 - (100 * v) / (step * 3),
  ]);
  const line = points
    .map(([x, y], i) => {
      if (!i) return `M ${x} ${y}`;
      const [prevX, prevY] = points[i - 1],
        mid = (x + prevX) / 2;
      return `C ${mid} ${prevY} ${mid} ${y} ${x} ${y}`;
    })
    .join(" ");
  const dayFormat = new Intl.DateTimeFormat(locale, {
    month: "numeric",
    day: "numeric",
    timeZone: "UTC",
  });
  const labels = days.filter(
    (_, i) =>
      days.length <= 7 ||
      (i % 6 === 0 && i < days.length - 3) ||
      i === days.length - 1,
  );
  return (
    <figure className="trend" aria-label={t("每日登录次数（UTC）")}>
      <div className="trend-y" aria-hidden>
        {[3, 2, 1, 0].map((n) => (
          <span key={n}>{(n * step).toLocaleString(locale)}</span>
        ))}
      </div>
      <div className="trend-plot">
        <svg
          viewBox="0 0 100 100"
          preserveAspectRatio="none"
          role="img"
          aria-label={days.map((d, i) => d.day + " · " + values[i]).join(", ")}
        >
          <defs>
            <linearGradient id="trend-fill" x2="0" y2="1">
              <stop stopColor="currentColor" stopOpacity=".18" />
              <stop offset="1" stopColor="currentColor" stopOpacity=".02" />
            </linearGradient>
          </defs>
          {points.length > 0 && (
            <>
              <path d={line + " L 100 100 L 0 100 Z"} fill="url(#trend-fill)" />
              <path
                d={line}
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                vectorEffect="non-scaling-stroke"
              />
            </>
          )}
        </svg>
      </div>
      <div className="trend-x" aria-hidden>
        {labels.map((d) => (
          <span key={d.day}>{dayFormat.format(new Date(d.day))}</span>
        ))}
      </div>
      <figcaption>
        <i />
        {t("登录请求")} · UTC
      </figcaption>
    </figure>
  );
}

export function DashboardOverview({
  data,
  approvals,
}: {
  data: ViewDataMap["DashboardOverviewView"];
  approvals?: Approvals | null;
}) {
  const { locale } = useLocale();
  const [period, setPeriod] = useState<"7" | "30">("7");
  const { applications, active_users, activity, layout } = data;
  const review = canReviewAppRequests(layout);
  const days = activity?.days.slice(-Number(period)) ?? [];
  const total = days.reduce((n, d) => n + d.success + d.failure, 0);
  const week = activity?.days.slice(-7) ?? [];
  const successes = week.reduce((n, d) => n + d.success, 0);
  const attempts = week.reduce((n, d) => n + d.success + d.failure, 0);
  const queue = review && approvals ? queueRows(approvals) : undefined;
  const pending = queue?.reduce((n, row) => n + row.count, 0);
  return (
    <>
      <Heading
        title={t("管理概览")}
        description={t("查看身份平台的登录活动、应用接入和待办审批。")}
        action={
          <span className="date-stamp">
            <CalendarTodayOutlined />
            {new Date().toLocaleDateString(locale, { dateStyle: "long" })}
          </span>
        }
      />
      {data.credential_alerts.length > 0 && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          {t("以下客户端密钥已过期或将在 14 天内到期，最多显示 10 项。")}
          {data.credential_alerts.map((c) => (
            <Box key={c.identifier}>
              <Button
                component={Link}
                to={`/dashboard/apps/${c.app_id}`}
                color="inherit"
                sx={{ overflowWrap: "anywhere", textAlign: "left" }}
              >
                {c.name} · {c.identifier} ·{" "}
                {t(c.expired ? "已过期" : "即将到期")} · {date(c.expires_at)}
              </Button>
            </Box>
          ))}
        </Alert>
      )}
      {(applications || active_users !== null || activity || queue) && (
        <Card className="metrics">
          {applications && (
            <Metric
              label={t("接入应用")}
              value={applications.total.toLocaleString(locale)}
              detail={t("{{0}} 个已启用", { "0": applications.active })}
              icon={<AppsOutlined />}
              tone="violet"
              to="/dashboard/apps"
            />
          )}
          {active_users !== null && (
            <Metric
              label={t("有效账户")}
              value={active_users.toLocaleString(locale)}
              detail={t("已启用的用户账户")}
              icon={<GroupsOutlined />}
              tone="blue"
              to="/dashboard/users?status=active"
            />
          )}
          {activity && (
            <Metric
              label={t("登录成功率")}
              value={
                attempts
                  ? (successes / attempts).toLocaleString(locale, {
                      style: "percent",
                      maximumFractionDigits: 1,
                    })
                  : "—"
              }
              detail={t("过去 7 天")}
              icon={<ShowChartRounded />}
              tone="mint"
              to="/dashboard/events"
            />
          )}
          {pending !== undefined && (
            <Metric
              label={t("待处理申请")}
              value={pending.toLocaleString(locale)}
              detail={t("访问审批")}
              icon={<InboxOutlined />}
              tone="amber"
              to="/dashboard/approvals"
            />
          )}
        </Card>
      )}
      <Box
        className={
          activity && queue ? "panel-grid dashboard-columns" : undefined
        }
      >
        {activity && (
          <Panel
            title={t("登录活动")}
            description={t("通过 Pero 发起的登录请求")}
            action={
              <Segment
                label={t("统计区间")}
                value={period}
                onChange={setPeriod}
                options={[
                  { value: "7", label: t("7 天") },
                  { value: "30", label: t("30 天") },
                ]}
              />
            }
          >
            <div className="trend-total" aria-live="polite">
              <strong>{total.toLocaleString(locale)}</strong>{" "}
              {locale === "en" && total === 1 ? "sign-in" : t("次登录")}
            </div>
            <Trend days={days} />
          </Panel>
        )}
        {queue && <QueuePanel rows={queue} />}
      </Box>
      {activity && (
        <Panel
          id="recent-logins"
          title={t("最近登录")}
          description={t("平台身份验证记录")}
          action={
            <Button
              component={Link}
              to="/dashboard/events"
              variant="outlined"
              color="inherit"
              endIcon={<ArrowOutwardRounded />}
            >
              {t("登录记录")}
            </Button>
          }
        >
          <DataList
            label={t("最近登录")}
            rows={activity.recent}
            rowKey={(r) => r.id}
            columns={[
              {
                label: t("用户"),
                render: (r) => (
                  <ListIdentity
                    name={r.username || t("未知用户")}
                    avatar={{}}
                  />
                ),
              },
              { label: t("身份提供方"), render: (r) => r.provider_name || "—" },
              {
                label: t("结果"),
                render: (r) => (
                  <Label
                    color={
                      r.event_type === "login_success" ? "success" : "error"
                    }
                  >
                    {t(
                      r.event_type === "login_success"
                        ? "登录成功"
                        : "登录失败",
                    )}
                  </Label>
                ),
              },
              { label: t("时间"), render: (r) => date(r.created_at) },
            ]}
          />
        </Panel>
      )}
      {!applications && active_users === null && !activity && !review && (
        <Panel title={t("管理工作空间")}>
          <Stack direction="row" sx={{ flexWrap: "wrap" }}>
            {(
              [
                ["providers.read", "身份提供方", "/dashboard/providers"],
                ["audit.read", "操作审计", "/dashboard/audit"],
                ["notifications.read", "通知投递", "/dashboard/notifications"],
              ] as const
            )
              .filter(([permission]) => can(layout, permission))
              .map(([, label, to]) => (
                <Button
                  key={to}
                  component={Link}
                  to={to}
                  endIcon={<ArrowForwardRounded />}
                >
                  {t(label)}
                </Button>
              ))}
            <Button component={Link} to="/account/profile">
              {t("返回个人中心")}
            </Button>
          </Stack>
        </Panel>
      )}
    </>
  );
}
