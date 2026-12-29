import {
  Alert,
  Box,
  Button,
  LinearProgress,
  Stack,
  Typography,
} from "@mui/material";
import RefreshOutlined from "@mui/icons-material/RefreshOutlined";
import { Link, useRevalidator } from "react-router-dom";
import type { ViewDataMap, StageReport, EndpointReport } from "./contracts";
import { DataList } from "./components/data-list";
import { Heading, Panel } from "./shared";
import { isSuper } from "./permissions";
import { t, useLocale } from "./i18n";

const labels = {
  primary: "主身份",
  mfa: "双重验证",
  authorization: "交互授权",
  device: "设备授权",
  token: "令牌签发",
};
const reasons = {
  rejected: "认证拒绝",
  restricted: "准入限制",
  rate_limited: "限流",
  dependency: "依赖故障",
  expired: "过期或超时",
  cancelled: "用户取消",
  unknown: "未知结果",
  pending: "等待设备确认",
  slow_down: "设备退避",
} as const;
function breakdown(row: StageReport) {
  const values = (Object.keys(reasons) as (keyof typeof reasons)[]).filter(
    (key) => row[key] > 0,
  );
  return values.length
    ? values.map((k) => (
        <Typography key={k} component="div" variant="body2">
          {t(reasons[k])} · {row[k]}
        </Typography>
      ))
    : "—";
}
const unavailable = () => (
  <Typography color="warning.main" role="status">
    {t("采集暂不可用")}
  </Typography>
);
function duration(ms: number) {
  return ms > 30000 ? "> 30 s" : `≤ ${ms} ms`;
}
export function OperationsMonitor({
  data,
}: {
  data: ViewDataMap["MonitorView"];
}) {
  const { locale } = useLocale();
  const refresh = useRevalidator();
  const { stages, coverage, sessions, routes, queues, layout } = data;
  const full = isSuper(layout);
  const clock = (timestamp: number) =>
    new Date(timestamp * 1000).toLocaleString(locale, { hour12: false });
  const percent = (rate: number) =>
    rate.toLocaleString(locale, { style: "percent", maximumFractionDigits: 1 });
  const queueNames = {
    notifications: "普通通知",
    sync: "账户同步通知",
    logout: "应用注销通知",
  };
  return (
    <>
      <Heading
        title={t("认证运行监控")}
        description={t("报告时间 {{0}} · 聚合数据最多缓存 15 秒。", {
          0: clock(data.observed_at),
        })}
        action={
          <Button
            variant="outlined"
            disabled={refresh.state !== "idle"}
            startIcon={<RefreshOutlined />}
            onClick={() => void refresh.revalidate()}
          >
            {t("刷新")}
          </Button>
        }
      />
      {coverage && stages && (
        <Panel
          title={t("认证阶段")}
          description={t("最近 15 个自然分钟（含当前分钟）· {{0}} 至 {{1}}", {
            0: clock(coverage.from),
            1: clock(data.observed_at),
          })}
          action={
            <Button component={Link} to="/dashboard/events">
              {t("登录记录")}
            </Button>
          }
        >
          <Stack spacing={1.5}>
            <Typography variant="body2" color="text.secondary">
              {t(
                "采集起点 {{0}} · 本实例启动 {{1}} · 窗口内 {{2}} 个实例周期",
                {
                  0: clock(coverage.started),
                  1: clock(coverage.local_started),
                  2: coverage.instances,
                },
              )}
            </Typography>
            {!coverage.shared && (
              <Alert severity="warning">
                {t("跨实例汇总暂不可用，仅显示本实例。")}
              </Alert>
            )}
            {(coverage.partial || coverage.missing_minutes > 0) && (
              <Alert severity="info">
                {t("数据不完整：{{0}} 分钟没有采集记录，部分实例可能缺采。", {
                  0: coverage.missing_minutes,
                })}
              </Alert>
            )}
            <DataList
              label={t("认证阶段")}
              rows={stages}
              rowKey={(r) => r.stage}
              columns={[
                {
                  label: t("阶段"),
                  render: (r) => (
                    <Typography variant="subtitle2">
                      {t(labels[r.stage])}
                    </Typography>
                  ),
                },
                {
                  label: t("成功率"),
                  render: (r) =>
                    r.success_rate === null ? (
                      t("暂无样本")
                    ) : (
                      <Box sx={{ minWidth: 80 }}>
                        <Typography variant="subtitle2">
                          {percent(r.success_rate)}
                        </Typography>
                        <LinearProgress
                          aria-label={t(labels[r.stage])}
                          variant="determinate"
                          value={r.success_rate * 100}
                          sx={{ mt: 0.5, borderRadius: 1 }}
                        />
                      </Box>
                    ),
                },
                {
                  label: t("成功 / 有效终态"),
                  render: (r) => `${r.success} / ${r.terminals}`,
                },
                { label: t("其他结果与等待"), render: breakdown },
              ]}
            />
            <Typography variant="body2" color="text.secondary">
              {t(
                "每阶段独立统计，主身份通过不代表已完成双重验证。成功率分母包括成功、拒绝、限流、依赖故障和过期；取消、未知、等待与退避不计入。仅统计采集启用后的服务端决策。",
              )}
            </Typography>
          </Stack>
        </Panel>
      )}
      {full && (
        <Panel
          title={t("活跃会话")}
          description={t(
            "数据库当前快照，排除撤销、绝对或空闲过期及恢复中的会话。按主身份会话和客户端会话分别计数，不相加。",
          )}
        >
          {sessions ? (
            <Box
              sx={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit,minmax(150px,1fr))",
                gap: 2,
              }}
            >
              {(
                [
                  ["浏览器 SSO", sessions.browser],
                  ["设备会话", sessions.device],
                  ["客户端会话", sessions.clients],
                ] as const
              ).map(([label, n]) => (
                <Box
                  key={label}
                  sx={{ p: 2, bgcolor: "action.hover", borderRadius: 2 }}
                >
                  <Typography color="text.secondary" variant="body2">
                    {t(label)}
                  </Typography>
                  <Typography
                    variant="h4"
                    sx={{ mt: 0.5, fontVariantNumeric: "tabular-nums" }}
                  >
                    {n.toLocaleString(locale)}
                  </Typography>
                </Box>
              ))}
            </Box>
          ) : (
            unavailable()
          )}
        </Panel>
      )}
      {routes && (
        <Panel
          title={t("接口耗时")}
          description={t(
            "认证相关路由的服务端耗时，不含用户等待时间。合并直方图后取分位桶上界；错误为 HTTP 4xx 或 5xx。",
          )}
        >
          <DataList<EndpointReport>
            label={t("接口耗时")}
            rows={routes}
            rowKey={(r) => r.path}
            emptyText="暂无样本"
            columns={[
              {
                label: t("路由模板"),
                render: (r) => (
                  <Box component="code" sx={{ overflowWrap: "anywhere" }}>
                    {r.path}
                  </Box>
                ),
              },
              { label: t("请求量"), render: (r) => r.requests },
              { label: t("错误量"), render: (r) => r.errors },
              { label: "P50", render: (r) => duration(r.p50) },
              { label: "P95", render: (r) => duration(r.p95) },
              { label: "P99", render: (r) => duration(r.p99) },
            ]}
          />
        </Panel>
      )}
      {queues && (
        <Panel
          title={t("投递积压")}
          description={t(
            "数据库当前快照。延迟指超过 5 分钟未调度；多次失败按各队列重试规则计算。",
          )}
          action={
            <Button component={Link} to="/dashboard/notifications">
              {t("通知投递")}
            </Button>
          }
        >
          <DataList
            label={t("投递积压")}
            rowKey={(r) => r}
            rows={(Object.keys(queueNames) as (keyof typeof queues)[]).filter(
              (k) => full || k === "notifications",
            )}
            columns={[
              { label: t("队列"), render: (k) => t(queueNames[k]) },
              {
                label: t("待投递"),
                render: (k) => queues[k]?.pending ?? unavailable(),
              },
              {
                label: t("超期积压"),
                render: (k) => queues[k]?.overdue ?? "—",
              },
              {
                label: t("多次失败"),
                render: (k) => queues[k]?.failing ?? "—",
              },
              {
                label: t("最老等待"),
                render: (k) =>
                  queues[k] ? `${queues[k].oldest_seconds} s` : "—",
              },
            ]}
          />
        </Panel>
      )}
    </>
  );
}
