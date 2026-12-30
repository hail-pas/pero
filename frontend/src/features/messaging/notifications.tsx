import {
  Alert,
  Button,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useRevalidator, useSearchParams } from "react-router-dom";
import type { ClientDelivery, Delivery, ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { Heading, Panel } from "@/components/page";
import { PaginationFooter } from "@/components/pagination";
import { t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { filterParams } from "@/shared/filters";
import { date } from "@/shared/format";
import {
  clientColumns,
  deliveryError,
  kinds,
  retryButton,
  statusColumns,
  statuses,
} from "./delivery-columns";
import { DeliveryHistory } from "./delivery-history";
import { Resync } from "./resync";

export function Notifications({
  data,
  ask,
}: { data: ViewDataMap["NotificationListView"] } & Actions) {
  useLocale();
  const [params, setParams] = useSearchParams();
  const revalidator = useRevalidator();
  const kindColumn = {
    label: t("通知类型"),
    render: (row: Delivery & { kind: string }) => (
      <ListIdentity
        name={t(
          Object.hasOwn(kinds, row.kind) ? kinds[row.kind] : "未知通知类型",
        )}
        secondary={row.id}
      />
    ),
  };
  return (
    <>
      <Heading
        title={t("通知投递")}
        description={t(
          "查看近 30 天的投递记录；发送服务接收不代表收件人已收到。记录不含验证码、链接或完整收件地址。",
        )}
      />
      {!data.enabled && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          {t("邮件和短信服务未配置或配置无效，发送请求将返回 503。")}
        </Alert>
      )}
      <Alert
        severity={
          data.summary.overdue > 0 || data.summary.failing > 0
            ? "warning"
            : "info"
        }
        sx={{ mb: 3 }}
      >
        {t(
          "待投递 {{0}} 条，延迟超过 5 分钟 {{1}} 条，连续失败至少 3 次 {{2}} 条。",
          {
            "0": data.summary.pending,
            "1": data.summary.overdue,
            "2": data.summary.failing,
          },
        )}
      </Alert>
      <Panel
        title={t("投递记录")}
        action={
          <Stack
            direction="row"
            sx={{ alignItems: "flex-end", flexWrap: "wrap", gap: 2 }}
          >
            <Button
              color="inherit"
              disabled={revalidator.state !== "idle"}
              onClick={() => revalidator.revalidate()}
            >
              {t("刷新")}
            </Button>
            <TextField
              select
              size="small"
              label={t("投递状态")}
              value={params.get("status") || ""}
              sx={{ minWidth: 160 }}
              onChange={(e) =>
                setParams(filterParams({ status: e.target.value }, params))
              }
            >
              <MenuItem value="">{t("全部")}</MenuItem>
              {Object.entries(statuses).map(([value, [label]]) => (
                <MenuItem key={value} value={value}>
                  {t(label)}
                </MenuItem>
              ))}
            </TextField>
          </Stack>
        }
      >
        <DataList
          label={t("投递记录")}
          rows={data.rows}
          rowKey={(row) => row.id}
          columns={[
            kindColumn,
            {
              label: t("收件人"),
              render: (row) => (
                <ListIdentity
                  name={row.recipient}
                  secondary={t(
                    row.channel === "email"
                      ? "邮箱"
                      : row.channel === "phone"
                        ? "手机"
                        : "未知渠道",
                  )}
                />
              ),
            },
            ...statusColumns(),
            {
              label: t("最近结果"),
              render: (row) =>
                `${deliveryError(row.last_error)}${row.http_status ? ` ${row.http_status}` : ""}`,
            },
            {
              label: t("时间"),
              render: (row) => (
                <>
                  {date(row.created_at)}
                  <Typography
                    variant="caption"
                    color="text.secondary"
                    sx={{ display: "block" }}
                  >
                    {date(row.updated_at)}
                  </Typography>
                </>
              ),
            },
          ]}
          actions={(row) =>
            retryButton(ask, "/dashboard/notifications", row, data.enabled)
          }
        />
        <PaginationFooter
          page={data.page}
          count={data.rows.length}
          totalPages={data.total_pages}
        />
      </Panel>
      {data.layout.admin_access?.super_admin && (
        <>
          <DeliveryHistory<ClientDelivery> queue="logout" data={data}>
            {(rows, label, endpoint) => (
              <DataList
                label={label}
                rows={rows}
                rowKey={(row) => row.id}
                columns={[
                  {
                    label: t("客户端"),
                    render: (row) => (
                      <ListIdentity name={row.identifier} secondary={row.id} />
                    ),
                  },
                  ...clientColumns(),
                ]}
                actions={(row) => retryButton(ask, endpoint, row)}
              />
            )}
          </DeliveryHistory>
          <DeliveryHistory<ClientDelivery & { user_id: string; kind: string }>
            queue="account-sync"
            data={data}
          >
            {(rows, label, endpoint) => (
              <DataList
                label={label}
                rows={rows}
                rowKey={(row) => row.id}
                columns={[
                  kindColumn,
                  { label: t("客户端"), render: (row) => row.identifier },
                  { label: t("用户 ID"), render: (row) => row.user_id },
                  ...clientColumns(),
                ]}
                actions={(row) => retryButton(ask, endpoint, row)}
              />
            )}
          </DeliveryHistory>
          <Resync data={data} ask={ask} />
        </>
      )}
    </>
  );
}
