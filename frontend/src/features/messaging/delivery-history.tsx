import { Alert, Button, Stack, Typography } from "@mui/material";
import { useEffect, useReducer, useState, type ReactNode } from "react";
import { getJsonObject, RequestError, requestErrorText } from "@/api/client";
import type { ClientDelivery, ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { dateRangeFields } from "@/components/forms/fields";
import { FieldsForm } from "@/components/forms/fields-form";
import { Panel } from "@/components/page";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { filterParams } from "@/shared/filters";
import {
  clientColumns,
  kinds,
  retryButton,
  statuses,
} from "./delivery-columns";

type Notifications = ViewDataMap["NotificationListView"];
type Summary = {
  pending: number;
  overdue: number;
  failing: number;
  oldest_seconds: number;
};
type Page<Row> = { rows: Row[]; next: string | null; summary: Summary | null };

export function DeliveryHistory<Row extends ClientDelivery>({
  queue,
  data,
  ask,
  children,
}: {
  queue: "account-sync" | "logout";
  data: Notifications | ViewDataMap["AppDetailView"];
  ask: Actions["ask"];
  children: (
    rows: Row[],
    label: string,
    retry: (row: Row) => ReactNode,
  ) => ReactNode;
}) {
  const title = t(queue === "account-sync" ? "账户同步通知" : "应用注销通知");
  const endpoint =
    "app" in data
      ? `/dashboard/apps/${data.app.id}/deliveries/${queue}`
      : `/dashboard/${queue}-deliveries`;
  const [filters, setFilters] = useState("");
  const [cursors, setCursors] = useState<string[]>([]);
  const [page, setPage] = useState<Page<Row>>();
  const [revision, refresh] = useReducer((n: number) => n + 1, 0);
  const [summary, setSummary] = useState<Summary>();
  // Cursor pages omit the summary. Only reuse it within the same dashboard snapshot.
  useEffect(() => setSummary(undefined), [data, revision]);
  const [error, setError] = useState<{ cause: unknown }>();
  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams(filters);
    const before = cursors.at(-1);
    if (before) params.set("before", before);
    setError(undefined);
    setPage(undefined);
    // Defer until the effect survives setup/cleanup (including StrictMode).
    async function readPage() {
      if (controller.signal.aborted) return;
      try {
        const result = await getJsonObject<Page<Row>>(
          `${endpoint}?${params}`,
          controller.signal,
        );
        if (controller.signal.aborted) return;
        if (
          !Array.isArray(result.rows) ||
          (result.next !== null && typeof result.next !== "string")
        )
          throw new RequestError("invalid_response");
        setPage(result);
        if (result.summary) setSummary(result.summary);
      } catch (cause) {
        if (!controller.signal.aborted) setError({ cause });
      }
    }
    queueMicrotask(readPage);
    return () => controller.abort();
  }, [data, endpoint, filters, cursors, revision]);
  const rows = page?.rows;
  return (
    <Panel
      title={title}
      action={<Button onClick={() => setCursors([])}>{t("刷新")}</Button>}
    >
      <Stack spacing={2} sx={{ mb: 2 }}>
        {summary && (
          <Alert
            severity={summary.overdue || summary.failing ? "warning" : "info"}
          >
            {t(
              "本队列全部客户端（不受筛选影响）：待投递 {{0}} 条，最老等待 {{1}} 秒，延迟超过 5 分钟 {{2}} 条，至少失败 3 次 {{3}} 条。",
              {
                0: summary.pending,
                1: summary.oldest_seconds,
                2: summary.overdue,
                3: summary.failing,
              },
            )}
          </Alert>
        )}
        <FieldsForm
          filters
          submitSize="small"
          label={t("查询")}
          fields={[
            { name: "client", label: t("客户端 ID（精确匹配）") },
            {
              name: "status",
              label: t("投递状态"),
              options: [
                ["", t("全部")],
                ...Object.entries(statuses).map(([key, [label]]) => [
                  key,
                  label,
                ]),
              ],
            },
            ...dateRangeFields(),
          ]}
          submit={async (values) => {
            const params = filterParams({
              ...values,
              client: String(values.client ?? "").trim(),
            });
            setFilters(params.toString());
            setCursors([]);
          }}
        />
      </Stack>
      {error ? (
        <Alert severity="error">{requestErrorText(error.cause)}</Alert>
      ) : !rows ? (
        <Typography role="status">{t("正在加载")}</Typography>
      ) : (
        children(rows, title, (row) => retryButton(ask, endpoint, row, refresh))
      )}
      <Stack direction="row" sx={{ justifyContent: "flex-end" }}>
        <Button
          disabled={!cursors.length}
          onClick={() => setCursors(cursors.slice(0, -1))}
        >
          {t("上一页")}
        </Button>
        <Button
          disabled={!page?.next}
          onClick={() => page?.next && setCursors([...cursors, page.next])}
        >
          {t("下一页")}
        </Button>
      </Stack>
    </Panel>
  );
}

export function AppDeliveries({
  data,
  ask,
  retry,
}: {
  data: ViewDataMap["AppDetailView"];
  ask: Actions["ask"];
  retry: boolean;
}) {
  return (
    <>
      {(["account-sync", "logout"] as const).map((queue) => (
        <DeliveryHistory<ClientDelivery & { kind?: string }>
          key={queue}
          data={data}
          ask={ask}
          queue={queue}
        >
          {(rows, label, retryAction) => (
            <DataList
              label={label}
              rows={rows}
              rowKey={(row) => row.id}
              columns={[
                {
                  label: t("客户端"),
                  render: (row) => (
                    <ListIdentity
                      name={row.identifier}
                      secondary={
                        row.kind && Object.hasOwn(kinds, row.kind)
                          ? t(kinds[row.kind])
                          : row.id
                      }
                    />
                  ),
                },
                ...clientColumns(),
              ]}
              actions={
                retry ? (row) => row.can_retry && retryAction(row) : undefined
              }
            />
          )}
        </DeliveryHistory>
      ))}
    </>
  );
}
