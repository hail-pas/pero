import { Alert, Button, Stack, TextField, Typography } from "@mui/material";
import { useEffect, useState } from "react";
import { getJsonObject, RequestError, requestErrorText } from "@/api/client";
import type { ViewDataMap } from "@/api/contracts";
import { Panel } from "@/components/page";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";

type Props = { data: ViewDataMap["NotificationListView"]; ask: Actions["ask"] };

type Preview = {
  client_id: string;
  revision: number;
  enabled: boolean;
  accounts: number;
  memberships: number;
  latest: {
    id: string;
    status: "accounts" | "memberships" | "completed" | "cancelled";
    accounts: number;
    memberships: number;
  } | null;
};

export function Resync({ data, ask }: Props) {
  const [client, setClient] = useState("");
  const [review, setReview] = useState<{ client: string; id: string }>();
  const [preview, setPreview] = useState<Preview>();
  const [error, setError] = useState<{ cause: unknown }>();
  useEffect(() => {
    if (!review) return;
    const controller = new AbortController();
    let timer: number | undefined;
    setError(undefined);
    setPreview(undefined);
    const { client } = review;
    let activeClient: string | undefined;
    // The page loader refreshes the full preview on resume. If a dialog
    // prevents that refresh, continue checking the same job at its usual rate.
    function scheduleProgress() {
      window.clearTimeout(timer);
      if (activeClient && document.visibilityState === "visible")
        timer = window.setTimeout(() => update(activeClient), 5000);
    }
    async function update(clientId?: string) {
      activeClient = undefined;
      const params = new URLSearchParams({
        client,
        progress: String(clientId !== undefined),
      });
      try {
        const result = await getJsonObject<Preview>(
          `/dashboard/account-sync-resync?${params}`,
          controller.signal,
        );
        if (controller.signal.aborted) return;
        if (
          typeof result.client_id !== "string" ||
          !result.client_id ||
          !Number.isSafeInteger(result.revision) ||
          typeof result.enabled !== "boolean" ||
          (clientId === undefined &&
            (!Number.isSafeInteger(result.accounts) ||
              !Number.isSafeInteger(result.memberships)))
        )
          throw new RequestError("invalid_response");
        if (clientId !== undefined && result.client_id !== clientId) {
          setPreview(undefined);
          throw new RequestError("resync_unavailable");
        }
        setPreview((current) =>
          clientId !== undefined && current
            ? {
                ...current,
                latest: result.latest,
                enabled: current.revision === result.revision && result.enabled,
              }
            : result,
        );
        if (
          result.latest?.status === "accounts" ||
          result.latest?.status === "memberships"
        ) {
          activeClient = result.client_id;
          scheduleProgress();
        }
      } catch (cause) {
        if (!controller.signal.aborted) setError({ cause });
      }
    }
    void update();
    document.addEventListener("visibilitychange", scheduleProgress);
    return () => {
      document.removeEventListener("visibilitychange", scheduleProgress);
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [review, data]);
  const latest = preview?.latest;
  const status = {
    accounts: t("正在安排账户同步"),
    memberships: t("正在安排租户成员同步"),
    completed: t("已完成入队"),
    cancelled: t("配置已变更，任务已取消"),
  };
  const scope = () =>
    t(
      "客户端 {{0}}：当前 {{1}} 个账户、{{2}} 条租户成员关系，包含已撤权的历史关系。按最新状态分批入队，不重放注销。入队不代表已送达。",
      {
        0: review?.client,
        1: preview?.accounts,
        2: preview?.memberships,
      },
    );
  return (
    <Panel title={t("重新同步当前状态")}>
      <Stack spacing={2}>
        <Stack
          component="form"
          direction={{ xs: "column", sm: "row" }}
          sx={{ alignItems: { sm: "flex-end" } }}
          spacing={2}
          onSubmit={(event) => {
            event.preventDefault();
            setReview({ client: client.trim(), id: crypto.randomUUID() });
          }}
        >
          <TextField
            size="small"
            sx={{ width: { sm: 320 }, maxWidth: "100%" }}
            label={t("重新同步客户端 ID")}
            value={client}
            onChange={(event) => {
              setClient(event.target.value);
              setReview(undefined);
              setPreview(undefined);
              setError(undefined);
            }}
          />
          <Button type="submit" disabled={!client.trim()}>
            {t("查看同步范围")}
          </Button>
        </Stack>
        {error && (
          <Alert severity="error">{requestErrorText(error.cause)}</Alert>
        )}
        {review && !preview && !error && (
          <Typography role="status">{t("正在加载")}</Typography>
        )}
        {latest && (
          <Alert severity={latest.status === "cancelled" ? "warning" : "info"}>
            {t(
              "最近任务 {{0}}：{{1}}。已入队 {{2}} 个账户、{{3}} 条成员关系。",
              {
                0: latest.id,
                1: status[latest.status],
                2: latest.accounts,
                3: latest.memberships,
              },
            )}
          </Alert>
        )}
        {review &&
          preview &&
          !error &&
          (!preview.enabled ? (
            <Alert severity="warning">
              {t(
                "请确认客户端已启用并配置账户同步回调，然后重新查看同步范围。",
              )}
            </Alert>
          ) : (
            <>
              <Typography>{scope()}</Typography>
              {latest?.status !== "accounts" &&
                latest?.status !== "memberships" &&
                latest?.id !== review.id && (
                  <Button
                    variant="contained"
                    sx={{ alignSelf: "flex-start" }}
                    onClick={() =>
                      ask(
                        "重新同步当前状态",
                        `/dashboard/clients/${encodeURIComponent(preview.client_id)}/resync`,
                        { request_id: review.id, revision: preview.revision },
                        scope,
                        { refreshOnly: "page" },
                      )
                    }
                  >
                    {t("重新同步当前状态")}
                  </Button>
                )}
            </>
          ))}
      </Stack>
    </Panel>
  );
}
