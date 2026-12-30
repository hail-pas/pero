import { Alert, Button, MenuItem, Stack, TextField } from "@mui/material";
import { useState } from "react";
import type { ViewDataMap } from "@/api/contracts";
import { Heading, Panel } from "@/components/page";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { dateTimeInput } from "@/shared/format";
import { useAction } from "@/shared/use-action";

// The datetime-local control cannot represent the original offset or sub-ms
// precision. Preserve the server value independently for each untouched field.
function noticeInput(raw: string | null) {
  if (!raw) return "";
  const seconds = new Date(raw).getSeconds();
  return (
    dateTimeInput(raw) + (seconds ? `:${String(seconds).padStart(2, "0")}` : "")
  );
}

function noticeTimestamp(value: string, original: string | null) {
  if (original && value === noticeInput(original)) return original;
  return new Date(value).toISOString();
}

export function PortalSettings({
  data,
  mutate,
}: {
  data: ViewDataMap["PortalSettingsView"]["settings"];
  mutate: Actions["mutate"];
}) {
  const { run, error, busy } = useAction();
  const base = `/dashboard/apps/${data.id}`;
  const [client, setClient] = useState(data.launch_client_id ?? "");
  const selected = data.clients?.find((c) => c.id === client);
  const invalid = !!data.clients && !!client && !selected;
  const [notice, setNotice] = useState(data.notice ?? "");
  const [start, setStart] = useState(() => noticeInput(data.notice_from));
  const [end, setEnd] = useState(() => noticeInput(data.notice_until));
  return (
    <>
      <Heading title={t("门户设置")} description={data.name} back={base} />
      <Panel title={t("应用门户")}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (invalid) return;
            void run(() =>
              mutate(`${base}/portal`, {
                revision: data.revision,
                launch_client_id: data.clients ? client : undefined,
                expected_login_uri: selected?.login_uri,
                notice,
                notice_from: notice.trim()
                  ? noticeTimestamp(start, data.notice_from)
                  : "",
                notice_until: notice.trim()
                  ? noticeTimestamp(end, data.notice_until)
                  : "",
              }),
            );
          }}
        >
          <Stack sx={{ gap: 2 }}>
            {error && <Alert severity="error">{error}</Alert>}
            {data.clients && (
              <TextField
                select
                label={t("空间登录入口")}
                value={client || "home"}
                onChange={(e) =>
                  setClient(e.target.value === "home" ? "" : e.target.value)
                }
                error={invalid}
                helperText={t(
                  "仅绑定支持 tenant_id 并会重新发起授权的客户端。选择应用主页不会传递空间。",
                )}
              >
                <MenuItem value="home">{t("应用主页")}</MenuItem>
                {invalid && (
                  <MenuItem disabled value={client}>
                    {t("原客户端已不可用，请重新选择。")}
                  </MenuItem>
                )}
                {data.clients.map((c) => (
                  <MenuItem key={c.id} value={c.id}>
                    {c.identifier} · {c.login_uri}
                  </MenuItem>
                ))}
              </TextField>
            )}
            <TextField
              label={t("维护公告")}
              multiline
              minRows={3}
              value={notice}
              onChange={(e) => setNotice(e.target.value)}
              helperText={t(
                "所有登录用户可见，最多 300 字。清空内容即可撤下公告。",
              )}
              slotProps={{ htmlInput: { maxLength: 300 } }}
            />
            <Stack direction={{ xs: "column", sm: "row" }} sx={{ gap: 2 }}>
              {(
                [
                  ["开始时间", start, setStart],
                  ["结束时间", end, setEnd],
                ] as const
              ).map(([label, value, set]) => (
                <TextField
                  key={label}
                  fullWidth
                  type="datetime-local"
                  required={!!notice.trim()}
                  value={value}
                  onChange={(e) => set(e.target.value)}
                  slotProps={{
                    inputLabel: { shrink: true },
                    htmlInput: { step: 1 },
                  }}
                  label={t(label)}
                />
              ))}
            </Stack>
            <Button
              type="submit"
              variant="contained"
              disabled={busy || invalid}
            >
              {t("保存更改")}
            </Button>
          </Stack>
        </form>
      </Panel>
    </>
  );
}
