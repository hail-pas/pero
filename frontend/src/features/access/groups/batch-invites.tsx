import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useEffect, useState, useRef } from "react";
import { request, RequestError } from "@/api/client";
import type { ViewDataMap } from "@/api/contracts";
import { invitationEmails } from "@/features/enrollment/invitation-fields";
import { t } from "@/i18n";
import { useAction } from "@/shared/use-action";

// Each invitation is a separately authorized, auditable transaction. Never
// replay a successful invitation when the operator corrects a later address.
export function BatchInvites({
  data,
  close,
}: {
  data: ViewDataMap["AccessGroupDetailView"];
  close: () => void;
}) {
  const [emails, setEmails] = useState("");
  const [accepted, setAccepted] = useState(0);
  const { run, busy, error, clearError } = useAction();
  const addresses = invitationEmails(emails);
  const abort = useRef<AbortController | null>(null);
  useEffect(() => () => abort.current?.abort(), []);
  return (
    <Dialog open onClose={busy ? undefined : close} maxWidth="sm" fullWidth>
      <DialogTitle>
        {t("批量入职")} · {data.name}
      </DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          <Typography>
            {t(
              "粘贴单列邮箱，每次最多 10 个。逐项邀请新用户开户入组，遇错停止。已有账户请使用添加成员。",
            )}
          </Typography>
          {accepted > 0 && (
            <Alert severity="success">
              {t("已有 {{n}} 份邀请入队。", { n: accepted })}
            </Alert>
          )}
          {error && <Alert severity="error">{error}</Alert>}
          <TextField
            label={t("受邀邮箱")}
            value={emails}
            onChange={(e) => {
              clearError();
              setEmails(e.target.value);
            }}
            disabled={busy}
            multiline
            minRows={3}
            error={addresses.length > 10}
          />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button disabled={busy} onClick={close}>
          {t("关闭")}
        </Button>
        <Button
          variant="contained"
          disabled={busy || !addresses.length || addresses.length > 10}
          onClick={() =>
            run(async () => {
              abort.current = new AbortController();
              for (const [index, email] of addresses.entries()) {
                const result = await request(
                  "/dashboard/invitations",
                  {
                    csrf_token: data.csrf_token,
                    group: data.id,
                    email,
                    delivery: "email",
                  },
                  {
                    returnTo: location.pathname + location.search,
                    signal: abort.current.signal,
                  },
                );
                if (result.view) throw new RequestError("forbidden");
                if (result.redirect) {
                  location.assign(result.redirect);
                  return;
                }
                if (result.code !== 0)
                  throw new RequestError("invalid_response");
                setAccepted((n) => n + 1);
                setEmails(addresses.slice(index + 1).join("\n"));
              }
            })
          }
        >
          {t("发送邀请")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
