import { Alert, Button, Stack, Typography } from "@mui/material";
import { errorText } from "@/api/client";
import type { PortalListing } from "@/api/contracts";
import { Status } from "@/components/status";
import { t } from "@/i18n";
import { date } from "@/shared/format";

export const endpoint = (app: PortalListing) =>
  `/account/applications/${app.id}`;
export function Summary({ app }: { app: PortalListing }) {
  return (
    <Stack sx={{ alignItems: "flex-start", gap: 0.5 }}>
      <Status
        value={app.status}
        label={t(
          app.status === "active"
            ? "已开通"
            : app.status === "disabled"
              ? "已停用"
              : "尚未加入",
        )}
      />
      {app.request_status === "pending" && (
        <Status value="pending_approval" label={t("申请待审批")} />
      )}
      {app.expiring && (
        <Typography variant="caption" color="warning.main">
          {t("个人资格将在 24 小时内结束")} · {date(app.access?.until)}
          {app.access?.organization && ` · ${t("仍可通过组织访问")}`}
        </Typography>
      )}
      {app.notice && (
        <Alert
          severity="info"
          sx={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
        >
          {app.notice}
        </Alert>
      )}
    </Stack>
  );
}
export function Open({
  app,
  csrf,
  space,
}: {
  app: PortalListing;
  csrf: string;
  space?: string;
}) {
  if (!app.entry_host)
    return (
      <Typography variant="caption">
        {errorText("portal_entry_unavailable")}
      </Typography>
    );
  if (!app.has_space)
    return (
      <Typography variant="caption">
        {t("没有可用空间，请检查组织成员身份与应用准入。")}
      </Typography>
    );
  return (
    <form
      action={`${endpoint(app)}/open`}
      method="post"
      target="_blank"
      rel="noopener noreferrer"
    >
      <input type="hidden" name="csrf_token" value={csrf} />
      {space && <input type="hidden" name="tenant_id" value={space} />}
      <Button
        disabled={!!app.uses_client && !space}
        // A noopener tab cannot report completion. Suppress repeated events
        // from the same gesture, not a deliberate later attempt.
        onClick={(event) => {
          if (event.detail > 1) event.preventDefault();
        }}
        onKeyDown={(event) => {
          if (event.repeat && (event.key === "Enter" || event.key === " "))
            event.preventDefault();
        }}
        title={app.entry_host}
        variant="contained"
        type="submit"
      >
        {t("打开应用")}
      </Button>
    </form>
  );
}
