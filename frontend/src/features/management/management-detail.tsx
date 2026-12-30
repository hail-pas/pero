import EditRounded from "@mui/icons-material/EditRounded";
import { Alert, Button, Typography } from "@mui/material";
import { Link as RouterLink } from "react-router-dom";
import { errorText } from "@/api/client";
import type { DetailView, ViewDataMap } from "@/api/contracts";
import { Heading, MetaGrid, Panel } from "@/components/page";
import { Status } from "@/components/status";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { names } from "./labels";

export type DetailProps<V extends DetailView> = { data: ViewDataMap[V] } & Pick<
  Actions,
  "ask" | "editor"
>;

export function DetailHeading({
  kind,
  id,
  name,
  editable,
  error,
}: {
  kind: keyof typeof names;
  id: string;
  name: string;
  editable: boolean;
  error: string;
}) {
  return (
    <>
      <Heading
        title={name}
        description={t("{{0}}详情 · {{1}}", {
          "0": t(names[kind]),
          "1": id,
        })}
        back={`/dashboard/${kind}`}
        action={
          editable && (
            <Button
              component={RouterLink}
              to={`/dashboard/${kind}/${id}/edit`}
              variant="contained"
              color="primary"
              startIcon={<EditRounded />}
            >
              {t("编辑")}
            </Button>
          )
        }
      />
      {error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {errorText(error)}
        </Alert>
      )}
    </>
  );
}

export function BasicInfo({
  status,
  items,
}: {
  status: string | boolean;
  items: [string, string | null][];
}) {
  return (
    <Panel title={t("基本信息")} action={<Status value={status} />}>
      <MetaGrid items={items} />
    </Panel>
  );
}
export function EnablePanel({
  base,
  enabled,
  editable,
  ask,
}: {
  base: string;
  enabled: boolean;
  editable: boolean;
  ask: Actions["ask"];
}) {
  return (
    <Panel title={t("状态与安全")}>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        {t("停用会影响新的登录与授权，请确认相关应用已完成迁移。")}
      </Typography>
      <Button
        color="warning"
        disabled={!editable}
        onClick={() =>
          ask(enabled ? "停用" : "启用", `${base}/set-enabled`, {
            enabled: !enabled,
          })
        }
      >
        {t(enabled ? "停用" : "启用")}
      </Button>
    </Panel>
  );
}
