import {
  Alert,
  Autocomplete,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useCallback, useState } from "react";
import { useNavigate } from "react-router-dom";
import { request, RequestError, requestErrorText } from "@/api/client";
import type {
  GroupItem,
  GroupImpact,
  ViewDataMap,
  Values,
} from "@/api/contracts";
import { FieldsForm, type Field } from "@/components/forms/fields-form";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { dateTimeInput } from "@/shared/format";
import { useAction } from "@/shared/use-action";
import { useDebouncedLookup } from "@/shared/use-debounced-lookup";
import { accessExpiry } from "../expiry";
import { accessDeadline, changeReason } from "../fields";
import { useChangePreview } from "../use-change-preview";
import { groupPath, groupFields } from "./group-forms";

function display(r: GroupImpact) {
  if (r.origin === "none") return t("无资格");
  if (r.origin === "blocked") return t("已禁止");
  if (r.origin === "organization") return t("仅组织空间");
  return accessExpiry(r.until);
}

function optionLabel(o: GroupItem) {
  return o.code ? o.name + " · " + o.code : o.name;
}

type Detail = ViewDataMap["AccessGroupDetailView"];
export type Operation = {
  action: string;
  title: string;
  row?: Detail["rows"][number];
};
export function GroupChange({
  data,
  kind,
  operation,
  mutate,
  close,
}: {
  data: Detail;
  kind: string;
  operation: Operation;
  mutate: Actions["mutate"];
  close: () => void;
}) {
  const { action, title, row } = operation;
  const url = groupPath + "/" + data.id;
  const readPreview = useChangePreview(url, data.csrf_token);
  const [pickerOpen, setPickerOpen] = useState(false);
  const [selected, select] = useState<GroupItem[]>([]);
  const [query, search] = useState("");
  const [preview, setPreview] = useState<{
    before: GroupImpact[];
    after: GroupImpact[];
    revokedInvitations: number;
    targets: GroupItem[];
    values: Values;
    change: string;
  }>();
  const { run, busy, error } = useAction();
  const note = String(preview?.values.reason ?? "").trim();
  const navigate = useNavigate();
  const add = action.startsWith("add_");
  const pick = add && !row;
  const term = action.startsWith("term_");
  const candidates = useCallback(
    async (q: string, signal: AbortSignal) => {
      const res = await request(
        url + "/candidates?" + new URLSearchParams({ kind, q }),
        undefined,
        { signal },
      );
      if (res.view) throw new RequestError("403");
      if (res.redirect) throw new RequestError("401");
      if (!Array.isArray(res.data?.options))
        throw new RequestError("invalid_response");
      return res.data.options;
    },
    [url, kind],
  );
  const {
    data: options = [],
    error: lookupError,
    loading,
  } = useDebouncedLookup(
    candidates,
    pick && pickerOpen && !preview ? query : undefined,
    250,
  );
  async function submit(values: Values) {
    const change = {
      action,
      revision: data.revision,
      ids: row ? [row.id] : selected.map((o) => o.id),
      ...values,
    };
    if (action === "edit" || action === "delete") {
      await mutate(
        url,
        { change: JSON.stringify(change) },
        action === "delete" ? () => navigate(groupPath) : undefined,
      );
      close();
      return;
    }
    const response = await readPreview(change);
    if (!response) return;
    const { data: result, digest } = response;
    if (
      !Array.isArray(result.before) ||
      !Array.isArray(result.after) ||
      typeof result.revoked_invitations !== "number" ||
      !Number.isSafeInteger(result.revoked_invitations) ||
      result.revoked_invitations < 0
    )
      throw new RequestError("invalid_response");
    setPreview({
      before: result.before,
      after: result.after,
      revokedInvitations: result.revoked_invitations,
      targets: selected,
      values,
      change: JSON.stringify({
        ...change,
        preview_digest: digest,
      }),
    });
  }
  const fields: Field[] =
    action === "edit"
      ? groupFields
      : action === "delete"
        ? [
            {
              name: "confirmation",
              required: true,
              label: "输入用户组标识确认删除",
              hint: data.code ?? "",
            },
          ]
        : [...(add || term ? [accessDeadline] : []), changeReason];
  return (
    <Dialog fullWidth maxWidth="sm" open onClose={close}>
      <DialogTitle>
        {title} · {row?.name ?? data.name}
      </DialogTitle>
      <DialogContent>
        {error && <Alert severity="error">{error}</Alert>}
        {preview ? (
          <Stack sx={{ gap: 1 }}>
            {pick && (
              <Typography>
                {kind === "app" ? t("应用") : t("成员")} ·{" "}
                {preview.targets.map(optionLabel).join("、")}
              </Typography>
            )}
            {(add || term) && (
              <Typography>
                {t("截止时间")} · {accessExpiry(preview.values.expires_at)}
              </Typography>
            )}
            {note && (
              <Typography>
                {t("备注")} · {note}
              </Typography>
            )}
            <Typography>
              {t("变更预览")} · {preview.after.length}
            </Typography>
            {preview.revokedInvitations > 0 && (
              <Alert severity="warning">
                {t(
                  "停用后将撤销 {{count}} 份未完成的邀请，重新启用也不会恢复。",
                  {
                    count: preview.revokedInvitations,
                  },
                )}
              </Alert>
            )}
            {!preview.after.length && (
              <Alert severity="info">
                {t("本次操作不改变现有用户的应用资格。")}
              </Alert>
            )}
            {preview.after.map((r, i) => (
              <Stack
                key={i}
                sx={{ borderBottom: 1, borderColor: "divider", py: 1 }}
              >
                <Typography>
                  {r.username}
                  {r.admin ? " · " + t("管理员") : ""} · {r.app}
                </Typography>
                <Typography color="text.secondary" variant="body2">
                  {display(preview.before[i])} → {display(r)}
                </Typography>
              </Stack>
            ))}
          </Stack>
        ) : (
          <>
            {pick && (
              <Autocomplete
                multiple
                sx={{ mt: 1, mb: 2 }}
                options={options}
                onOpen={() => setPickerOpen(true)}
                onClose={() => setPickerOpen(false)}
                loading={loading}
                loadingText={t("正在搜索…")}
                value={selected}
                filterOptions={(o) => o}
                getOptionLabel={optionLabel}
                isOptionEqualToValue={(a, b) => a.id === b.id}
                noOptionsText={t("暂无匹配结果")}
                onInputChange={(_, v) => search(v)}
                onChange={(_, v) => select(v)}
                renderInput={(props) => (
                  <TextField
                    {...props}
                    label={kind === "app" ? t("选择应用") : t("选择成员")}
                    error={!!lookupError}
                    helperText={
                      lookupError && requestErrorText(lookupError.cause)
                    }
                  />
                )}
              />
            )}
            <FieldsForm
              fields={fields}
              initial={
                action === "edit"
                  ? { name: data.name, description: data.description }
                  : {
                      expires_at:
                        term && row?.expires_at
                          ? dateTimeInput(row.expires_at)
                          : "",
                    }
              }
              disabled={pick && !selected.length}
              submit={submit}
              label={
                action === "edit"
                  ? t("保存")
                  : action === "delete"
                    ? t("删除")
                    : t("预览变更")
              }
            />
          </>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={close}>{t("取消")}</Button>
        {preview && (
          <Button
            disabled={busy}
            variant="contained"
            onClick={() =>
              run(async () => {
                await mutate(url, { change: preview.change });
                close();
              })
            }
          >
            {t("确认变更")}
          </Button>
        )}
      </DialogActions>
    </Dialog>
  );
}
