import {
  Alert,
  Autocomplete,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Stack,
  Tab,
  Tabs,
  TextField,
  Typography,
} from "@mui/material";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  Link as RouterLink,
  useNavigate,
  useSearchParams,
} from "react-router-dom";
import { request, RequestError, requestErrorText } from "@/api/client";
import type {
  GroupItem,
  GroupImpact,
  ViewDataMap,
  Values,
} from "@/api/contracts";
import { DataList } from "@/components/data-list";
import { FieldsForm, type Field } from "@/components/forms/fields-form";
import { Heading, Panel } from "@/components/page";
import { PaginationFooter } from "@/components/pagination";
import { Status } from "@/components/status";
import { invitationEmails } from "@/features/enrollment/invitation-fields";
import { InvitationForm } from "@/features/enrollment/invitations";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { date, dateTimeInput } from "@/shared/format";
import { useAction } from "@/shared/use-action";
import { useDebouncedLookup } from "@/shared/use-debounced-lookup";
import { accessExpiry } from "./expiry";
import { accessDeadline, changeReason } from "./fields";

const base = "/dashboard/groups";
const info: Field[] = [
  { name: "name", label: "名称", required: true },
  { name: "description", label: "说明", multiline: true },
];
function Search({ kind }: { kind?: string }) {
  const [params, set] = useSearchParams();
  return (
    <Box sx={{ mb: 2 }}>
      <FieldsForm
        filters
        key={params.toString()}
        submitSize="small"
        fields={[
          { name: "q", label: "搜索" },
          ...(!kind
            ? [
                {
                  name: "status",
                  label: "状态",
                  options: [
                    ["", "全部"],
                    ["active", "已启用"],
                    ["disabled", "已停用"],
                  ],
                },
              ]
            : []),
        ]}
        initial={{
          q: params.get("q") ?? "",
          status: params.get("status") ?? "",
        }}
        label={t("查询")}
        submit={async (v) =>
          set({
            ...(kind ? { kind } : {}),
            q: String(v.q || ""),
            status: String(v.status || ""),
          })
        }
      />
    </Box>
  );
}

export function AccessGroups({
  data,
  mutate,
}: { data: ViewDataMap["AccessGroupsView"] } & Actions) {
  const [create, setCreate] = useState(false);
  return (
    <>
      <Heading
        title={t("用户组")}
        description={t("按组分配普通应用的访问资格。组织准入仍单独生效。")}
        action={
          <Button variant="contained" onClick={() => setCreate(true)}>
            {t("新建用户组")}
          </Button>
        }
      />
      <Panel title={t("全部用户组")}>
        <Search />
        <DataList
          label={t("用户组")}
          rows={data.rows}
          rowKey={(r) => r.id}
          columns={[
            {
              label: t("名称"),
              render: (r) => (
                <Button component={RouterLink} to={base + "/" + r.id}>
                  {r.name}
                </Button>
              ),
            },
            { label: t("标识"), render: (r) => r.code },
            { label: t("成员"), render: (r) => r.members },
            { label: t("应用"), render: (r) => r.apps },
            { label: t("状态"), render: (r) => <Status value={r.status} /> },
          ]}
        />
        <PaginationFooter
          page={data.page}
          totalPages={data.total_pages}
          count={data.rows.length}
        />
      </Panel>
      <Dialog fullWidth open={create} onClose={() => setCreate(false)}>
        <DialogTitle>{t("新建用户组")}</DialogTitle>
        <DialogContent>
          <FieldsForm
            fields={[
              {
                name: "code",
                label: "标识",
                required: true,
                hint: "使用字母、数字、点、短横线或下划线，创建后不可修改。",
              },
              ...info,
            ]}
            label={t("创建")}
            submit={async (v) => {
              await mutate(base, {
                change: JSON.stringify({ ...v, action: "create" }),
              });
              setCreate(false);
            }}
          />
        </DialogContent>
      </Dialog>
    </>
  );
}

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
type Operation = {
  action: string;
  title: string;
  row?: Detail["rows"][number];
};
function GroupChange({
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
  const url = base + "/" + data.id;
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
        action === "delete" ? () => navigate(base) : undefined,
      );
      close();
      return;
    }
    const res = await request(
      url,
      { csrf_token: data.csrf_token, change: JSON.stringify(change) },
      { returnTo: location.pathname + location.search },
    );
    if (res.view) throw new RequestError("403");
    if (res.redirect) {
      location.assign(res.redirect);
      return;
    }
    const result = res.data;
    if (
      !result?.preview_digest ||
      typeof result.preview_digest !== "string" ||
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
        preview_digest: result.preview_digest,
      }),
    });
  }
  const fields: Field[] =
    action === "edit"
      ? info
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

export function GroupDetail({ data, mutate }: { data: Detail } & Actions) {
  const [params, set] = useSearchParams();
  const apps = params.get("kind") === "app",
    kind = apps ? "app" : "member";
  const [op, open] = useState<Operation>();
  const [inviting, setInviting] = useState(false);
  const [batch, setBatch] = useState(false);
  const enabled = data.status === "active";
  const add = apps ? t("绑定应用") : t("添加成员");
  return (
    <>
      <Heading
        title={data.name}
        description={[data.code, data.description].filter(Boolean).join(" · ")}
        back={base}
        action={
          <Stack direction="row" sx={{ flexWrap: "wrap" }}>
            <Button
              onClick={() => open({ action: "edit", title: t("编辑用户组") })}
            >
              {t("编辑")}
            </Button>
            <Button
              color={enabled ? "warning" : "primary"}
              onClick={() =>
                open({
                  action: enabled ? "disable" : "enable",
                  title: enabled ? t("停用用户组") : t("启用用户组"),
                })
              }
            >
              {enabled ? t("停用") : t("启用")}
            </Button>
            {!enabled && (
              <Button
                color="error"
                onClick={() =>
                  open({ action: "delete", title: t("删除用户组") })
                }
              >
                {t("删除")}
              </Button>
            )}
          </Stack>
        }
      />
      <Panel
        title={
          <Tabs value={kind} onChange={(_, kind) => set({ kind })}>
            <Tab value="member" label={t("成员")} />
            <Tab value="app" label={t("应用")} />
          </Tabs>
        }
        action={
          <>
            {!apps && data.invitation_domains && (
              <Button onClick={() => setBatch(true)}>{t("批量入职")}</Button>
            )}
            {!apps && data.invitation_domains && (
              <Button variant="outlined" onClick={() => setInviting(true)}>
                {t("创建邀请")}
              </Button>
            )}
            <Button
              variant="contained"
              onClick={() => open({ action: "add_" + kind, title: add })}
            >
              {add}
            </Button>
          </>
        }
      >
        <Alert severity="info" sx={{ mb: 2 }}>
          {enabled
            ? t(
                "用户组可在所有已准入的空间授予应用资格。成员与应用绑定中较早的截止时间生效。",
              )
            : t("此组已停用。配置成员和应用后，启用才会授予资格。")}
        </Alert>
        <Search kind={kind} />
        <DataList
          label={apps ? t("应用") : t("成员")}
          rows={data.rows}
          rowKey={(r) => r.id}
          columns={[
            { label: t("名称"), render: (r) => r.name },
            {
              label: apps ? t("标识") : t("昵称"),
              render: (r) => r.code ?? "—",
            },
            { label: t("授予时间"), render: (r) => date(r.granted_at) },
            {
              label: t("截止时间"),
              render: (r) => accessExpiry(r.expires_at),
            },
          ]}
          actions={(row) => (
            <>
              {!row.expires_at || Date.parse(row.expires_at) > Date.now() ? (
                <Button
                  onClick={() =>
                    open({ action: "term_" + kind, title: t("调整期限"), row })
                  }
                >
                  {t("调整期限")}
                </Button>
              ) : (
                <Button
                  onClick={() =>
                    open({ action: "add_" + kind, title: t("重新授予"), row })
                  }
                >
                  {t("重新授予")}
                </Button>
              )}
              <Button
                color="error"
                onClick={() =>
                  open({
                    action: "remove_" + kind,
                    title: apps ? t("解绑应用") : t("移除成员"),
                    row,
                  })
                }
              >
                {t("移除")}
              </Button>
            </>
          )}
        />
        <PaginationFooter
          page={data.page}
          totalPages={data.total_pages}
          count={data.rows.length}
        />
      </Panel>
      {batch && data.invitation_domains && (
        <BatchInvites data={data} close={() => setBatch(false)} />
      )}
      {inviting && data.invitation_domains && (
        <Dialog fullWidth open onClose={() => setInviting(false)}>
          <DialogTitle>
            {t("创建邀请")} · {data.name}
          </DialogTitle>
          <DialogContent>
            <Typography color="text.secondary" variant="body2" sx={{ mb: 2 }}>
              {t("受邀人开户后将自动加入此组。已有账号请使用“添加成员”。")}
            </Typography>
            <InvitationForm
              domains={data.invitation_domains}
              target={{ group: data.id }}
              mutate={mutate}
              close={() => setInviting(false)}
            />
          </DialogContent>
        </Dialog>
      )}
      {op && (
        <GroupChange
          data={data}
          operation={op}
          kind={kind}
          close={() => open(undefined)}
          mutate={mutate}
        />
      )}
    </>
  );
}

// Each invitation is a separately authorized, auditable transaction. Never
// replay a successful invitation when the operator corrects a later address.
function BatchInvites({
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
