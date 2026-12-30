import {
  Alert,
  Autocomplete,
  Button,
  Checkbox,
  FormControlLabel,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { request, RequestError } from "@/api/client";
import type { AccessSnapshot, ViewDataMap } from "@/api/contracts";
import { DataList } from "@/components/data-list";
import { Heading, Panel } from "@/components/page";
import { Status } from "@/components/status";
import { Sources } from "@/features/access/sources";
import { tenantRole } from "@/features/organizations/labels";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { date } from "@/shared/format";
import { useAction } from "@/shared/use-action";

type Page = ViewDataMap["UserLifecycleView"];
type Preview = {
  before: AccessSnapshot;
  after: AccessSnapshot;
  digest: string;
};
type Removals = "remove_groups" | "remove_direct" | "leave";

function overview(row: AccessSnapshot) {
  return (
    <Stack
      spacing={1}
      sx={{ alignItems: "flex-start", overflowWrap: "anywhere" }}
    >
      <Status value={row.status} />
      <Typography variant="body2">
        {t("用户组")} · {row.groups.map((g) => g.name).join("、") || "—"}
      </Typography>
      <Typography variant="body2">
        {t("组织")} · {row.organizations.map((o) => o.name).join("、") || "—"}
      </Typography>
      <Typography variant="body2">
        {t("管理员角色")} ·{" "}
        {row.admin === "super_admin"
          ? t("超级管理员")
          : row.admin
            ? t("普通管理员")
            : "—"}{" "}
        · {t("组织创建权限")} · {t(row.can_create ? "已启用" : "未开启")}
      </Typography>
      <Typography variant="body2">
        {t("有效会话 {{count}} 个，待审申请 {{requests}} 项", {
          count: row.sessions,
          requests: row.pending,
        })}
      </Typography>
    </Stack>
  );
}

export function UserLifecycle({
  data,
  mutate,
}: {
  data: Page;
  mutate: Actions["mutate"];
}) {
  const current = data.current;
  const path = `/dashboard/users/${current.id}`;
  const endpoint = path + "/lifecycle";
  const navigate = useNavigate();
  const [, setParams] = useSearchParams();
  const [group, select] = useState<Page["groups"][number] | null>(null);
  const [offboard, setOffboard] = useState(current.status !== "active");
  const [remove, update] = useState<Record<Removals, string[]>>({
    remove_groups: [],
    remove_direct: [],
    leave: [],
  });
  const [revoke, signOut] = useState(false);
  const [reason, explain] = useState("");
  const [confirm, setConfirm] = useState("");
  const [preview, review] = useState<Preview>();
  const { busy, error, run, clearError } = useAction();
  const change = offboard
    ? { offboard, reason }
    : { add_group: group?.id, ...remove, revoke_sessions: revoke, reason };
  const handoff = current.organizations.filter((o) => o.handoff);
  const inactive = busy || !!preview || offboard;
  const selected =
    group || revoke || Object.values(remove).some((ids) => ids.length);
  const canSubmit = reason.trim() && (offboard ? !handoff.length : selected);
  const check = (
    type: Removals,
    id: string,
    label: string,
    blocked = false,
  ) => (
    <FormControlLabel
      key={id}
      label={label}
      disabled={inactive || blocked}
      control={
        <Checkbox
          checked={offboard || remove[type].includes(id)}
          onChange={(_, on) =>
            update({
              ...remove,
              [type]: on
                ? [...remove[type], id]
                : remove[type].filter((v) => v !== id),
            })
          }
        />
      }
    />
  );
  async function inspect() {
    const result = await request(
      endpoint,
      { csrf_token: data.csrf_token, change: JSON.stringify(change) },
      { returnTo: location.pathname + location.search },
    );
    if (result.view) throw new RequestError("forbidden");
    if (result.redirect) {
      await navigate(result.redirect);
      return;
    }
    const p = result.data;
    if (!p?.preview_digest || !p.baseline || !p.proposed)
      throw new RequestError("invalid_response");
    review({ before: p.baseline, after: p.proposed, digest: p.preview_digest });
  }
  const before = preview?.before ?? current;
  const { beforeApps, afterApps, apps } = useMemo(() => {
    const beforeApps = new Map(before.apps.map((a) => [a.id, a]));
    const afterApps = new Map(preview?.after.apps.map((a) => [a.id, a]));
    const apps = preview
      ? [...new Map([...beforeApps, ...afterApps]).values()]
      : before.apps;
    return { beforeApps, afterApps, apps };
  }, [before, preview]);
  return (
    <>
      <Heading
        title={t("入职、调岗与离职")}
        description={current.username}
        back={path}
      />
      {handoff.map((o) => (
        <Alert key={o.id} severity="warning" sx={{ mb: 2 }}>
          {t("这是「{{name}}」唯一启用的所有者，请先完成交接。", {
            name: o.name,
          })}
          <Button component={Link} to={`/dashboard/tenants/${o.id}`}>
            {t("移交所有权")}
          </Button>
        </Alert>
      ))}
      {!preview ? (
        <Panel title={t("权限变更")}>
          <Stack spacing={2}>
            {overview(current)}
            <FormControlLabel
              disabled={busy || current.status !== "active"}
              control={
                <Checkbox
                  checked={offboard}
                  onChange={(_, v) => {
                    setOffboard(v);
                    setConfirm("");
                    clearError();
                  }}
                />
              }
              label={t("离职并收回全部权限")}
            />
            {offboard ? (
              <Alert severity="warning">
                {t(
                  "将停用账户、退出全部设备、移除组织及用户组成员身份、管理员角色和创建组织资格，并禁止原应用访问。重新启用账户不会自动恢复这些权限。",
                )}
              </Alert>
            ) : (
              <>
                <Stack
                  component="form"
                  direction={{ xs: "column", sm: "row" }}
                  spacing={1}
                  onSubmit={(event) => {
                    event.preventDefault();
                    const q = String(
                      new FormData(event.currentTarget).get("q") ?? "",
                    ).trim();
                    setParams(q ? { q } : {});
                  }}
                >
                  <TextField
                    key={data.q}
                    name="q"
                    fullWidth
                    size="small"
                    label={t("按名称或标识搜索用户组")}
                    disabled={busy || !!group}
                    defaultValue={data.q}
                    slotProps={{ htmlInput: { maxLength: 100 } }}
                  />
                  <Button disabled={busy || !!group} type="submit">
                    {t("搜索")}
                  </Button>
                </Stack>
                <Autocomplete
                  options={data.groups}
                  disabled={busy}
                  value={group}
                  onChange={(_, v) => select(v)}
                  getOptionLabel={(g) => g.name + " · " + g.code}
                  isOptionEqualToValue={(a, b) => a.id === b.id}
                  renderInput={(props) => (
                    <TextField
                      {...props}
                      label={t("加入用户组")}
                      helperText={t(
                        "显示前 30 个可加入的组。新关系长期有效，仍受组内应用期限限制。",
                      )}
                    />
                  )}
                />
                {!!current.groups.length && (
                  <Stack>
                    <Typography variant="subtitle2">
                      {t("移出用户组")}
                    </Typography>
                    {current.groups.map((g) =>
                      check(
                        "remove_groups",
                        g.id,
                        [
                          g.name,
                          g.code,
                          g.until && date(g.until),
                          !g.enabled && t("未生效"),
                        ]
                          .filter(Boolean)
                          .join(" · "),
                      ),
                    )}
                  </Stack>
                )}
                {!!current.organizations.length && (
                  <Stack>
                    <Typography variant="subtitle2">{t("移出组织")}</Typography>
                    {current.organizations.map((o) =>
                      check(
                        "leave",
                        o.id,
                        o.name + " · " + tenantRole(o.role),
                        o.handoff,
                      ),
                    )}
                  </Stack>
                )}
                <FormControlLabel
                  disabled={busy}
                  control={
                    <Checkbox
                      checked={revoke}
                      onChange={(_, v) => signOut(v)}
                    />
                  }
                  label={t("同时退出全部设备")}
                />
              </>
            )}
            <TextField
              required
              label={t("变更原因或工单号")}
              value={reason}
              disabled={busy}
              onChange={(e) => explain(e.target.value)}
              slotProps={{ htmlInput: { maxLength: 500 } }}
            />
          </Stack>
        </Panel>
      ) : (
        <Panel title={t("核对变更")}>
          <Stack direction={{ xs: "column", sm: "row" }} spacing={3}>
            <Stack spacing={1}>
              <strong>{t("变更前")}</strong>
              {overview(before)}
            </Stack>
            <Stack spacing={1}>
              <strong>{t("变更后")}</strong>
              {overview(preview.after)}
            </Stack>
          </Stack>
          <Typography sx={{ mt: 2, overflowWrap: "anywhere" }}>
            {reason}
          </Typography>
          {offboard && (
            <TextField
              label={t("输入用户名确认")}
              autoComplete="off"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              sx={{ mt: 2 }}
            />
          )}
        </Panel>
      )}
      <Panel title={t("应用访问资格")}>
        <DataList
          label={t("应用访问资格")}
          rows={apps}
          rowKey={(r) => r.id}
          emptyText="暂无应用访问资格"
          columns={[
            {
              label: t("应用"),
              render: (r) => (
                <>
                  {r.name}
                  {!r.enabled && <Status value="disabled" />}
                </>
              ),
            },
            {
              label: t(preview ? "变更前" : "访问来源"),
              render: (r) => <Sources access={beforeApps.get(r.id)?.access} />,
            },
            ...(preview
              ? [
                  {
                    label: t("变更后"),
                    render: (r: (typeof apps)[number]) => (
                      <Sources access={afterApps.get(r.id)?.access} />
                    ),
                  },
                ]
              : []),
          ]}
          actions={
            inactive
              ? undefined
              : (r) =>
                  r.access.direct &&
                  !r.system &&
                  check("remove_direct", r.id, t("移除直接授权"))
          }
        />
      </Panel>
      {error && <Alert severity="error">{error}</Alert>}
      <Stack direction="row" spacing={2}>
        {preview && (
          <Button
            disabled={busy}
            onClick={() => {
              review(undefined);
              setConfirm("");
              clearError();
            }}
          >
            {t("返回修改")}
          </Button>
        )}
        <Button
          disabled={
            busy ||
            !canSubmit ||
            (!!preview && offboard && confirm !== current.username)
          }
          variant="contained"
          color={offboard ? "error" : "primary"}
          onClick={() =>
            run(async () => {
              if (!preview) return inspect();
              await mutate(
                endpoint,
                {
                  change: JSON.stringify({
                    ...change,
                    confirmation: confirm,
                    preview_digest: preview.digest,
                  }),
                },
                () => navigate(path),
              );
            })
          }
        >
          {t(!preview ? "预览影响" : offboard ? "确认离职并收权" : "确认变更")}
        </Button>
      </Stack>
    </>
  );
}
