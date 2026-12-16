import { AuthLayout } from "./components/auth-layout";
import {
  Alert,
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { Link as RouterLink, useLocation, useNavigate } from "react-router-dom";
import type {
  TenantAdminMembers,
  TenantMember,
  UserOption,
  ViewDataMap,
  ViewEnvelope,
} from "./contracts";
import { useCallback, useState, type ReactNode } from "react";
import { date, request, RequestError } from "./api";
import { UserPicker, type UserLookup } from "./components/user-picker";
import { useAction } from "./use-action";
import { DataList, ListIdentity } from "./components/data-list";
import { Label } from "./components/label";
import type { Actions } from "./shared";
import { Heading, PaginationFooter, Panel, Status, tenantRole } from "./shared";
import { labelValue, t, useLocale } from "./i18n";

function tenantStatus(status: string) {
  const labels: Record<string, string> = {
    active: "正常",
    disabled: "已停用",
    deleted: "已删除",
  };
  return t(Object.hasOwn(labels, status) ? labels[status] : "未知状态");
}

type TenantPage = ViewEnvelope<
  | "TenantAdminView"
  | "TenantAdminDetailView"
  | "TenantListView"
  | "TenantDetailView"
  | "TenantChoiceView"
>;

export function Tenants({
  page,
  ask,
  editor,
  mutate,
}: { page: TenantPage } & Actions) {
  useLocale();
  const { view, data } = page;
  const navigate = useNavigate();
  const { pathname, search: locationSearch, hash } = useLocation();
  function setQuery(key: "q" | "status" | "member_q", value: string) {
    const params = new URLSearchParams(locationSearch);
    if (value) params.set(key, value);
    else params.delete(key);
    params.delete(key === "member_q" ? "member_page" : "page");
    navigate({ pathname, search: params.toString() });
  }

  if (view === "TenantAdminView") {
    return (
      <>
        <Heading
          title={t("租户管理")}
          description={t("统一查看组织、调整成员上限与处理所有者问题")}
        />
        {(data.pending_total_pages > 0 || hash === "#pending-approvals") && (
          <Panel id="pending-approvals" title={t("待审批的组织应用申请")}>
            <DataList
              label={t("待审批的组织应用申请")}
              rows={data.pending_requests}
              rowKey={(item) => `${item.tenant_id}:${item.app_id}`}
              columns={[
                {
                  label: t("组织"),
                  render: (item) => (
                    <ListIdentity
                      name={item.tenant_name}
                      to={`/dashboard/tenants/${item.tenant_id}`}
                      avatar={{ variant: "rounded" }}
                    />
                  ),
                },
                { label: t("应用"), render: (item) => item.app_name },
                { label: t("申请人"), render: (item) => item.requested_by },
                {
                  label: t("状态"),
                  render: (item) => (
                    <Stack direction="row" sx={{ flexWrap: "wrap", gap: 0.5 }}>
                      <Status value="pending_approval" />
                      {item.tenant_status === "disabled" && (
                        <Label color="warning">{t("组织已停用")}</Label>
                      )}
                      {item.app_status === "disabled" && (
                        <Label color="warning">{t("应用已停用")}</Label>
                      )}
                    </Stack>
                  ),
                },
              ]}
              actions={(item) => (
                <Button
                  size="small"
                  component={RouterLink}
                  to={`/dashboard/tenants/${item.tenant_id}#app-${item.app_id}`}
                >
                  {t("处理申请")}
                </Button>
              )}
            />
            {data.pending_total_pages > 1 && (
              <PaginationFooter
                count={data.pending_requests.length}
                totalPages={data.pending_total_pages}
                page={data.pending_page}
                queryKey="pending_page"
                hash="#pending-approvals"
              />
            )}
          </Panel>
        )}
        <Panel title={t("组织租户")}>
          <Stack
            direction={{ xs: "column", sm: "row" }}
            spacing={2}
            sx={{ mb: 2 }}
          >
            <TextField
              size="small"
              label={t("搜索组织（回车）")}
              defaultValue={data.tenants.q}
              key={data.tenants.q}
              onKeyDown={(e) => {
                if (e.key === "Enter")
                  setQuery("q", (e.target as HTMLInputElement).value);
              }}
              sx={{ width: { xs: "100%", sm: 240 } }}
            />
            <TextField
              select
              size="small"
              label={t("状态")}
              value={data.tenants.status}
              onChange={(e) => setQuery("status", e.target.value)}
              sx={{ minWidth: 140 }}
            >
              <MenuItem value="">{t("全部")}</MenuItem>
              {["active", "disabled", "deleted"].map((s) => (
                <MenuItem key={s} value={s}>
                  {tenantStatus(s)}
                </MenuItem>
              ))}
            </TextField>
          </Stack>
          <DataList
            label={t("组织租户")}
            rows={data.tenants.rows}
            rowKey={(row) => row.id}
            emptyText="没有匹配的组织"
            columns={[
              {
                label: t("组织"),
                render: (row) => (
                  <ListIdentity
                    name={row.name}
                    secondary={row.slug}
                    to={`/dashboard/tenants/${row.id}`}
                    avatar={{ variant: "rounded" }}
                  />
                ),
              },
              { label: t("所有者"), render: (row) => row.owner_name || "—" },
              {
                label: t("成员 / 上限"),
                render: (row) => `${row.members} / ${row.max_members}`,
              },
              {
                label: t("状态"),
                render: (row) => (
                  <Stack direction="row" sx={{ flexWrap: "wrap", gap: 0.5 }}>
                    <Status
                      value={row.status}
                      label={tenantStatus(row.status)}
                    />
                    {row.platform_suspended && (
                      <Label color="warning">{t("平台停用")}</Label>
                    )}
                  </Stack>
                ),
              },
              { label: t("创建时间"), render: (row) => date(row.created_at) },
            ]}
            actions={(row) => (
              <>
                <Button
                  size="small"
                  component={RouterLink}
                  to={`/dashboard/tenants/${row.id}`}
                >
                  {t("详情")}
                </Button>
                {row.status !== "deleted" && (
                  <Button
                    size="small"
                    color={row.status === "active" ? "error" : "primary"}
                    onClick={() =>
                      ask(
                        row.status === "active" ? "停用组织" : "恢复组织",
                        `/dashboard/tenants/${row.id}/status`,
                        {
                          status:
                            row.status === "active" ? "disabled" : "active",
                        },
                      )
                    }
                  >
                    {t(row.status === "active" ? "停用" : "恢复")}
                  </Button>
                )}
              </>
            )}
          />
          <PaginationFooter
            totalPages={data.tenants.total_pages}
            page={data.tenants.page}
            count={data.tenants.rows.length}
          />
        </Panel>
      </>
    );
  }

  if (view === "TenantAdminDetailView") {
    const { tenant, members, apps } = data;
    return (
      <>
        <Heading
          title={tenant.name}
          back="/dashboard/tenants"
          description={`${tenant.slug || "—"} · ${tenantStatus(tenant.status)}${tenant.platform_suspended ? ` · ${t("平台停用")}` : ""} · ${labelValue("所有者", tenant.owner_name || "—")}`}
        />
        <Panel title={t("组织设置")}>
          <Stack
            direction={{ xs: "column", sm: "row" }}
            sx={{ alignItems: { sm: "center" } }}
            spacing={2}
          >
            <Typography>
              {labelValue("成员", `${tenant.members}/${tenant.max_members}`)}
            </Typography>
            {tenant.status !== "deleted" && (
              <Button
                variant="outlined"
                onClick={() =>
                  editor(
                    "设置成员上限",
                    `/dashboard/tenants/${tenant.id}/member-limit`,
                    [
                      {
                        name: "max_members",
                        label: "成员上限",
                        type: "number",
                        required: true,
                      },
                    ],
                    { max_members: String(tenant.max_members) },
                  )
                }
              >
                {t("修改上限")}
              </Button>
            )}
            {tenant.status !== "deleted" && (
              <Button
                color={tenant.status === "active" ? "error" : "primary"}
                onClick={() =>
                  ask(
                    tenant.status === "active" ? "停用组织" : "恢复组织",
                    `/dashboard/tenants/${tenant.id}/status`,
                    {
                      status:
                        tenant.status === "active" ? "disabled" : "active",
                    },
                  )
                }
              >
                {t(tenant.status === "active" ? "停用" : "恢复")}
              </Button>
            )}
          </Stack>
          <Typography sx={{ mt: 2 }} color="text.secondary" variant="body2">
            {t("降低成员上限不会移除现有成员，达到上限后不再接受新成员。")}
          </Typography>
        </Panel>
        <Panel
          title={t("应用准入")}
          description={t(
            "仅控制组织是否允许进入应用，业务权限与业务数据由应用自身管理。",
          )}
        >
          <DataList
            label={t("应用准入")}
            rows={apps}
            rowKey={(app) => app.id}
            rowId={(app) => `app-${app.id}`}
            emptyText="当前没有组织型应用"
            columns={[
              {
                label: t("应用"),
                render: (app) => (
                  <ListIdentity
                    name={app.name}
                    secondary={app.code}
                    avatar={{ variant: "rounded" }}
                  />
                ),
              },
              {
                label: t("状态"),
                render: (app) => <Status value={app.status} />,
              },
              {
                label: t("准入"),
                render: (app) => (
                  <Stack direction="row" sx={{ flexWrap: "wrap", gap: 0.5 }}>
                    <Label
                      color={
                        app.organization_access === "open" || app.granted
                          ? "success"
                          : "default"
                      }
                    >
                      {t(
                        app.organization_access === "open"
                          ? "允许所有组织"
                          : app.granted
                            ? "已开通"
                            : "未开通",
                      )}
                    </Label>
                    {app.request_status === "pending" && (
                      <Status value="pending_approval" />
                    )}
                  </Stack>
                ),
              },
            ]}
            actions={(app) => (
              <>
                {app.request_status === "pending" &&
                  app.request_id &&
                  !app.granted &&
                  tenant.status !== "deleted" && (
                    <>
                      {app.status === "active" &&
                        tenant.status === "active" && (
                          <Button
                            size="small"
                            onClick={() =>
                              ask(
                                "批准应用申请",
                                `/dashboard/tenants/${tenant.id}/applications/${app.id}`,
                                {
                                  action: "approve",
                                  request_id: app.request_id,
                                },
                              )
                            }
                          >
                            {t("批准")}
                          </Button>
                        )}
                      <Button
                        size="small"
                        color="error"
                        onClick={() =>
                          ask(
                            "拒绝应用申请",
                            `/dashboard/tenants/${tenant.id}/applications/${app.id}`,
                            { action: "reject", request_id: app.request_id },
                          )
                        }
                      >
                        {t("拒绝")}
                      </Button>
                    </>
                  )}
                {tenant.status !== "deleted" &&
                  app.organization_access === "restricted" &&
                  (app.granted ||
                    (app.status === "active" &&
                      tenant.status === "active")) && (
                    <Button
                      size="small"
                      color={app.granted ? "error" : "primary"}
                      onClick={() =>
                        ask(
                          app.granted ? "撤销应用准入" : "开通应用",
                          `/dashboard/tenants/${tenant.id}/apps/${app.id}`,
                          { action: app.granted ? "revoke" : "grant" },
                        )
                      }
                    >
                      {t(app.granted ? "撤销" : "开通")}
                    </Button>
                  )}
              </>
            )}
          />
        </Panel>
        <Panel title={t("组织成员")}>
          <TenantMembers
            members={members}
            setQuery={setQuery}
            actions={
              tenant.status !== "deleted"
                ? (member) =>
                    member.role !== "owner" && (
                      <Button
                        size="small"
                        onClick={() =>
                          ask(
                            "设为组织所有者",
                            `/dashboard/tenants/${tenant.id}/owner/${member.user_id}`,
                          )
                        }
                      >
                        {t("设为所有者")}
                      </Button>
                    )
                : undefined
            }
          />
        </Panel>
      </>
    );
  }

  if (view === "TenantChoiceView") {
    return (
      <AuthLayout>
        <Heading
          title={t("选择工作空间")}
          description={t("本次授权将限定在选择的个人或组织空间内。")}
        />
        <Box component="form" method="post" action="/oauth2/authorize/tenant">
          <input type="hidden" name="csrf_token" value={data.csrf_token} />
          <input type="hidden" name="token" value={data.token} />
          <Stack spacing={1.5}>
            {data.choices.length === 0 ? (
              <Typography color="text.secondary">
                {t(
                  "当前没有可访问的工作空间。请先加入一个允许使用此应用的组织，或联系管理员开通准入。",
                )}
              </Typography>
            ) : (
              data.choices.map((option) => (
                <Button
                  fullWidth
                  key={option.id}
                  variant="outlined"
                  type="submit"
                  name="tenant_id"
                  value={option.id}
                  sx={{ overflowWrap: "anywhere" }}
                >
                  {option.name} ·{" "}
                  {option.kind === "personal" ? t("个人") : t("组织")}
                </Button>
              ))
            )}
          </Stack>
        </Box>
        {data.choices.length === 0 && (
          <Button component={RouterLink} to="/account/tenants" sx={{ mt: 2 }}>
            {t("管理我的组织")}
          </Button>
        )}
      </AuthLayout>
    );
  }

  if (view === "TenantListView") {
    return (
      <>
        <Heading
          title={t("我的空间与组织")}
          description={t("个人身份统一，个人和组织数据分别存放。")}
          action={
            <Button
              variant="contained"
              disabled={
                !data.creation_policy.enabled ||
                data.creation_policy.tenant_count >=
                  data.creation_policy.max_tenants
              }
              onClick={() =>
                editor("创建组织", "/account/tenants", [
                  { name: "name", label: "组织名称", required: true },
                  { name: "slug", label: "组织标识", required: true },
                ])
              }
            >
              {t("创建组织")}
            </Button>
          }
        />
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          {data.creation_policy.enabled
            ? labelValue(
                "组织创建额度",
                `${data.creation_policy.tenant_count} / ${data.creation_policy.max_tenants}`,
              )
            : t("当前未获组织创建权限；已建立的组织仍可管理。")}
        </Typography>
        <Panel title={t("已加入的工作空间")}>
          <DataList
            label={t("已加入的工作空间")}
            rows={data.tenants}
            rowKey={(space) => space.id}
            columns={[
              {
                label: t("工作空间"),
                render: (space) => (
                  <ListIdentity
                    name={space.name}
                    secondary={space.slug}
                    to={`/account/tenants/${space.id}`}
                    avatar={{ variant: "rounded" }}
                  />
                ),
              },
              {
                label: t("类型"),
                render: (space) =>
                  t(space.kind === "personal" ? "个人" : "组织"),
              },
              {
                label: t("角色"),
                render: (space) => <Label>{tenantRole(space.role)}</Label>,
              },
              {
                label: t("状态"),
                render: (space) => (
                  <Status
                    value={space.status}
                    label={tenantStatus(space.status)}
                  />
                ),
              },
            ]}
            actions={(space) => (
              <Button
                size="small"
                component={RouterLink}
                to={`/account/tenants/${space.id}`}
              >
                {t("详情")}
              </Button>
            )}
          />
        </Panel>
      </>
    );
  }

  const {
    tenant,
    members,
    member_count,
    invitations,
    current_user_id,
    can_invite,
    apps,
  } = data;
  const isOrganization = tenant.kind === "organization";
  const isOwner = tenant.role === "owner";
  const onlyMember = member_count === 1;
  const canManage = isOwner || tenant.role === "admin";

  return (
    <>
      <Heading
        title={tenant.name}
        back="/account/tenants"
        description={isOrganization ? t("组织工作空间") : t("个人工作空间")}
      />
      <Panel title={t(isOrganization ? "组织资料" : "个人空间")}>
        <Stack
          direction="row"
          sx={{ alignItems: "center", flexWrap: "wrap", gap: 2, mb: 2 }}
        >
          <Chip label={tenantRole(tenant.role)} />
          <Chip variant="outlined" label={tenantStatus(tenant.status)} />
          {isOrganization && (
            <Chip
              variant="outlined"
              label={labelValue(
                "成员上限",
                `${member_count}/${tenant.max_members}`,
              )}
            />
          )}
          {tenant.slug && (
            <Typography color="text.secondary">/{tenant.slug}</Typography>
          )}
        </Stack>
        {isOwner && isOrganization && (
          <Button
            variant="outlined"
            onClick={() =>
              editor(
                "修改组织名称",
                `/account/tenants/${tenant.id}/edit`,
                [{ name: "name", label: "组织名称", required: true }],
                { name: tenant.name },
              )
            }
          >
            {t("编辑组织")}
          </Button>
        )}
        {isOrganization && !onlyMember && (
          <Button
            color="error"
            sx={{ ml: 2 }}
            onClick={() =>
              ask("退出组织", `/account/tenants/${tenant.id}/leave`, {}, () =>
                t("退出「{{name}}」后将不能再以此组织身份访问应用。", {
                  name: tenant.name,
                }),
              )
            }
          >
            {t("退出组织")}
          </Button>
        )}
        {isOrganization && isOwner && (
          <Button
            disabled={tenant.status === "disabled" && tenant.platform_suspended}
            sx={{ ml: 2 }}
            color="warning"
            variant="outlined"
            onClick={() =>
              ask(
                tenant.status === "active" ? "停用组织" : "恢复组织",
                `/account/tenants/${tenant.id}/status`,
                { status: tenant.status === "active" ? "disabled" : "active" },
                "组织状态更改会撤销原有租户授权令牌。",
              )
            }
          >
            {t(tenant.status === "active" ? "停用" : "恢复")}
          </Button>
        )}
        {tenant.platform_suspended && (
          <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
            {t("组织已由平台停用，请联系平台管理员恢复。")}
          </Typography>
        )}
      </Panel>

      {isOrganization && isOwner && (
        <Panel
          title={t("组织应用")}
          description={t(
            "申请组织使用应用的资格；具体成员访问与业务角色仍由应用自身控制。",
          )}
        >
          <DataList
            label={t("组织应用")}
            rows={apps}
            rowKey={(app) => app.id}
            emptyText="暂无组织应用"
            columns={[
              {
                label: t("应用"),
                render: (app) => (
                  <ListIdentity
                    name={app.name}
                    secondary={app.code}
                    avatar={{ variant: "rounded" }}
                  />
                ),
              },
              {
                label: t("准入"),
                render: (app) =>
                  app.status === "disabled" ? (
                    <Status value="disabled" label={t("应用已停用")} />
                  ) : app.organization_access === "open" ? (
                    <Label color="success">{t("所有组织可用")}</Label>
                  ) : app.granted ? (
                    <Label color="success">{t("已开通")}</Label>
                  ) : (
                    <Label>{t("未开通")}</Label>
                  ),
              },
              {
                label: t("申请状态"),
                render: (app) =>
                  app.request_status ? (
                    <Status
                      value={
                        app.request_status === "pending"
                          ? "pending_approval"
                          : app.request_status
                      }
                    />
                  ) : (
                    "—"
                  ),
              },
            ]}
            actions={(app) => {
              const pending = app.request_status === "pending";
              if (
                app.organization_access !== "restricted" ||
                app.granted ||
                (!pending &&
                  (app.status !== "active" || tenant.status !== "active"))
              ) {
                return null;
              }
              const label = pending
                ? "撤回申请"
                : app.request_status
                  ? "重新申请"
                  : "申请开通";
              return (
                <Button
                  size="small"
                  color={pending ? "warning" : "primary"}
                  onClick={() =>
                    ask(
                      label,
                      `/account/tenants/${tenant.id}/applications/${app.id}`,
                      pending
                        ? { action: "withdraw", request_id: app.request_id }
                        : { action: "request" },
                    )
                  }
                >
                  {t(label)}
                </Button>
              );
            }}
          />
        </Panel>
      )}

      {isOrganization && (
        <Panel
          title={t("组织成员")}
          action={
            canManage ? <InviteMember data={data} mutate={mutate} /> : undefined
          }
        >
          {!can_invite && canManage && (
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
              {t("组织已停用或达到成员上限，无法继续邀请成员。")}
            </Typography>
          )}
          <TenantMembers
            members={members}
            setQuery={setQuery}
            actions={
              canManage
                ? (member) =>
                    (isOwner || member.role === "member") && (
                      <>
                        {isOwner && member.role !== "owner" && (
                          <Button
                            size="small"
                            onClick={() =>
                              ask(
                                "设为所有者",
                                `/account/tenants/${tenant.id}/members/${member.user_id}`,
                                { action: "owner" },
                              )
                            }
                          >
                            {t("设为所有者")}
                          </Button>
                        )}
                        {isOwner && !onlyMember && member.role !== "member" && (
                          <Button
                            size="small"
                            onClick={() =>
                              ask(
                                "设为成员",
                                `/account/tenants/${tenant.id}/members/${member.user_id}`,
                                { action: "member" },
                              )
                            }
                          >
                            {t("设为成员")}
                          </Button>
                        )}
                        {isOwner && member.role === "member" && (
                          <Button
                            size="small"
                            onClick={() =>
                              ask(
                                "设为管理员",
                                `/account/tenants/${tenant.id}/members/${member.user_id}`,
                                { action: "admin" },
                              )
                            }
                          >
                            {t("设为管理员")}
                          </Button>
                        )}
                        {member.user_id !== current_user_id && (
                          <Button
                            color="error"
                            size="small"
                            onClick={() =>
                              ask(
                                "移除成员",
                                `/account/tenants/${tenant.id}/members/${member.user_id}`,
                                { action: "remove" },
                              )
                            }
                          >
                            {t("移除")}
                          </Button>
                        )}
                      </>
                    )
                : undefined
            }
          />
        </Panel>
      )}

      {isOrganization &&
        isOwner &&
        !tenant.platform_suspended &&
        onlyMember && (
          <Panel title={t("解散组织")}>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
              {t(
                "解散将立即停止该组织访问所有应用，保留历史标识供业务系统对账；此操作不可恢复。",
              )}
            </Typography>
            <Stack spacing={1} sx={{ alignItems: "flex-start" }}>
              <Button
                component={RouterLink}
                to={`/account/reauth?redirect=${encodeURIComponent(`/account/tenants/${tenant.id}`)}`}
                variant="outlined"
              >
                {t("重新认证身份")}
              </Button>
              <Button
                color="error"
                variant="outlined"
                onClick={() =>
                  editor(
                    "确认解散组织",
                    `/account/tenants/${tenant.id}/delete`,
                    [
                      {
                        name: "confirmation",
                        label: "输入组织标识以确认",
                        required: true,
                      },
                    ],
                  )
                }
              >
                {t("解散组织")}
              </Button>
            </Stack>
          </Panel>
        )}

      {canManage && isOrganization && (
        <Panel title={t("邀请记录")}>
          <DataList
            label={t("邀请记录")}
            rows={invitations}
            rowKey={(inv) => inv.id}
            columns={[
              {
                label: t("用户名"),
                render: (inv) => (
                  <ListIdentity name={inv.username || t("已注销用户")} />
                ),
              },
              {
                label: t("角色"),
                render: (inv) => <Label>{tenantRole(inv.role)}</Label>,
              },
              {
                label: t("状态"),
                render: (inv) => (
                  <Status
                    value={inv.status}
                    label={inv.status === "pending" ? t("待接受") : undefined}
                  />
                ),
              },
              { label: t("到期时间"), render: (inv) => date(inv.expires_at) },
            ]}
            actions={(inv) =>
              ["pending", "blocked"].includes(inv.status) &&
              (isOwner || inv.role === "member") && (
                <Button
                  size="small"
                  color="error"
                  onClick={() =>
                    ask(
                      "撤销邀请",
                      `/account/tenants/${tenant.id}/invitations/${inv.id}`,
                    )
                  }
                >
                  {t("撤销")}
                </Button>
              )
            }
          />
        </Panel>
      )}
    </>
  );
}

function InviteMember({
  data: { tenant, can_invite, csrf_token },
  mutate,
}: {
  data: ViewDataMap["TenantDetailView"];
  mutate: Actions["mutate"];
}) {
  const [open, setOpen] = useState(false);
  const [selected, select] = useState<UserOption | null>(null);
  const [role, setRole] = useState("member");
  const { busy, error, clearError, run } = useAction();
  const navigate = useNavigate();
  const base = `/account/tenants/${tenant.id}`;
  const lookup = useCallback<UserLookup>(
    async (q, signal) => {
      if (!/^[a-zA-Z0-9_-]{3,64}$/.test(q)) return [];
      const result = await request(
        `${base}/invitees`,
        { q, csrf_token },
        { signal },
      );
      if (result.view) throw new RequestError("401");
      if (result.redirect && !signal.aborted) {
        const target = new URL(result.redirect, window.location.origin);
        await navigate(target.pathname + target.search, { replace: true });
      }
      return result.data?.users ?? [];
    },
    [base, csrf_token, navigate],
  );
  function choose(user: UserOption | null) {
    select(user);
    setRole("member");
    clearError();
  }
  return (
    <>
      <Button
        variant="contained"
        disabled={!can_invite}
        onClick={() => {
          choose(null);
          setOpen(true);
        }}
      >
        {t("邀请成员")}
      </Button>
      <Dialog
        fullWidth
        maxWidth="sm"
        open={open}
        onClose={() => !busy && setOpen(false)}
      >
        <DialogTitle>
          {t("邀请成员加入「{{name}}」", { name: tenant.name })}
        </DialogTitle>
        <DialogContent>
          <Stack sx={{ gap: 3, pt: 1 }}>
            {error && <Alert severity="error">{error}</Alert>}
            <UserPicker
              lookup={lookup}
              value={selected}
              onChange={choose}
              disabled={busy}
              label={t("搜索并选择用户")}
              hint={t("输入用户名的前 3 个或更多字符，选择要邀请的账户。")}
            />
            <TextField
              select
              label={t("治理角色")}
              value={role}
              disabled={!selected || busy || tenant.role !== "owner"}
              onChange={(e) => setRole(e.target.value)}
              helperText={t(
                "受邀人可在个人中心的「我的申请与邀请」中接受邀请。",
              )}
            >
              <MenuItem value="member">{t("成员")}</MenuItem>
              {tenant.role === "owner" && (
                <MenuItem value="admin">{t("管理员")}</MenuItem>
              )}
            </TextField>
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button disabled={busy} onClick={() => setOpen(false)}>
            {t("取消")}
          </Button>
          <Button
            variant="contained"
            disabled={!selected || busy}
            onClick={() =>
              selected &&
              run(async () => {
                await mutate(`${base}/invitations`, {
                  user_id: selected.id,
                  role,
                });
                setOpen(false);
              })
            }
          >
            {t("确认发送邀请")}
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );
}

function TenantMembers({
  members,
  setQuery,
  actions,
}: {
  members: TenantAdminMembers;
  setQuery: (key: "member_q", value: string) => void;
  actions?: (member: TenantMember) => ReactNode;
}) {
  return (
    <>
      <TextField
        size="small"
        label={t("搜索成员（回车）")}
        defaultValue={members.q}
        key={members.q}
        onKeyDown={(event) => {
          if (event.key === "Enter")
            setQuery("member_q", (event.target as HTMLInputElement).value);
        }}
        sx={{ mb: 2, width: { xs: "100%", sm: 240 } }}
      />
      <DataList
        label={t("组织成员")}
        rows={members.rows}
        rowKey={(member) => member.user_id}
        emptyText="没有匹配的成员"
        columns={[
          {
            label: t("成员"),
            render: (member) => (
              <ListIdentity
                name={member.name || member.username}
                secondary={
                  member.name !== member.username ? member.username : undefined
                }
                avatar={{}}
              />
            ),
          },
          {
            label: t("角色"),
            render: (member) => <Label>{tenantRole(member.role)}</Label>,
          },
          {
            label: t("状态"),
            render: (member) => <Status value={member.status} />,
          },
        ]}
        actions={actions}
      />
      <PaginationFooter
        totalPages={members.total_pages}
        page={members.page}
        count={members.rows.length}
        queryKey="member_page"
      />
    </>
  );
}
