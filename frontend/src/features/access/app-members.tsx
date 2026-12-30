import { Alert, Button, Stack, Typography, Box } from "@mui/material";
import {
  Link as RouterLink,
  useNavigate,
  useSearchParams,
} from "react-router-dom";
import type { ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { exactUsernameField } from "@/components/forms/fields";
import { FieldsForm } from "@/components/forms/fields-form";
import { Heading, Panel } from "@/components/page";
import { PaginationFooter } from "@/components/pagination";
import { Status } from "@/components/status";
import { admissionStatus } from "@/features/enrollment/status";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { filterParams } from "@/shared/filters";
import { date, dateTimeInput } from "@/shared/format";
import { can } from "@/shared/permissions";
import { accessDeadline, changeReason } from "./fields";
import { Sources } from "./sources";

export function AppMembers({
  data,
  mutate,
  ask,
  editor,
}: { data: ViewDataMap["AppMembersView"] } & Actions) {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const endpoint = `/dashboard/apps/${data.app_id}/members`;
  const canManage =
    !data.system && can(data.layout, "apps.members.manage", data.app_id);
  const disabled = data.app_status === "disabled";
  const requestsPage = data.requests_page;
  function showRequestsPage(page: number) {
    const next = new URLSearchParams(params);
    next.set("requests_page", String(page));
    navigate({ search: next.toString(), hash: "#pending-approvals" });
  }
  return (
    <>
      <Heading
        title={t("应用成员")}
        description={data.app_name}
        back={`/dashboard/apps/${data.app_id}`}
        backLabel={t("返回应用详情")}
        action={
          <Button
            component={RouterLink}
            to={`/dashboard/access-diagnostics?app_id=${data.app_id}`}
          >
            {t("访问诊断")}
          </Button>
        }
      />
      {disabled && (
        <Alert severity="info" sx={{ mb: 2 }}>
          {t("应用已停用，重新启用后才能添加成员或恢复访问。")}
        </Alert>
      )}
      {canManage && !disabled && (
        <Panel id="pending-approvals" title={t("待审访问申请")}>
          <DataList
            label={t("待审访问申请")}
            rows={data.requests}
            rowKey={(request) => request.id}
            columns={[
              {
                label: t("申请人"),
                render: (request) => (
                  <ListIdentity
                    name={request.username}
                    secondary={request.request_note}
                    avatar={{}}
                  />
                ),
              },
              {
                label: t("状态"),
                render: (r) => (
                  <Stack>
                    <Status value="pending_approval" />
                    {r.current_until && (
                      <span>
                        {t("当前截止")} · {date(r.current_until)}
                      </span>
                    )}
                    {r.requested_until && (
                      <span>
                        {r.intent === "renew" ? t("续期至") : t("截止时间")} ·{" "}
                        {date(r.requested_until)}
                      </span>
                    )}
                  </Stack>
                ),
              },
            ]}
            actions={(request) => (
              <>
                <Button
                  size="small"
                  onClick={() =>
                    editor(
                      t("限期批准"),
                      endpoint,
                      [
                        {
                          ...accessDeadline,
                          required: true,
                          hint: request.requested_until
                            ? date(request.requested_until)
                            : undefined,
                        },
                      ],
                      {},
                      { action: "approve", request_id: request.id },
                    )
                  }
                >
                  {t("限期批准")}
                </Button>
                <Button
                  size="small"
                  onClick={() =>
                    ask(
                      "批准",
                      endpoint,
                      {
                        action: "approve",
                        request_id: request.id,
                      },
                      () =>
                        t("允许 {{user}} 访问「{{app}}」？", {
                          user: request.username,
                          app: data.app_name,
                        }),
                    )
                  }
                >
                  {t("批准")}
                </Button>
                <Button
                  size="small"
                  color="error"
                  onClick={() =>
                    editor(
                      () =>
                        t("拒绝 {{user}} 对「{{app}}」的访问申请", {
                          user: request.username,
                          app: data.app_name,
                        }),
                      endpoint,
                      [{ name: "reason", label: t("拒绝原因") }],
                      {},
                      { action: "reject", request_id: request.id },
                    )
                  }
                >
                  {t("拒绝")}
                </Button>
              </>
            )}
          />
          {(requestsPage > 1 || data.more_requests) && (
            <Stack
              direction="row"
              sx={{
                justifyContent: "space-between",
                alignItems: "center",
                pt: 1.5,
                borderTop: 1,
                borderColor: "divider",
              }}
            >
              <Typography variant="caption" color="text.secondary">
                {t("第 {{0}} 页", { "0": requestsPage })}
              </Typography>
              <Box>
                <Button
                  size="small"
                  disabled={requestsPage === 1}
                  onClick={() => showRequestsPage(requestsPage - 1)}
                >
                  {t("上一页")}
                </Button>
                <Button
                  size="small"
                  disabled={!data.more_requests}
                  onClick={() => showRequestsPage(requestsPage + 1)}
                >
                  {t("下一页")}
                </Button>
              </Box>
            </Stack>
          )}
        </Panel>
      )}
      {canManage && !disabled && (
        <Panel title={t("添加成员")}>
          <FieldsForm
            fields={[exactUsernameField, accessDeadline]}
            submit={(v) => mutate(endpoint, { ...v, action: "grant" })}
            label={t("授予访问资格")}
          />
        </Panel>
      )}
      <Panel title={t("应用成员")}>
        <Box sx={{ mb: 2 }}>
          <FieldsForm
            filters
            submitSize="small"
            key={`${params.get("q") || ""}:${params.get("status") || ""}`}
            fields={[
              { name: "q", label: t("用户名或昵称") },
              {
                name: "status",
                label: t("状态"),
                options: [
                  ["", t("全部")],
                  ["active", t("已启用")],
                  ["disabled", t("已停用")],
                  ["expiring", t("七天内到期")],
                  ["none", t("无有效来源")],
                  ["group", t("用户组")],
                ],
              },
            ]}
            initial={{
              q: params.get("q") || "",
              status: params.get("status") || "",
            }}
            submit={async (values) =>
              setParams(filterParams(values, params), { flushSync: true })
            }
            label={t("查询")}
          />
        </Box>
        <DataList
          label={t("应用成员")}
          rows={data.rows}
          rowKey={(row) => row.user_id}
          columns={[
            {
              label: t("成员"),
              render: (row) => (
                <ListIdentity
                  name={row.nickname || row.username}
                  secondary={
                    row.nickname !== row.username && row.nickname
                      ? row.username
                      : undefined
                  }
                  avatar={{}}
                />
              ),
            },
            {
              label: t("资格来源"),
              render: (r) => (
                <Stack sx={{ alignItems: "flex-start" }}>
                  <Sources access={r.access} />
                  <Button
                    size="small"
                    component={RouterLink}
                    to={`/dashboard/access-diagnostics?app_id=${data.app_id}&user_id=${r.user_id}`}
                  >
                    {t("访问诊断")}
                  </Button>
                </Stack>
              ),
            },
            {
              label: t("状态"),
              render: (row) => (
                <Status
                  value={row.status}
                  label={
                    row.access?.origin === "none"
                      ? t("无有效来源")
                      : admissionStatus(row.status)
                  }
                />
              ),
            },
          ]}
          actions={
            canManage
              ? (row) => {
                  const expired = row.access?.origin === "none";
                  const blocked = row.status === "disabled" && !expired;
                  if (disabled && blocked) return null;
                  return (
                    <>
                      {row.access?.direct && (
                        <>
                          <Button
                            size="small"
                            onClick={() =>
                              editor(
                                t("调整期限"),
                                endpoint,
                                [accessDeadline, changeReason],
                                {
                                  expires_at: row.access.direct_until
                                    ? dateTimeInput(row.access.direct_until)
                                    : "",
                                },
                                {
                                  action: "set_expiry",
                                  user_id: row.user_id,
                                  access_revision: row.access.revision,
                                },
                              )
                            }
                          >
                            {t("调整期限")}
                          </Button>
                          <Button
                            size="small"
                            onClick={() =>
                              editor(
                                t("移除直接授权"),
                                endpoint,
                                [
                                  {
                                    ...changeReason,
                                    hint: t("其他有效来源将继续生效。"),
                                  },
                                ],
                                {},
                                {
                                  action: "remove_direct",
                                  user_id: row.user_id,
                                  access_revision: row.access.revision,
                                },
                              )
                            }
                          >
                            {t("移除直接授权")}
                          </Button>
                        </>
                      )}
                      {blocked && row.access && (
                        <Button
                          size="small"
                          onClick={() =>
                            editor(
                              t("仅解除禁止"),
                              endpoint,
                              [
                                {
                                  ...changeReason,
                                  hint: t("仅恢复仍然有效的用户组资格。"),
                                },
                              ],
                              {},
                              {
                                action: "unblock",
                                user_id: row.user_id,
                                access_revision: row.access.revision,
                              },
                            )
                          }
                        >
                          {t("仅解除禁止")}
                        </Button>
                      )}
                      {expired && !disabled && (
                        <Button
                          size="small"
                          onClick={() =>
                            editor(
                              t("重新授予"),
                              endpoint,
                              [accessDeadline],
                              {},
                              {
                                action: "grant",
                                user_id: row.user_id,
                                access_revision: row.access.revision,
                              },
                            )
                          }
                        >
                          {t("重新授予")}
                        </Button>
                      )}
                      <Button
                        size="small"
                        color={blocked ? "primary" : "error"}
                        onClick={() =>
                          ask(
                            blocked ? t("授予访问资格") : t("撤销应用访问"),
                            endpoint,
                            {
                              action: blocked ? "restore" : "revoke",
                              user_id: row.user_id,
                              access_revision: row.access.revision,
                            },
                            () =>
                              `${t("用户名")} · ${row.username} · ${blocked ? t("恢复并授予永久直接资格。") : t("禁止所有来源访问此应用。")}`,
                          )
                        }
                      >
                        {blocked
                          ? t("恢复访问")
                          : expired
                            ? t("禁止访问")
                            : t("撤销")}
                      </Button>
                    </>
                  );
                }
              : undefined
          }
        />
        <PaginationFooter
          page={data.page}
          totalPages={data.total_pages}
          count={data.rows.length}
        />
      </Panel>
    </>
  );
}
