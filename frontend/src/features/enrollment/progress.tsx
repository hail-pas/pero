import { Alert, Button, Stack, Typography, Box } from "@mui/material";
import { useLocation, useNavigate, useSearchParams } from "react-router-dom";
import type { Values, ProgressList, ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { FieldsForm } from "@/components/forms/fields-form";
import { Panel } from "@/components/page";
import { PaginationFooter } from "@/components/pagination";
import { Status } from "@/components/status";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { filterParams } from "@/shared/filters";
import { date } from "@/shared/format";
import { useAction } from "@/shared/use-action";
import { admissionStatus } from "./status";

export function Progress({
  data,
  actions,
}: {
  data: ProgressList | ViewDataMap["EnrollmentAdminView"];
  actions: Actions;
}) {
  const [params] = useSearchParams();
  const { hash } = useLocation();
  const navigate = useNavigate();
  const { error: failure, busy, run } = useAction();
  const admin = "policy" in data;
  const title = t(admin ? "最近申请与邀请" : "开户申请与邀请");
  const allApps = params.has("all_apps")
    ? params.get("all_apps") === "true"
    : !admin || !data.policy.app_id;
  const showProgress = (next: URLSearchParams) =>
    navigate({ search: next.toString(), hash }, { flushSync: true });
  const update = async (values: Values) =>
    showProgress(filterParams(values, params));
  return (
    <Panel
      id={admin ? "pending-approvals" : undefined}
      title={title}
      description={
        admin &&
        [
          allApps ? t("平台、应用和用户组") : data.app_name || t("平台账户"),
          t("待审批 {{0}} 项", { "0": data.pending_count || 0 }),
        ].join(" · ")
      }
    >
      {failure && <Alert severity="error">{failure}</Alert>}
      <FieldsForm
        filters
        submitSize="small"
        key={params.toString()}
        fields={[
          {
            name: "q",
            label: admin
              ? t("搜索邮箱、手机号、应用或用户组")
              : t("搜索邮箱、手机号或应用"),
          },
          {
            name: "status",
            label: t("状态"),
            options: [
              ["", t("全部")],
              ...[
                "pending_verification",
                "pending_approval",
                "ready",
                "completed",
                "rejected",
                "revoked",
                "expired",
              ].map((s) => [s, admissionStatus(s)] as [string, string]),
            ],
          },
          ...(admin
            ? [{ name: "all_apps", label: t("查询全部范围"), type: "checkbox" }]
            : []),
        ]}
        initial={{
          q: params.get("q") || "",
          status: params.get("status") || "",
          all_apps: allApps,
        }}
        submit={update}
        label={t("查询")}
      />
      <Box sx={{ mt: 3 }}>
        <DataList
          label={title}
          rows={data.rows}
          rowKey={(row) => row.id}
          columns={[
            {
              label: t("联系方式"),
              render: (row) => (
                <ListIdentity name={row.email || t("无联系方式")} />
              ),
            },
            {
              label: t("范围"),
              render: (row) =>
                row.organization_role
                  ? t("组织邀请 · {{name}}", { name: row.app_name })
                  : row.group_invitation
                    ? row.group_name
                      ? t("用户组 · {{name}}", { name: row.group_name })
                      : t("用户组")
                    : row.app_name || t("平台账户"),
            },
            {
              label: t("类型"),
              render: (row) => t(row.invitation ? "邀请" : "申请"),
            },
            {
              label: t("状态"),
              render: (row) => (
                <Stack sx={{ alignItems: "flex-start", gap: 0.5 }}>
                  <Status
                    value={row.status}
                    label={admissionStatus(row.status)}
                  />
                  {row.reason && (
                    <Typography variant="caption" color="text.secondary">
                      {row.reason}
                    </Typography>
                  )}
                </Stack>
              ),
            },
            { label: t("创建时间"), render: (row) => date(row.created_at) },
            { label: t("到期时间"), render: (row) => date(row.expires_at) },
          ]}
          actions={(r) => (
            <>
              {admin && r.status === "pending_approval" && (
                <>
                  <Button
                    size="small"
                    onClick={() =>
                      actions.ask(
                        "批准申请",
                        `/dashboard/enrollments/${r.id}`,
                        { action: "approve" },
                      )
                    }
                  >
                    {t("批准")}
                  </Button>
                  <Button
                    size="small"
                    color="warning"
                    onClick={() =>
                      actions.editor(
                        "拒绝原因",
                        `/dashboard/enrollments/${r.id}`,
                        [
                          {
                            name: "reason",
                            label: "拒绝原因",
                            multiline: true,
                          },
                        ],
                        {},
                        { action: "reject" },
                      )
                    }
                  >
                    {t("拒绝")}
                  </Button>
                </>
              )}
              {["pending_verification", "pending_approval", "ready"].includes(
                r.status,
              ) && (
                <>
                  {!admin && (
                    <Button
                      size="small"
                      disabled={busy}
                      onClick={() =>
                        run(() =>
                          actions.mutate(`/account/enrollments/${r.id}`, {
                            action: "continue",
                          }),
                        )
                      }
                    >
                      {t("继续办理")}
                    </Button>
                  )}
                  {admin && r.invitation && !r.organization_role && (
                    <Button
                      size="small"
                      onClick={() =>
                        actions.ask(
                          "获取激活链接",
                          `/dashboard/enrollments/${r.id}`,
                          { action: "issue_link" },
                          "将签发新链接，旧链接会立即失效。",
                        )
                      }
                    >
                      {t("获取激活链接")}
                    </Button>
                  )}
                  {r.email && (
                    <Button
                      size="small"
                      onClick={() =>
                        actions.ask(
                          "重发办理链接",
                          `${admin ? "/dashboard" : "/account"}/enrollments/${r.id}`,
                          { action: "resend" },
                          () =>
                            t(
                              "新链接将发送至 {{contact}}，旧链接会立即失效。",
                              { contact: r.email },
                            ),
                        )
                      }
                    >
                      {t("重发")}
                    </Button>
                  )}
                  <Button
                    size="small"
                    color="warning"
                    onClick={() =>
                      actions.ask(
                        admin ? "撤销流程" : "撤回申请",
                        `${admin ? "/dashboard" : "/account"}/enrollments/${r.id}`,
                        { action: admin ? "revoke" : "withdraw" },
                      )
                    }
                  >
                    {admin ? t("撤销") : t("撤回")}
                  </Button>
                </>
              )}
            </>
          )}
        />
      </Box>
      <PaginationFooter
        page={data.page || 1}
        totalPages={data.total_pages || 1}
        count={data.rows.length}
        hash={hash}
      />
    </Panel>
  );
}
