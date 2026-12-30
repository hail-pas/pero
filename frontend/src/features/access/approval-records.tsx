import { Alert, Button, Stack, Typography } from "@mui/material";
import { useSearchParams } from "react-router-dom";
import type { ReviewPage, ViewDataMap } from "@/api/contracts";
import { DataList } from "@/components/data-list";
import { dateRangeFields } from "@/components/forms/fields";
import { FieldsForm } from "@/components/forms/fields-form";
import { Panel, Heading } from "@/components/page";
import { PageStepper } from "@/components/pagination";
import { Status } from "@/components/status";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { filterParams } from "@/shared/filters";
import { date, dateTimeInput } from "@/shared/format";
import { accessDeadline } from "./fields";

const kinds = {
  registration: "注册申请",
  organization: "组织应用申请",
  join: "申请访问",
  renew: "申请续期",
};

export function ApprovalRecords({
  review,
  editor,
}: {
  review: ReviewPage;
  editor?: Actions["editor"];
}) {
  const [params, setParams] = useSearchParams();
  const personal = !editor;
  const history = personal || (params.get("status") || "pending") !== "pending";
  function paginate(page: number) {
    const next = new URLSearchParams(params);
    next.set(personal ? "history_page" : "page", String(page));
    setParams(next);
  }
  const title = t(history ? "审批历史" : "待办审批");
  return (
    <Panel title={title}>
      {editor && (
        <FieldsForm
          key={params.toString()}
          filters
          fields={[
            { name: "q", label: "申请人、应用或组织" },
            {
              name: "kind",
              label: "申请类型",
              options: [
                ["", "全部"],
                ...Object.entries(kinds).map(
                  ([key, label]): [string, string] => [key, label],
                ),
              ],
            },
            {
              name: "status",
              label: "审批状态",
              options: [
                ["pending", "待审批"],
                ["history", "审批历史"],
                ["approved", "已批准"],
                ["rejected", "已拒绝"],
                ["closed", "已关闭"],
              ],
            },
            ...dateRangeFields("申请开始时间", "申请结束时间"),
          ]}
          initial={{
            q: params.get("q"),
            kind: params.get("kind"),
            status: params.get("status") || "pending",
            from: dateTimeInput(params.get("from") ?? ""),
            to: dateTimeInput(params.get("to") ?? ""),
          }}
          submitSize="small"
          label={t("查询")}
          submit={async (values) => setParams(filterParams(values))}
        />
      )}
      {review.items.some((r) => r.urgent) && (
        <Alert severity="warning">
          {t("标记的申请已等待超过 24 小时，或将在一小时内失效。")}
        </Alert>
      )}
      <DataList
        label={title}
        rows={review.items}
        rowKey={(r) => r.event_id}
        emptyText="没有匹配的申请"
        columns={[
          {
            label: t("申请"),
            render: (r) => (
              <Stack sx={{ overflowWrap: "anywhere" }}>
                <strong>{t(kinds[r.kind])}</strong>
                {[r.app_name, r.tenant_name].filter(Boolean).join(" · ") ||
                  t("平台账户")}
                {!personal && <span>{r.applicant || r.request_id}</span>}
                {r.note && <Typography variant="body2">{r.note}</Typography>}
              </Stack>
            ),
          },
          {
            label: t("申请时间"),
            render: (r) => (
              <Stack>
                <span>{date(r.requested_at)}</span>
                {r.requested_until && (
                  <span>
                    {t("申请期限")} · {date(r.requested_until)}
                  </span>
                )}
                {r.expires_at && (
                  <Typography
                    color={r.urgent ? "warning.main" : "text.secondary"}
                    variant="body2"
                  >
                    {t("办理截止")} · {date(r.expires_at)}
                  </Typography>
                )}
              </Stack>
            ),
          },
          {
            label: t("状态"),
            render: (r) => (
              <Stack sx={{ alignItems: "flex-start" }}>
                <Status
                  value={r.status === "pending" ? "pending_approval" : r.status}
                />
                {r.urgent && (
                  <Typography variant="caption" color="warning.main">
                    {t("优先处理")}
                  </Typography>
                )}
                {r.decided_at && (
                  <span>
                    {[r.reviewer, date(r.decided_at)]
                      .filter(Boolean)
                      .join(" · ")}
                  </span>
                )}
                {r.approved_until && (
                  <span>
                    {t("授权截止")} · {date(r.approved_until)}
                  </span>
                )}
                {r.reason && (
                  <Typography variant="body2" sx={{ overflowWrap: "anywhere" }}>
                    {r.reason}
                  </Typography>
                )}
              </Stack>
            ),
          },
        ]}
        actions={
          history || !editor
            ? undefined
            : (r) => {
                const enrollment = r.kind === "registration";
                const organization = r.kind === "organization";
                const url = enrollment
                  ? `/dashboard/enrollments/${r.request_id}`
                  : organization
                    ? `/dashboard/tenants/${r.tenant_id}/applications/${r.app_id}`
                    : `/dashboard/apps/${r.app_id}/members`;
                const target = [r.applicant, r.tenant_name, r.app_name]
                  .filter(Boolean)
                  .join(" · ");
                const decide = (approve: boolean) =>
                  editor(
                    () =>
                      t(
                        approve ? "批准申请 · {{name}}" : "拒绝申请 · {{name}}",
                        { name: target },
                      ),
                    url,
                    [
                      ...(!organization && !enrollment && approve
                        ? [
                            {
                              ...accessDeadline,
                              hint: r.requested_until
                                ? t("留空沿用申请期限，最多至 {{end}}。", {
                                    end: date(r.requested_until),
                                  })
                                : "留空为永久授权。",
                            },
                          ]
                        : []),
                      {
                        name: "reason",
                        label: approve ? "审批意见" : "拒绝原因",
                        hint:
                          organization && approve
                            ? "批准后，符合资格的成员可在该组织中重新授权。"
                            : undefined,
                      },
                    ],
                    {},
                    {
                      action: approve ? "approve" : "reject",
                      ...(enrollment ? {} : { request_id: r.request_id }),
                    },
                  );
                return (
                  <>
                    <Button
                      size="small"
                      disabled={!r.can_approve}
                      onClick={() => decide(true)}
                    >
                      {t("批准")}
                    </Button>
                    <Button
                      size="small"
                      color="error"
                      onClick={() => decide(false)}
                    >
                      {t("拒绝")}
                    </Button>
                  </>
                );
              }
        }
      />
      <PageStepper page={review.page} more={review.more} onPage={paginate} />
    </Panel>
  );
}

export function ApprovalQueue({
  review,
  editor,
}: {
  review: ViewDataMap["ApprovalQueueView"]["review"];
  editor: Actions["editor"];
}) {
  return (
    <>
      <Heading
        title={t("访问审批")}
        description={t("处理应用访问、账户注册和组织的待办申请。")}
      />
      <ApprovalRecords review={review} editor={editor} />
    </>
  );
}
