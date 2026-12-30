import {
  Alert,
  Button,
  Dialog,
  DialogContent,
  DialogTitle,
  Stack,
  Tab,
  Tabs,
  Typography,
} from "@mui/material";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import type { ViewDataMap } from "@/api/contracts";
import { DataList } from "@/components/data-list";
import { Heading, Panel } from "@/components/page";
import { PaginationFooter } from "@/components/pagination";
import { InvitationForm } from "@/features/enrollment/invitations";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { date } from "@/shared/format";
import { accessExpiry } from "../expiry";
import { BatchInvites } from "./batch-invites";
import { GroupChange, type Operation } from "./group-change";
import { groupPath, GroupSearch } from "./group-forms";

export function GroupDetail({
  data,
  mutate,
}: { data: ViewDataMap["AccessGroupDetailView"] } & Actions) {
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
        back={groupPath}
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
        <GroupSearch kind={kind} />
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
