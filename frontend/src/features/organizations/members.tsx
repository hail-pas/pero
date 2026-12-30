import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  MenuItem,
  Stack,
  TextField,
} from "@mui/material";
import { useCallback, useState, type ReactNode } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { request, RequestError } from "@/api/client";
import type {
  TenantAdminMembers,
  TenantMember,
  UserOption,
  ViewDataMap,
} from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { Label } from "@/components/label";
import { PaginationFooter } from "@/components/pagination";
import { Status } from "@/components/status";
import { UserPicker, type UserLookup } from "@/components/user-picker";
import { invitationEmails } from "@/features/enrollment/invitation-fields";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { filterParams } from "@/shared/filters";
import { useAction } from "@/shared/use-action";
import { tenantRole } from "./labels";

export function InviteMember({
  data: { tenant, can_invite, csrf_token, email_enabled },
  mutate,
}: {
  data: ViewDataMap["TenantDetailView"];
  mutate: Actions["mutate"];
}) {
  const [open, setOpen] = useState(false);
  const [selected, select] = useState<UserOption | null>(null);
  const [role, setRole] = useState("member");
  const [emails, setEmails] = useState<string | null>(null);
  const mail = email_enabled && emails !== null;
  const addresses = mail ? invitationEmails(emails) : [];
  const ready = mail
    ? addresses.length > 0 && addresses.length <= 10
    : !!selected;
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
      if (signal.aborted) return [];
      if (result.redirect) {
        const target = new URL(result.redirect, window.location.origin);
        await navigate(target.pathname + target.search, { replace: true });
        return [];
      }
      if (!Array.isArray(result.data?.users))
        throw new RequestError("invalid_response");
      return result.data.users;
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
          setEmails(null);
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
            {email_enabled && (
              <Button
                disabled={busy}
                onClick={() => {
                  choose(null);
                  setEmails(mail ? null : "");
                }}
              >
                {t(mail ? "选择已有账户" : "通过邮箱邀请")}
              </Button>
            )}
            {mail ? (
              <TextField
                label={t("受邀邮箱")}
                multiline
                minRows={2}
                value={emails}
                disabled={busy}
                error={addresses.length > 10}
                onChange={(e) => {
                  clearError();
                  setEmails(e.target.value);
                }}
                helperText={t(
                  "每行一个邮箱，最多 10 个。整批发送或全部取消。链接有效 72 小时，开户遵循平台审批策略。",
                )}
              />
            ) : (
              <UserPicker
                lookup={lookup}
                value={selected}
                onChange={choose}
                disabled={busy}
                label={t("搜索并选择用户")}
                hint={t("输入用户名的前 3 个或更多字符，选择要邀请的账户。")}
              />
            )}
            <TextField
              select
              label={t("治理角色")}
              value={role}
              disabled={!ready || busy || tenant.role !== "owner"}
              onChange={(e) => setRole(e.target.value)}
              helperText={
                !mail && t("受邀人可在个人中心的「我的申请与邀请」中接受邀请。")
              }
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
            disabled={!ready || busy}
            onClick={() =>
              run(async () => {
                if (mail)
                  await mutate(`${base}/email-invitations`, {
                    emails: addresses.join("\n"),
                    role,
                  });
                else if (selected)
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

export function TenantMembers({
  members,
  actions,
}: {
  members: TenantAdminMembers;
  actions?: (member: TenantMember) => ReactNode;
}) {
  const [params, setParams] = useSearchParams();
  return (
    <>
      <TextField
        size="small"
        label={t("搜索成员（回车）")}
        defaultValue={members.q}
        key={members.q}
        onKeyDown={(event) => {
          if (event.key !== "Enter") return;
          const query = (event.target as HTMLInputElement).value;
          setParams(filterParams({ member_q: query }, params, "member_page"));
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
