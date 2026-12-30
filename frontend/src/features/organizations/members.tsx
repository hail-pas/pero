import type { ReactNode } from "react";
import type { TenantAdminMembers, TenantMember } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { ListSearch } from "@/components/forms/list-search";
import { Label } from "@/components/label";
import { PaginationFooter } from "@/components/pagination";
import { Status } from "@/components/status";
import { t } from "@/i18n";
import { useListFilters } from "@/shared/filters";
import { tenantRole } from "./labels";

export function TenantMembers({
  members,
  actions,
}: {
  members: TenantAdminMembers;
  actions?: (member: TenantMember) => ReactNode;
}) {
  const { apply } = useListFilters("member_page");
  return (
    <>
      <ListSearch
        label={t("搜索成员（回车）")}
        initial={members.q}
        showButton={false}
        onSearch={(member_q) => apply({ member_q })}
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
