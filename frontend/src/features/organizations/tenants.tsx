import { Button, Typography } from "@mui/material";
import { Link as RouterLink } from "react-router-dom";
import type { ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { Label } from "@/components/label";
import { Heading, Panel } from "@/components/page";
import { Status } from "@/components/status";
import { labelValue, t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { tenantRole, tenantStatus, workspaceName } from "./labels";

export function TenantList({
  data,
  editor,
}: {
  data: ViewDataMap["TenantListView"];
  editor: Actions["editor"];
}) {
  useLocale();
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
                  name={workspaceName(space)}
                  secondary={space.slug}
                  to={`/account/tenants/${space.id}`}
                  avatar={{ variant: "rounded" }}
                />
              ),
            },
            {
              label: t("类型"),
              render: (space) => t(space.kind === "personal" ? "个人" : "组织"),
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
