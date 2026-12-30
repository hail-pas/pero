import { Button, Dialog, DialogTitle, DialogContent } from "@mui/material";
import { useState } from "react";
import { Link as RouterLink } from "react-router-dom";
import type { ViewDataMap } from "@/api/contracts";
import { DataList } from "@/components/data-list";
import { FieldsForm } from "@/components/forms/fields-form";
import { Heading, Panel } from "@/components/page";
import { PaginationFooter } from "@/components/pagination";
import { Status } from "@/components/status";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { groupPath, groupFields, GroupSearch } from "./group-forms";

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
        <GroupSearch />
        <DataList
          label={t("用户组")}
          rows={data.rows}
          rowKey={(r) => r.id}
          columns={[
            {
              label: t("名称"),
              render: (r) => (
                <Button component={RouterLink} to={groupPath + "/" + r.id}>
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
              ...groupFields,
            ]}
            label={t("创建")}
            submit={async (v) => {
              await mutate(groupPath, {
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
