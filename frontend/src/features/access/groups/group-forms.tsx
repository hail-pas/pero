import { Box } from "@mui/material";
import { FieldsForm, type Field } from "@/components/forms/fields-form";
import { t } from "@/i18n";
import { useListFilters } from "@/shared/filters";

export const groupPath = "/dashboard/groups";
export const groupFields: Field[] = [
  { name: "name", label: "名称", required: true },
  { name: "description", label: "说明", multiline: true },
];

export function GroupSearch({ kind }: { kind?: string }) {
  const { params, apply } = useListFilters();
  return (
    <Box sx={{ mb: 2 }}>
      <FieldsForm
        filters
        key={params.toString()}
        submitSize="small"
        fields={[
          { name: "q", label: "搜索" },
          ...(!kind
            ? [
                {
                  name: "status",
                  label: "状态",
                  options: [
                    ["", "全部"],
                    ["active", "已启用"],
                    ["disabled", "已停用"],
                  ],
                },
              ]
            : []),
        ]}
        initial={{
          q: params.get("q") ?? "",
          status: params.get("status") ?? "",
        }}
        label={t("查询")}
        submit={async (values) => apply(values)}
      />
    </Box>
  );
}
