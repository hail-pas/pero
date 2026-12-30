import AddRounded from "@mui/icons-material/AddRounded";
import { Button, Card } from "@mui/material";
import type { ViewDataMap } from "@/api/contracts";
import { DataList } from "@/components/data-list";
import { Heading } from "@/components/page";
import { Status } from "@/components/status";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { AppTabs, categoriesPath, editCategory } from "./app-categories";
import { names } from "./labels";

export function PortalCategories({
  data,
  editor,
  ask,
}: { data: ViewDataMap["PortalCategoriesView"] } & Actions) {
  return (
    <>
      <Heading
        title={t("{{0}}管理", { "0": t(names.apps) })}
        description={t(
          "新建或编辑应用时可选择分类。停用或删除分类后，关联的应用将显示为未分类。",
        )}
        action={
          <Button
            variant="contained"
            startIcon={<AddRounded />}
            onClick={() => editCategory(editor)}
          >
            {t("新建分类")}
          </Button>
        }
      />
      <Card>
        <div className="list-controls">
          <AppTabs superAdmin />
        </div>
        <DataList
          label={t("应用分类")}
          rows={data.categories}
          rowKey={(item) => item.id}
          columns={[
            { label: t("分类名称"), render: (item) => item.name },
            {
              label: t("状态"),
              render: (item) => <Status value={item.enabled} />,
            },
          ]}
          actions={(item) => (
            <>
              <Button size="small" onClick={() => editCategory(editor, item)}>
                {t("编辑")}
              </Button>
              <Button
                size="small"
                color="error"
                onClick={() =>
                  ask(
                    "删除分类",
                    categoriesPath,
                    { id: item.id, revision: item.revision, action: "delete" },
                    () =>
                      t("删除「{{0}}」后，关联的应用将归入未分类。", {
                        "0": item.name,
                      }),
                  )
                }
              >
                {t("删除")}
              </Button>
            </>
          )}
        />
      </Card>
    </>
  );
}
