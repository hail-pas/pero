import { useLocation, useNavigate } from "react-router-dom";
import type { PortalCategory } from "@/api/contracts";
import { Segment } from "@/components/segment";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { filterParams } from "@/shared/filters";

export const categoriesPath = "/dashboard/portal/categories";

export function AppTabs({ superAdmin }: { superAdmin: boolean }) {
  const { pathname, search } = useLocation();
  const navigate = useNavigate();
  const params = new URLSearchParams(search);
  return (
    <Segment
      label={t("应用管理")}
      value={
        pathname === categoriesPath
          ? "categories"
          : params.get("pending") === "true"
            ? "pending"
            : "all"
      }
      options={[
        { value: "all", label: t("全部应用") },
        { value: "pending", label: t("待办应用") },
        ...(superAdmin ? [{ value: "categories", label: t("应用分类") }] : []),
      ]}
      onChange={(value) => {
        if (value === "categories") return navigate(categoriesPath);
        const next = filterParams(
          { pending: value === "pending" ? "true" : "" },
          params,
        );
        navigate({ pathname: "/dashboard/apps", search: next.toString() });
      }}
    />
  );
}

export function editCategory(editor: Actions["editor"], item?: PortalCategory) {
  editor(
    item ? "编辑分类" : "新建分类",
    categoriesPath,
    [
      {
        name: "name",
        label: "分类名称",
        required: true,
        validate: (value) =>
          [...String(value).trim()].length > 40
            ? "分类名称不能超过 40 个字符。"
            : undefined,
      },
      { name: "enabled", label: "启用", type: "checkbox", default: true },
    ],
    item && { name: item.name, enabled: item.enabled },
    { action: "save", id: item?.id, revision: item?.revision ?? 0 },
  );
}
