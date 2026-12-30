import {
  Box,
  Button,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useLayoutEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { getJsonObject, RequestError } from "@/api/client";
import type { ViewDataMap, UserOption } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { FieldsForm } from "@/components/forms/fields-form";
import { ListSearch } from "@/components/forms/list-search";
import { Label } from "@/components/label";
import { Heading, Panel } from "@/components/page";
import { PaginationFooter } from "@/components/pagination";
import { UserPicker, type UserLookup } from "@/components/user-picker";
import { t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { filterParams } from "@/shared/filters";
import { AdminPermissions } from "./admin-permissions";

const searchAdmins: UserLookup = async (query, signal) => {
  const result = await getJsonObject<{ users: UserOption[] }>(
    `/dashboard/admins/users?q=${encodeURIComponent(query)}`,
    signal,
  );
  if (!Array.isArray(result.users)) throw new RequestError("invalid_response");
  return result.users;
};

export function AdminRoles({
  data,
  mutate,
  ask,
}: { data: ViewDataMap["AdminRolesView"] } & Pick<Actions, "mutate" | "ask">) {
  useLocale();
  const [params, setParams] = useSearchParams();
  const [editing, setEditing] = useState<Record<string, HTMLButtonElement>>({});
  const returnFocus = useRef<HTMLButtonElement | null>(null);
  const [selected, setSelected] = useState<UserOption | null>(null);
  const [busy, setBusy] = useState(false);
  useLayoutEffect(() => {
    returnFocus.current?.focus();
    returnFocus.current = null;
  }, [editing]);

  function closePermissions(userId: string) {
    returnFocus.current = editing[userId];
    setEditing((previous) => {
      const next = { ...previous };
      delete next[userId];
      return next;
    });
  }

  function filter(name: string, value: string) {
    setEditing({});
    setParams(filterParams({ [name]: value }, params));
  }
  return (
    <>
      <Heading
        title={t("管理员")}
        description={t(
          "超级管理员拥有所有权限；普通管理员按全局能力和具体应用分配权限。",
        )}
      />
      <Panel title={t("管理员列表")}>
        <Stack direction={{ xs: "column", sm: "row" }} sx={{ gap: 2, mb: 3 }}>
          <ListSearch
            label={t("搜索用户名")}
            initial={params.get("q")}
            onSearch={(q) => filter("q", q)}
            showButton={false}
            sx={{ width: { xs: "100%", sm: 320 } }}
          />
          <TextField
            select
            size="small"
            label={t("角色")}
            value={params.get("role") || ""}
            onChange={(e) => filter("role", e.target.value)}
            sx={{ minWidth: 180 }}
          >
            <MenuItem value="">{t("全部")}</MenuItem>
            <MenuItem value="super_admin">{t("超级管理员")}</MenuItem>
            <MenuItem value="admin">{t("普通管理员")}</MenuItem>
          </TextField>
        </Stack>
        <DataList
          label={t("管理员列表")}
          rows={data.rows}
          rowKey={(row) => row.user_id}
          columns={[
            {
              label: t("用户名"),
              render: (row) => <ListIdentity name={row.username} avatar={{}} />,
            },
            {
              label: t("角色"),
              render: (row) => (
                <Label
                  color={row.role === "super_admin" ? "primary" : "default"}
                >
                  {t(row.role === "super_admin" ? "超级管理员" : "普通管理员")}
                </Label>
              ),
            },
          ]}
          actions={(row) => (
            <>
              {row.role === "admin" && row.grants && (
                <Button
                  aria-label={`${t("分配权限")} · ${row.username}`}
                  aria-expanded={Boolean(editing[row.user_id])}
                  disabled={Boolean(editing[row.user_id])}
                  size="small"
                  onClick={(event) => {
                    const trigger = event.currentTarget;
                    setEditing((previous) => ({
                      ...previous,
                      [row.user_id]: trigger,
                    }));
                  }}
                >
                  {t("分配权限")}
                </Button>
              )}
              <Button
                color="error"
                size="small"
                disabled={row.user_id === data.current_user_id}
                onClick={() =>
                  ask(
                    "移除管理员",
                    "/dashboard/admins",
                    { user_id: row.user_id, role: "remove" },
                    () =>
                      t("确认移除 {{0}} 的管理员权限？", { "0": row.username }),
                  )
                }
              >
                {t("移除管理员")}
              </Button>
            </>
          )}
          details={(row) =>
            row.role === "admin" &&
            row.grants &&
            editing[row.user_id] && (
              <AdminPermissions
                row={row}
                data={data}
                mutate={mutate}
                onClose={() => closePermissions(row.user_id)}
              />
            )
          }
        />
        <PaginationFooter
          totalPages={data.total_pages}
          page={data.page}
          count={data.rows.length}
        />
      </Panel>
      <Panel title={t("设置管理员角色")}>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          {t("不能修改自己的管理员角色，请由其他超级管理员操作。")}
        </Typography>
        <Box sx={{ maxWidth: 480 }}>
          <Box sx={{ mb: 3 }}>
            <UserPicker
              lookup={searchAdmins}
              value={selected}
              onChange={setSelected}
              disabled={busy}
              exclude={data.current_user_id}
              label={t("搜索并选择用户")}
              hint={t("输入用户名搜索，仅可选择匹配的用户。")}
            />
          </Box>
          <FieldsForm
            key={selected?.id}
            fields={[
              {
                name: "role",
                label: t("角色"),
                required: true,
                default: "admin",
                options: [
                  ["super_admin", t("超级管理员")],
                  ["admin", t("普通管理员")],
                ],
              },
            ]}
            disabled={!selected || selected.id === data.current_user_id}
            onBusyChange={setBusy}
            submit={async (v) => {
              await mutate("/dashboard/admins", {
                ...v,
                user_id: selected!.id,
              });
              setSelected(null);
            }}
          />
        </Box>
      </Panel>
    </>
  );
}
