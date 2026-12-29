import { useState } from "react";
import { Alert, Link } from "@mui/material";
import { editCategory } from "./management";
import { providerPresets } from "./provider-presets";
import { can, isSuper } from "./permissions";
import { useLocation, useNavigate } from "react-router-dom";
import {
  FieldsForm,
  appFields,
  invitationEmailField,
  invitationFields,
  invitationValues,
  providerFields,
  userFields,
} from "./forms";
import type { ViewEnvelope, FormView } from "./contracts";
import { Heading, Panel, managementTitles, type Actions } from "./shared";
import { t, useLocale } from "./i18n";
import { errorText, RequestError } from "./api";

export function ManagementForm({
  page,
  mutate,
  editor,
}: { page: ViewEnvelope<FormView> } & Actions) {
  useLocale();
  const { view, data } = page;
  const navigate = useNavigate();
  const { pathname: path } = useLocation();
  const kind = view.startsWith("App")
    ? "apps"
    : view.startsWith("User")
      ? "users"
      : "providers";
  const inviting = kind === "users" && data.mode === "create";
  const invitationDomains =
    view === "UserFormView" ? data.invitation_domains : null;
  const [original] = useState(data.form);
  const fields =
    view === "AppFormView"
      ? appFields(
          data.categories,
          original.category_id,
          isSuper(data.layout) && (
            <Link
              component="button"
              type="button"
              variant="body2"
              sx={{ minHeight: 28 }}
              onClick={() => editCategory(editor)}
            >
              {t("新建分类")}
            </Link>
          ),
        )
      : kind === "users"
        ? inviting
          ? isSuper(data.layout)
            ? invitationFields(invitationDomains ?? [])
            : [invitationEmailField]
          : userFields.filter((f) =>
              ["email", "phone"].includes(f.name)
                ? can(data.layout, "users.contact.update")
                : f.name !== "username" && can(data.layout, "users.update"),
            )
        : providerFields;
  const immutableFields = new Set(["code"]);
  if (kind === "providers") {
    immutableFields.add("kind");
    for (const name of ["issuer", "client_id", "userinfo_endpoint"]) {
      if (
        data.form[name] &&
        (name !== "userinfo_endpoint" || data.form.kind !== "oidc")
      )
        immutableFields.add(name);
    }
  }
  return (
    <>
      <Heading
        title={t(managementTitles[kind][data.mode])}
        description={
          data.mode === "edit" &&
          (kind === "users" ? data.form.username : data.form.name)
        }
        back={`/dashboard/${kind}`}
      />
      <Panel
        title={t(inviting ? "创建邀请" : "基本信息")}
        description={
          inviting
            ? t("此邀请仅用于创建平台账户。")
            : t("带 * 的字段为必填项，保存后立即生效。")
        }
      >
        {inviting && invitationDomains === null ? (
          <Alert severity="info">{errorText("registration_closed")}</Alert>
        ) : (
          <FieldsForm
            key={path}
            label={inviting ? t("创建邀请") : undefined}
            presets={
              kind === "providers" && data.mode === "create"
                ? providerPresets
                : undefined
            }
            fields={fields.map((field) =>
              data.mode === "edit" && immutableFields.has(field.name)
                ? { ...field, disabled: true }
                : field,
            )}
            initial={
              kind === "apps"
                ? {
                    tenant_mode: "personal",
                    ...data.form,
                    session_limit_mode:
                      Number(data.form.max_sessions) === 0
                        ? "unlimited"
                        : "limited",
                    max_sessions: Number(data.form.max_sessions) || 1,
                  }
                : data.form
            }
            serverError={data.error}
            submit={async (values) => {
              if (kind === "apps") {
                const { session_limit_mode, max_sessions, ...rest } = values;
                const limit =
                  session_limit_mode === "unlimited" ? 0 : Number(max_sessions);
                if (
                  session_limit_mode !== "unlimited" &&
                  (!Number.isInteger(limit) || limit < 1 || limit > 2147483647)
                ) {
                  throw new RequestError("invalid_limited_sessions");
                }
                if (rest.category_id === (original.category_id ?? ""))
                  delete rest.category_id;
                else rest.portal_revision = original.portal_revision;
                await mutate(path, { ...rest, max_sessions: limit }, () =>
                  navigate(`/dashboard/${kind}`),
                );
              } else {
                // The provider edit form does not expose the logout endpoint.
                if (kind === "providers" && data.mode === "edit")
                  values = {
                    ...values,
                    end_session_endpoint: data.form.end_session_endpoint,
                  };
                await mutate(
                  path,
                  inviting
                    ? invitationValues(values, invitationDomains ?? [])
                    : values,
                  () => navigate(`/dashboard/${kind}`),
                );
              }
            }}
          />
        )}
      </Panel>
    </>
  );
}
