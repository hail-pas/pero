import { Alert, Link } from "@mui/material";
import { useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { errorText } from "@/api/client";
import type { ViewEnvelope, FormView, Values } from "@/api/contracts";
import { userFields } from "@/components/forms/fields";
import { FieldsForm } from "@/components/forms/fields-form";
import { Heading, Panel } from "@/components/page";
import { appFields, appValues } from "@/features/applications/fields";
import {
  invitationEmailField,
  invitationFields,
  invitationValues,
} from "@/features/enrollment/invitation-fields";
import { t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { can, isSuper } from "@/shared/permissions";
import { managementTitles, managementKind } from "./labels";
import { editCategory } from "./app-categories";
import { providerFields } from "./provider-fields";
import { providerPresets } from "./provider-presets";

export function ManagementForm({
  page,
  mutate,
  editor,
}: { page: ViewEnvelope<FormView> } & Actions) {
  useLocale();
  const { view, data } = page;
  const navigate = useNavigate();
  const { pathname: path } = useLocation();
  const kind = managementKind(view);
  const inviting = kind === "users" && data.mode === "create";
  const invitationDomains =
    view === "UserFormView" ? data.invitation_domains : null;
  const [original] = useState(data.form);
  function formFields() {
    if (view === "AppFormView")
      return appFields(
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
      );
    if (view === "ProviderFormView") return providerFields;
    if (inviting)
      return isSuper(data.layout)
        ? invitationFields(invitationDomains ?? [])
        : [invitationEmailField];
    return userFields.filter((field) =>
      ["email", "phone"].includes(field.name)
        ? can(data.layout, "users.contact.update")
        : field.name !== "username" && can(data.layout, "users.update"),
    );
  }

  function submission(values: Values): Values {
    if (view === "AppFormView") return appValues(values, original);
    if (inviting) return invitationValues(values, invitationDomains ?? []);
    // The provider edit form does not expose the logout endpoint.
    if (view === "ProviderFormView" && data.mode === "edit")
      return {
        ...values,
        end_session_endpoint: data.form.end_session_endpoint,
      };
    return values;
  }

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
            fields={formFields().map((field) =>
              data.mode === "edit" && immutableFields.has(field.name)
                ? { ...field, disabled: true }
                : field,
            )}
            initial={
              kind === "apps"
                ? {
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
            submit={(values) =>
              mutate(path, submission(values), () =>
                navigate(`/dashboard/${kind}`),
              )
            }
          />
        )}
      </Panel>
    </>
  );
}
