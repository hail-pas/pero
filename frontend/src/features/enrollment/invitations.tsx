import { Button } from "@mui/material";
import type { AppSummary } from "@/api/contracts";
import { FieldsForm } from "@/components/forms/fields-form";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import {
  invitationValues,
  invitationExceptionFields,
  invitationFields,
} from "./invitation-fields";

export function AccountInvitationButton({
  editor,
  app,
  domains,
}: {
  editor: Actions["editor"];
  app: AppSummary;
  domains: string[];
}) {
  return (
    <Button
      size="small"
      variant="outlined"
      color="inherit"
      onClick={() =>
        editor(
          () => t("邀请开户 · {{name}}", { name: app.name }),
          "/dashboard/invitations",
          invitationExceptionFields(domains, true),
          {},
          {
            app: app.id,
            delivery: "account_link",
          },
        )
      }
    >
      {t("邀请开户")}
    </Button>
  );
}

export function InvitationForm({
  domains,
  target,
  mutate,
  close,
}: {
  domains: string[];
  target: { app: string | null } | { group: string };
  mutate: Actions["mutate"];
  close?: () => void;
}) {
  return (
    <FieldsForm
      fields={invitationFields(domains)}
      submit={async (values) => {
        await mutate("/dashboard/invitations", {
          ...invitationValues(values, domains),
          ...target,
        });
        close?.();
      }}
      onCancel={close}
      label={t("创建邀请")}
    />
  );
}
