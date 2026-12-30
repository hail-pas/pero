import AddRounded from "@mui/icons-material/AddRounded";
import { Alert, Button } from "@mui/material";
import { DataList, ListIdentity } from "@/components/data-list";
import { Panel } from "@/components/page";
import { Status } from "@/components/status";
import { t, useLocale } from "@/i18n";
import { date, lower } from "@/shared/format";
import { isSuper } from "@/shared/permissions";
import { providerKind } from "./labels";
import {
  type DetailProps,
  BasicInfo,
  DetailHeading,
  EnablePanel,
} from "./management-detail";
import { keyFields } from "./signing-key-fields";

export function ProviderDetail({
  data,
  ask,
  editor,
}: DetailProps<"ProviderDetailView">) {
  useLocale();
  const { id, name, kind, enabled } = data.provider;
  const system = lower(kind) === "local";
  const superAdmin = isSuper(data.layout);
  const editable = superAdmin && !system;
  const base = `/dashboard/providers/${id}`;
  return (
    <>
      <DetailHeading
        kind="providers"
        id={id}
        name={name}
        editable={editable}
        error={data.error}
      />
      <BasicInfo
        status={enabled}
        items={[
          [t("标识"), data.provider.code],
          [t("协议"), providerKind(data.provider.kind)],
          ["Issuer", data.provider.issuer],
          ["Client ID", data.provider.client_id],
        ]}
      />
      {system && superAdmin && (
        <Panel
          title={t("签名密钥")}
          description={t(
            "先添加并计划激活新密钥，旧公钥保留至安全撤销时间；撤销会停止旧令牌验签。",
          )}
          action={
            <Button
              startIcon={<AddRounded />}
              onClick={() =>
                editor("添加签名密钥", `${base}/keys/new`, keyFields)
              }
            >
              {t("添加密钥")}
            </Button>
          }
        >
          {data.signing_health && (
            <Alert
              severity={
                data.signing_health.healthy
                  ? data.signing_health.expiring
                    ? "warning"
                    : "success"
                  : "error"
              }
              sx={{ mb: 2 }}
            >
              {!data.signing_health.healthy
                ? t("当前签名能力异常，请检查有效期与私钥")
                : data.signing_health.expiring
                  ? t("签名正常，但密钥将在 30 天内到期，请安排轮换")
                  : t("当前签名能力正常")}
            </Alert>
          )}
          <DataList
            label={t("签名密钥")}
            rows={data.keys}
            rowKey={(key) => key.id}
            emptyText="尚未配置密钥"
            columns={[
              {
                label: "KID",
                render: (key) => (
                  <ListIdentity name={key.kid} secondary={key.algorithm} />
                ),
              },
              {
                label: t("状态"),
                render: (key) => (
                  <Status
                    value={
                      key.revoked_at
                        ? "revoked"
                        : key.active
                          ? "active"
                          : "pending"
                    }
                  />
                ),
              },
              { label: t("计划激活"), render: (key) => date(key.activate_at) },
              { label: t("到期时间"), render: (key) => date(key.expires_at) },
              {
                label: t("可安全撤销时间"),
                render: (key) =>
                  key.active
                    ? t("先激活替代密钥后再退役")
                    : key.safe_revoke_at
                      ? date(key.safe_revoke_at)
                      : t("现在"),
              },
            ]}
            actions={(key) => (
              <>
                {key.activate_at && (
                  <Button
                    size="small"
                    color="inherit"
                    onClick={() =>
                      ask(
                        "取消轮换计划",
                        `${base}/keys/${encodeURIComponent(key.kid)}/schedule`,
                        { activate_at: "" },
                      )
                    }
                  >
                    {t("取消轮换计划")}
                  </Button>
                )}
                <Button
                  size="small"
                  disabled={!!key.revoked_at || key.active}
                  onClick={() =>
                    editor(
                      "轮换计划",
                      `${base}/keys/${encodeURIComponent(key.kid)}/schedule`,
                      [
                        {
                          name: "activate_at",
                          label: "计划激活时间（RFC3339，带时区）",
                          required: true,
                        },
                      ],
                      { activate_at: key.activate_at || "" },
                    )
                  }
                >
                  {t("轮换计划")}
                </Button>
                <Button
                  size="small"
                  disabled={!!key.revoked_at || key.active}
                  onClick={() =>
                    ask(
                      "激活密钥",
                      `${base}/keys/${encodeURIComponent(key.kid!)}/activate`,
                    )
                  }
                >
                  {t("激活")}
                </Button>
                <Button
                  size="small"
                  color="error"
                  disabled={
                    !!key.revoked_at ||
                    key.active ||
                    (!!key.safe_revoke_at &&
                      Date.parse(key.safe_revoke_at) > Date.now())
                  }
                  onClick={() =>
                    ask(
                      "撤销密钥",
                      `${base}/keys/${encodeURIComponent(key.kid!)}/revoke`,
                      {},
                      "撤销会从公钥集移除此密钥，旧令牌将无法验签。确认已超过安全撤销时间？",
                    )
                  }
                >
                  {t("撤销")}
                </Button>
                <Button
                  size="small"
                  color="error"
                  disabled={!!key.revoked_at}
                  onClick={() =>
                    ask(
                      "紧急撤销泄露密钥",
                      `${base}/keys/${encodeURIComponent(key.kid)}/revoke`,
                      { emergency: true },
                      "仅限密钥泄露：立即停止签名并移除公钥，所有旧令牌验签会失败，可能中断登录。确认继续？",
                    )
                  }
                >
                  {t("紧急撤销")}
                </Button>
              </>
            )}
          />
        </Panel>
      )}

      <EnablePanel
        base={base}
        enabled={enabled}
        editable={editable}
        ask={ask}
      />
    </>
  );
}
