import AddRounded from "@mui/icons-material/AddRounded";
import { Button, Stack, Typography } from "@mui/material";
import { lazy, Suspense, useState } from "react";
import { Link as RouterLink } from "react-router-dom";
import { DataList, ListIdentity } from "@/components/data-list";
import { Panel } from "@/components/page";
import { Status } from "@/components/status";
import { appRequestsLink } from "@/features/access/pending-approvals";
import { clientFieldsFor } from "@/features/applications/fields";
import { AccountInvitationButton } from "@/features/enrollment/invitations";
import { labelValue, t, useLocale } from "@/i18n";
import { date, lower } from "@/shared/format";
import { can, isSuper } from "@/shared/permissions";
import { ClientActions } from "./client-actions";
import {
  type DetailProps,
  BasicInfo,
  DetailHeading,
  EnablePanel,
} from "./management-detail";

const AppDeliveries = lazy(async () => ({
  default: (await import("@/features/messaging/delivery-history"))
    .AppDeliveries,
}));

export function AppDetail({
  data,
  ask,
  editor,
  pending,
}: DetailProps<"AppDetailView"> & { pending?: number }) {
  useLocale();
  const { id, system, name, status } = data.app;
  const allowed = (permission: string) => can(data.layout, permission, id);
  const superAdmin = isSuper(data.layout);
  const [showDeliveries, setShowDeliveries] = useState(false);
  const enabled = lower(status) === "active";
  const base = `/dashboard/apps/${id}`;
  const editable = !system && allowed("apps.manage");
  return (
    <>
      <DetailHeading
        kind="apps"
        id={id}
        name={name}
        error={data.error}
        editable={editable}
      />
      <Stack direction="row" sx={{ flexWrap: "wrap", gap: 1, mb: 3 }}>
        {editable && (
          <Button
            component={RouterLink}
            to={`${base}/portal`}
            variant="outlined"
          >
            {t("门户设置")}
          </Button>
        )}
        {!system && superAdmin && (
          <Button
            variant="outlined"
            onClick={() =>
              ask(
                data.app.enforce_mfa ? "取消强制双重验证" : "强制双重验证",
                `${base}/mfa`,
                { enabled: !data.app.enforce_mfa },
                data.app.enforce_mfa
                  ? "恢复为用户自主选择。个人开启的双重验证继续有效。"
                  : "将结束此应用的用户授权会话。所有用户下次进入时都必须完成双重验证。",
              )
            }
          >
            {t(data.app.enforce_mfa ? "取消强制双重验证" : "强制双重验证")}
          </Button>
        )}
        {allowed("deliveries.read") && (
          <Button
            variant="outlined"
            aria-expanded={showDeliveries}
            onClick={() => setShowDeliveries((v) => !v)}
          >
            {t("应用投递记录")}
          </Button>
        )}
        {allowed("clients.diagnose") && (
          <Button
            component={RouterLink}
            to={`${base}/integration`}
            variant="outlined"
            color="inherit"
            size="small"
          >
            {t("接入向导与诊断")}
          </Button>
        )}
        {data.invitation_domains && (
          <AccountInvitationButton
            editor={editor}
            app={data.app}
            domains={data.invitation_domains}
          />
        )}

        {!system && superAdmin && enabled && (
          <Button
            component={RouterLink}
            to={`/dashboard/registration?app=${id}`}
            variant="outlined"
            color="inherit"
            size="small"
          >
            {t("注册策略与邀请")}
          </Button>
        )}
        {!system && allowed("apps.members.read") && (
          <Button
            component={RouterLink}
            to={pending ? appRequestsLink(id) : `${base}/members`}
            variant="outlined"
            color="inherit"
            size="small"
          >
            {pending
              ? `${t("本应用成员")} · ${t("待审批 {{0}} 项", { "0": pending })}`
              : t("本应用成员")}
          </Button>
        )}
      </Stack>
      <BasicInfo
        status={status}
        items={[
          [t("应用标识"), data.app.code],
          [
            t("最大登录设备数"),
            data.app.max_sessions === 0
              ? t("不限制")
              : String(data.app.max_sessions),
          ],
          [
            t("双重验证"),
            data.app.system || data.app.enforce_mfa
              ? t("强制开启")
              : t("由用户选择"),
          ],
          [t("主页"), data.app.homepage_url],
          [t("说明"), data.app.description],
        ]}
      />
      {showDeliveries && allowed("deliveries.read") && (
        <Suspense
          fallback={<Typography role="status">{t("正在加载")}</Typography>}
        >
          <AppDeliveries
            key={data.app.id}
            data={data}
            ask={ask}
            retry={allowed("deliveries.retry")}
          />
        </Suspense>
      )}
      {allowed("clients.read") && (
        <Panel
          title={t("OAuth 客户端")}
          description={t("管理接入应用的客户端、回调地址与密钥轮换。")}
          action={
            <Button
              sx={{ display: allowed("clients.manage") ? undefined : "none" }}
              startIcon={<AddRounded />}
              onClick={() =>
                editor(
                  "新建 OAuth 客户端",
                  "/dashboard/clients/new",
                  clientFieldsFor(superAdmin, system),
                  {},
                  { app_id: id },
                )
              }
            >
              {t("添加客户端")}
            </Button>
          }
        >
          <DataList
            label={t("OAuth 客户端")}
            rows={data.clients}
            rowKey={(client) => client.id}
            emptyText="尚未配置客户端"
            columns={[
              {
                label: t("客户端"),
                render: (client) => (
                  <ListIdentity
                    name={client.name || client.identifier}
                    secondary={
                      client.name && client.name !== client.identifier
                        ? client.identifier
                        : undefined
                    }
                  />
                ),
              },
              {
                label: t("类型"),
                render: (client) =>
                  t(
                    lower(client.type) === "public"
                      ? "公开客户端"
                      : "机密客户端",
                  ),
              },
              {
                label: t("状态"),
                render: (client) => <Status value={client.status} />,
              },
              {
                label: t("凭据"),
                render: (c) =>
                  lower(c.type) !== "confidential" ? (
                    "—"
                  ) : (
                    <Stack spacing={0.5} sx={{ overflowWrap: "anywhere" }}>
                      {c.credential_owner && (
                        <Typography variant="body2">
                          {c.credential_owner}
                        </Typography>
                      )}
                      <Typography variant="caption">
                        {labelValue("签发时间", date(c.secret_issued_at))}
                      </Typography>
                      <Typography
                        variant="caption"
                        color={
                          c.secret_expires_at &&
                          Date.parse(c.secret_expires_at) <= Date.now()
                            ? "error"
                            : "text.secondary"
                        }
                      >
                        {labelValue(
                          "到期时间",
                          c.secret_expires_at
                            ? date(c.secret_expires_at)
                            : t("永久"),
                        )}
                      </Typography>
                      <Typography variant="caption">
                        {labelValue("最近使用", date(c.last_secret_use))}
                      </Typography>
                      {c.secret_idle && (
                        <Typography variant="caption" color="warning.main">
                          {t("近 90 天没有密钥使用记录")}
                        </Typography>
                      )}
                      {c.previous_secret_expires_at && (
                        <Typography variant="caption">
                          {labelValue(
                            "旧密钥最近使用",
                            date(c.last_previous_use),
                          )}
                        </Typography>
                      )}
                    </Stack>
                  ),
              },
              {
                label: t("回调地址"),
                render: (client) =>
                  client.redirect_uris.length ? (
                    <Stack
                      spacing={0.5}
                      sx={{ fontFamily: "monospace", fontSize: 12.5 }}
                    >
                      {client.redirect_uris.map((uri, index) => (
                        <span key={index}>{uri}</span>
                      ))}
                    </Stack>
                  ) : (
                    "—"
                  ),
              },
            ]}
            actions={(client) => (
              <ClientActions
                client={client}
                superAdmin={superAdmin}
                allowed={allowed}
                ask={ask}
                editor={editor}
                system={system}
              />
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
