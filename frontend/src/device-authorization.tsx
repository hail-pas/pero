import { Alert, Button, Stack, Typography } from "@mui/material";
import { useEffect, useState } from "react";
import { AuthorizationScopes } from "./components/authorization-scopes";
import { FieldsForm } from "./forms";
import { t } from "./i18n";
import type { ViewDataMap } from "./contracts";
import type { Actions } from "./shared";

export function DeviceAuthorization({
  data,
  mutate,
}: {
  data: ViewDataMap["DeviceView"];
  mutate: Actions["mutate"];
}) {
  const [code] = useState(
    () =>
      new URLSearchParams(window.location.hash.slice(1)).get("user_code") ?? "",
  );
  const [now, setNow] = useState(() => Date.now());
  const p = data.preview;
  useEffect(() => {
    if (window.location.hash)
      window.history.replaceState(window.history.state, "", "/device");
    if (data.signed_in) sessionStorage.removeItem("pero.device");
    if (!p) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [p, data.signed_in]);
  const [busy, setBusy] = useState(false);
  if (data.result)
    return (
      <Alert severity={data.result === "deny" ? "info" : "success"}>
        {data.result === "deny"
          ? t("已拒绝设备登录。")
          : t("已同意，请回到原设备完成登录。")}
      </Alert>
    );
  if (!data.signed_in)
    return (
      <Button
        variant="contained"
        href="/account/login?redirect=%2Fdevice"
        onClick={() => {
          if (/^[A-Z]{4}-[A-Z]{4}$/.test(code))
            sessionStorage.setItem(
              "pero.device",
              JSON.stringify([code, Date.now() + 600000]),
            );
        }}
      >
        {t("登录并核对设备代码")}
      </Button>
    );
  if (!p)
    return (
      <FieldsForm
        fullWidthSubmit
        label={t("核对设备")}
        fields={[
          {
            name: "user_code",
            label: t("设备上显示的代码"),
            required: true,
            autoComplete: "off",
          },
        ]}
        initial={{ user_code: code || savedCode() }}
        submit={(v) =>
          mutate("/device", { action: "lookup", user_code: v.user_code })
        }
      />
    );
  const seconds = Math.max(0, p.expires_at - Math.floor(now / 1000));
  if (!seconds)
    return (
      <Alert severity="warning">{t("代码已过期，请在原设备重新开始。")}</Alert>
    );
  return (
    <Stack spacing={2}>
      <Typography variant="h4" sx={{ letterSpacing: 3 }}>
        {p.code}
      </Typography>
      <Typography sx={{ overflowWrap: "anywhere" }}>
        {p.app} · {p.client ? `${p.client} (${p.identifier})` : p.identifier}
      </Typography>
      <Typography>
        {data.username} · {seconds}s
      </Typography>
      <AuthorizationScopes scopes={p.scopes} />
      {p.allows_refresh && (
        <Typography variant="body2">
          {t("此设备可保持登录，直到会话到期或你将其退出。")}
        </Typography>
      )}
      <Alert severity="warning">
        {t(
          "仅允许你正在操作且显示相同代码的设备登录。不要批准他人发来的代码。",
        )}
      </Alert>
      {!p.choices.length ? (
        <Button href="/account/applications">{t("申请应用访问")}</Button>
      ) : (
        <>
          {p.evict && (
            <Alert severity="warning">
              {t("继续将退出最早登录此应用的设备。")} {p.evict.slice(-8)}
            </Alert>
          )}
          {p.first_login && (
            <Alert severity="info">
              {t("选择个人空间将为当前账号开通此应用。")}
            </Alert>
          )}
          <FieldsForm
            fullWidthSubmit
            label={p.evict ? t("替换旧设备并登录") : t("允许设备登录")}
            onBusyChange={setBusy}
            fields={[
              {
                name: "tenant_id",
                label: t("选择空间"),
                options: p.choices.map((c) => [c.id, c.name]),
                required: true,
              },
            ]}
            initial={{
              tenant_id: p.choices.length === 1 ? p.choices[0].id : "",
            }}
            submit={(v) =>
              mutate("/device", {
                action: p.evict ? "allow_takeover" : "allow",
                token: p.token,
                tenant_id: v.tenant_id,
              })
            }
          />
        </>
      )}
      <FieldsForm
        fullWidthSubmit
        disabled={busy}
        fields={[]}
        label={t("拒绝登录")}
        submit={() => mutate("/device", { action: "deny", token: p.token })}
      />
    </Stack>
  );
}

function savedCode() {
  try {
    const [code, end] = JSON.parse(
      sessionStorage.getItem("pero.device") ?? "[]",
    );
    return end > Date.now() ? code : "";
  } catch {
    return "";
  }
}
