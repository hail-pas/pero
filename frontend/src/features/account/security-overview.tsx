import "./security.css";
import ArrowForwardRounded from "@mui/icons-material/ArrowForwardRounded";
import DevicesOutlined from "@mui/icons-material/DevicesOutlined";
import FingerprintOutlined from "@mui/icons-material/FingerprintOutlined";
import KeyOutlined from "@mui/icons-material/KeyOutlined";
import MailOutlineRounded from "@mui/icons-material/MailOutlineRounded";
import PersonRemoveOutlined from "@mui/icons-material/PersonRemoveOutlined";
import SecurityOutlined from "@mui/icons-material/SecurityOutlined";
import VerifiedUserOutlined from "@mui/icons-material/VerifiedUserOutlined";
import { Alert, Box, Button, Card, Stack, Typography } from "@mui/material";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { ViewDataMap } from "@/api/contracts";
import { FieldsForm } from "@/components/forms/fields-form";
import { Panel } from "@/components/page";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { deviceName } from "@/shared/device-name";
import { date } from "@/shared/format";

function SecurityRow({
  icon,
  tone,
  title,
  detail,
  action,
  to,
}: {
  icon: ReactNode;
  tone: string;
  title: string;
  detail: string;
  action?: string;
  to?: string;
}) {
  return (
    <div className="security-row">
      <span className={"icon-tile " + tone}>{icon}</span>
      <Box sx={{ flex: 1, minWidth: 0 }}>
        <Typography variant="subtitle2">{title}</Typography>
        <Typography component="p" variant="caption" color="text.secondary">
          {detail}
        </Typography>
      </Box>
      {to && (
        <Button size="small" component={Link} to={to}>
          {action}
        </Button>
      )}
    </div>
  );
}

export function AccountClosure({
  username,
  ask,
}: { username: string } & Pick<Actions, "ask">) {
  const [expanded, setExpanded] = useState(false);
  const form = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (expanded) form.current?.scrollIntoView({ block: "nearest" });
  }, [expanded]);
  return (
    <Card
      component="section"
      aria-labelledby="account-closure-title"
      sx={{ mt: "var(--panel-gap)", p: { xs: 2, sm: 2.625 } }}
    >
      <Stack
        direction={{ xs: "column", sm: "row" }}
        sx={{ alignItems: { sm: "center" }, gap: 2 }}
      >
        <Box sx={{ flex: 1 }}>
          <Typography component="h2" variant="h6" id="account-closure-title">
            {t("注销账户")}
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
            {t("注销账户会移除个人资料并退出所有会话。")}
          </Typography>
        </Box>
        <Button
          variant="outlined"
          color={expanded ? "inherit" : "error"}
          startIcon={!expanded && <PersonRemoveOutlined />}
          aria-expanded={expanded}
          aria-controls="account-closure-form"
          onClick={() => setExpanded(!expanded)}
          sx={(theme) => ({
            minHeight: 44,
            ...(!expanded &&
              theme.applyStyles("light", { color: "error.dark" })),
          })}
        >
          {t(expanded ? "取消" : "注销账户")}
        </Button>
      </Stack>
      <div id="account-closure-form" ref={form} hidden={!expanded}>
        {expanded && (
          <Box
            sx={{
              display: "grid",
              gridTemplateColumns: { md: "1fr 1fr" },
              alignItems: "start",
              gap: 3,
              mt: 2.5,
              pt: 2.5,
              borderTop: 1,
              borderColor: "divider",
              overflowWrap: "anywhere",
              '& button[type="submit"]': (theme) =>
                theme.applyStyles("light", {
                  bgcolor: "error.dark",
                  "&:hover": { bgcolor: "error.darker" },
                }),
            }}
          >
            <Alert severity="warning">
              {t(
                "此操作不可恢复。所有应用资格和登录凭据将被撤销；管理员须先移除管理员身份。",
              )}
            </Alert>
            <FieldsForm
              fields={[
                {
                  name: "confirmation",
                  label: t("输入当前用户名确认"),
                  hint: t("输入当前用户名 {{0}} 以确认。", { "0": username }),
                  required: true,
                  autoComplete: "off",
                  validate: (value) =>
                    value === username ? undefined : "确认用户名不匹配。",
                },
              ]}
              submit={async (values) => {
                ask(
                  "永久注销账户",
                  "/account/close",
                  values,
                  "确认删除个人资料并撤销全部访问资格？",
                );
              }}
              label={t("永久注销账户")}
              submitColor="error"
            />
          </Box>
        )}
      </div>
    </Card>
  );
}

export function SecurityOverview({
  data,
  managing,
  onManage,
  onSetup,
  children,
}: {
  data: ViewDataMap["SecurityView"];
  managing: boolean;
  onManage: () => void;
  onSetup: () => Promise<void>;
  children: ReactNode;
}) {
  const { readiness, enabled, current_device } = data;
  return (
    <>
      <div className="security-hero">
        <div className="shield-art" aria-hidden>
          <i />
          <i />
          <i />
          <span>
            <VerifiedUserOutlined />
          </span>
        </div>
        <div className="shield-copy">
          <span className="shield-tag">
            <SecurityOutlined />
            {t("账户保护")}
          </span>
          <h2>{t(enabled ? "双重验证已启用" : "启用双重验证")}</h2>
          <p>
            {t(
              enabled
                ? "使用验证器生成的动态验证码保护登录。"
                : "为账户添加验证器，提高登录安全性。",
            )}
          </p>
          {enabled ? (
            <Button
              onClick={onManage}
              aria-expanded={managing}
              aria-controls="authenticator-form"
              endIcon={<ArrowForwardRounded />}
            >
              {t("管理验证器")}
            </Button>
          ) : (
            <FieldsForm
              fields={[]}
              submitSize="medium"
              label={t("开始设置")}
              submit={onSetup}
            />
          )}
        </div>
      </div>
      <div className="panel-grid">
        <Panel
          title={t("登录与恢复")}
          description={t("检查登录凭据和可用的恢复方式。")}
        >
          <SecurityRow
            icon={<KeyOutlined />}
            tone="violet"
            title={t("登录密码")}
            detail={t(
              data.has_password ? "已设置本地密码" : "尚未设置本地密码",
            )}
            action={t("管理密码")}
            to="/account/change-password"
          />
          <SecurityRow
            icon={<MailOutlineRounded />}
            tone="blue"
            title={t("联系方式")}
            detail={t(
              readiness.password_recovery
                ? "已验证联系方式可用于设置或重置本地密码。"
                : "请验证邮箱或手机号；密码恢复还需要管理员配置通知服务。",
            )}
            action={t("管理")}
            to="/account/profile"
          />
          {enabled && (
            <SecurityRow
              icon={<FingerprintOutlined />}
              tone="mint"
              title={t("一次性恢复码")}
              detail={t("剩余 {{0}} 组", {
                "0": readiness.recovery_codes_remaining,
              })}
            />
          )}
        </Panel>
        <Panel
          title={t("登录设备")}
          description={t("检查仍可访问账户的会话。")}
        >
          {current_device && (
            <SecurityRow
              icon={<DevicesOutlined />}
              tone="blue"
              title={deviceName(current_device.user_agent)}
              detail={t("当前设备 · {{0}}", {
                "0": date(current_device.last_seen_at),
              })}
            />
          )}
          <Stack spacing={1} sx={{ mt: 1 }}>
            <Button
              className="queue-more"
              component={Link}
              to="/account/sessions"
              endIcon={<ArrowForwardRounded />}
            >
              {t("管理设备")}
            </Button>
            <Button component={Link} to="/account/identities">
              {t("管理登录方式")}
            </Button>
          </Stack>
        </Panel>
        {children}
      </div>
    </>
  );
}
