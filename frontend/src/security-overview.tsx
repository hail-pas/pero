import "./styles/security.css";
import {
  ArrowForwardRounded,
  DevicesOutlined,
  FingerprintOutlined,
  KeyOutlined,
  MailOutlineRounded,
  SecurityOutlined,
  VerifiedUserOutlined,
} from "@mui/icons-material";
import { Box, Button, Stack, Typography } from "@mui/material";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { FieldsForm } from "./forms";
import { date } from "./api";
import { deviceName } from "./components/device-name";
import type { ViewDataMap } from "./contracts";
import { t } from "./i18n";
import { Panel } from "./shared";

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
      <div className={readiness ? "panel-grid" : undefined}>
        {readiness && (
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
        )}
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
