import "./auth-layout.css";
import { Box, Stack, Typography } from "@mui/material";
import type { ReactNode } from "react";
import { t, useLocale } from "@/i18n";
import { LanguageSwitcher } from "@/i18n/language-switcher";
import { ThemeSwitcher } from "@/theme/theme-switcher";
import { Brand } from "./brand";
import { FilingLink } from "./filing-link";
import { IdentityGraphic } from "./identity-graphic";

export function AuthLayout({
  children,
  wide = false,
}: {
  children: ReactNode;
  wide?: boolean;
}) {
  useLocale();
  return (
    <Box className="auth-layout">
      <section className="auth-visual">
        <Brand />
        <div className="auth-message">
          <span className="auth-kicker">{t("Pero 身份认证")}</span>
          <Typography variant="h2">
            {t("一个账户，")}
            <br />
            {t("连接你的世界。")}
          </Typography>
          <Typography color="text.secondary">
            {t("从身份验证到日常管理，让每一次访问都简单、安全。")}
          </Typography>
          <IdentityGraphic variant="auth" />
        </div>
        <small>OAuth 2.0 · OpenID Connect · Single Sign-On</small>
      </section>
      <main className="auth-area">
        <header>
          <span className="auth-mobile-brand">
            <Brand />
          </span>
          <Stack direction="row" sx={{ alignItems: "center" }}>
            <ThemeSwitcher />
            <LanguageSwitcher />
          </Stack>
        </header>
        <div className={"auth-body auth-entry" + (wide ? " auth-wide" : "")}>
          {children}
          <footer>
            <FilingLink />
          </footer>
        </div>
      </main>
    </Box>
  );
}
