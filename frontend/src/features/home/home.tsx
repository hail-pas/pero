import "./home.css";
import AppsOutlined from "@mui/icons-material/AppsOutlined";
import ArrowForwardRounded from "@mui/icons-material/ArrowForwardRounded";
import ChevronRightRounded from "@mui/icons-material/ChevronRightRounded";
import FingerprintOutlined from "@mui/icons-material/FingerprintOutlined";
import GitHub from "@mui/icons-material/GitHub";
import GroupsOutlined from "@mui/icons-material/GroupsOutlined";
import ShieldOutlined from "@mui/icons-material/ShieldOutlined";
import { Button, Container } from "@mui/material";
import { Link } from "react-router-dom";
import type { ViewDataMap } from "@/api/contracts";
import { Brand } from "@/components/brand";
import { FilingLink } from "@/components/filing-link";
import { IdentityGraphic } from "@/components/identity-graphic";
import { t, useLocale } from "@/i18n";
import { LanguageSwitcher } from "@/i18n/language-switcher";
import { ThemeSwitcher } from "@/theme/theme-switcher";

const highlights = [
  {
    to: "/account/applications",
    title: "跨应用单点登录",
    detail: "登录一次，即可打开已授权的应用，也可在这里申请新的访问权限。",
    icon: AppsOutlined,
  },
  {
    to: "/account/identities",
    title: "多种登录方式",
    detail: "用用户名、邮箱或手机号登录，也可绑定第三方账号。",
    icon: FingerprintOutlined,
  },
  {
    to: "/account/security",
    title: "双重验证与设备管理",
    detail: "为登录添加验证器，查看在线设备，随时退出不再使用的会话。",
    icon: ShieldOutlined,
  },
  {
    to: "/account/tenants",
    title: "组织与工作空间",
    detail: "个人与团队数据分开管理。组织管理员可邀请成员，为团队申请应用。",
    icon: GroupsOutlined,
  },
] as const;

export function Home({ data }: { data: ViewDataMap["HomeView"] }) {
  useLocale();
  return (
    <div className="home-page">
      <Container maxWidth="lg">
        <header className="home-header">
          <Brand />
          <div className="home-tools">
            <ThemeSwitcher />
            <LanguageSwitcher />
            <Button
              component={Link}
              to={data.layout ? "/account/profile" : "/account/login"}
              color="inherit"
            >
              {t(data.layout ? "个人中心" : "登录")}
            </Button>
            {!data.layout && (
              <Button
                component={Link}
                to="/sso/register?entry=platform"
                variant="contained"
                className="home-primary"
              >
                {t("注册账户")}
              </Button>
            )}
          </div>
        </header>
        <main>
          <section className="home-hero" aria-labelledby="home-title">
            <div className="home-intro">
              <span className="home-eyebrow">{t("统一身份认证平台")}</span>
              <h1 id="home-title">
                Pero <span>{t("用户中心")}</span>
              </h1>
              <p>
                {t(
                  "用一个账户访问团队应用，管理组织和登录设备。你的应用也可以通过标准协议接入 Pero。",
                )}
              </p>
              <div className="home-actions">
                <Button
                  component={Link}
                  to="/account/applications"
                  variant="contained"
                  size="large"
                  className="home-primary"
                  endIcon={<ArrowForwardRounded />}
                >
                  {t(data.layout ? "我的应用" : "开始使用")}
                </Button>
                {data.layout?.can_access_dashboard && (
                  <Button
                    component={Link}
                    to="/dashboard"
                    variant="outlined"
                    color="inherit"
                    size="large"
                  >
                    {t("管理控制台")}
                  </Button>
                )}
                <Button
                  href="https://github.com/hail-pas/pero"
                  target="_blank"
                  rel="noopener noreferrer"
                  color="inherit"
                  size="large"
                  startIcon={<GitHub />}
                >
                  {t("GitHub 仓库")}
                </Button>
              </div>
              <ul className="home-protocols" lang="en">
                <li>OAuth 2.0</li>
                <li>OpenID Connect</li>
                <li>PKCE</li>
              </ul>
            </div>
            <div className="home-art" aria-hidden="true">
              <IdentityGraphic variant="home" />
            </div>
          </section>
          <section
            className="home-features"
            aria-labelledby="home-features-title"
          >
            <h2 id="home-features-title">{t("你可以用 Pero 做什么？")}</h2>
            <div className="home-links">
              {highlights.map(({ to, title, detail, icon: Icon }) => (
                <Link className="home-feature" key={to} to={to}>
                  <span className="home-feature-icon">
                    <Icon />
                  </span>
                  <ChevronRightRounded className="home-chevron" />
                  <h3>{t(title)}</h3>
                  <p>{t(detail)}</p>
                </Link>
              ))}
            </div>
          </section>
        </main>
        <footer className="home-footer">
          <span>{t("Pero · 统一身份认证平台")}</span>
          <FilingLink />
        </footer>
      </Container>
    </div>
  );
}
