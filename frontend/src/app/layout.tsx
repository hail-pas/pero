import ChevronRightRounded from "@mui/icons-material/ChevronRightRounded";
import KeyboardArrowDownRounded from "@mui/icons-material/KeyboardArrowDownRounded";
import LogoutOutlined from "@mui/icons-material/LogoutOutlined";
import MenuOpenRounded from "@mui/icons-material/MenuOpenRounded";
import MenuRounded from "@mui/icons-material/MenuRounded";
import PersonOutlined from "@mui/icons-material/PersonOutlined";
import ShieldOutlined from "@mui/icons-material/ShieldOutlined";
import {
  Avatar,
  Box,
  Button,
  Drawer,
  IconButton,
  Menu,
  MenuItem,
  Stack,
  Tooltip,
  Typography,
  useMediaQuery,
} from "@mui/material";
import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { Link as RouterLink, useLocation } from "react-router-dom";
import type { ApprovalSummary, UserLayout } from "@/api/contracts";
import { Brand } from "@/components/brand";
import { FilingLink } from "@/components/filing-link";
import {
  InboxBell,
  MessageReturn,
} from "@/features/messaging/inbox-navigation";
import { t, useLocale } from "@/i18n";
import { LanguageSwitcher } from "@/i18n/language-switcher";
import { ThemeSwitcher } from "@/theme/theme-switcher";
import {
  Sidebar,
  navigationGroups,
  currentPage,
  sidebarWidth,
  motionMedia,
  reducedMotionMedia,
  sidebarMotion,
  sidebarTooltipSlots,
} from "./sidebar";

// Load the dialog with the workspace, before an action can issue a one-time secret.
export { ActionDialog } from "./action-dialog";

const collapsedSidebarWidth = 64;
const sidebarCollapsedKey = "pero.sidebarCollapsed";
const headerHeight = 65;

export function Layout({
  inboxScope,
  layout,
  approvals,
  children,
  onLogout,
}: {
  layout: UserLayout;
  inboxScope?: string;
  approvals?: ApprovalSummary;
  children: ReactNode;
  onLogout: () => void;
}) {
  useLocale();
  const { pathname, key } = useLocation();
  const desktop = useMediaQuery((theme) => theme.breakpoints.up("md"));
  const compactHeader = useMediaQuery("(max-width: 359px)");
  const reducedMotion = useMediaQuery("(prefers-reduced-motion: reduce)");
  const [open, setOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
    try {
      return localStorage.getItem(sidebarCollapsedKey) === "true";
    } catch {
      return false;
    }
  });
  const iconOnly = desktop && sidebarCollapsed;
  const closeDrawer = useCallback(() => setOpen(false), []);
  const sidebarToggleLabel = t(sidebarCollapsed ? "展开侧栏" : "折叠侧栏");
  function toggleSidebar() {
    const collapsed = !sidebarCollapsed;
    setSidebarCollapsed(collapsed);
    try {
      localStorage.setItem(sidebarCollapsedKey, String(collapsed));
    } catch {}
  }
  const [accountAnchor, setAccountAnchor] = useState<HTMLElement | null>(null);
  useEffect(() => {
    setOpen(false);
    setAccountAnchor(null);
  }, [key, desktop]);

  const admin = pathname.startsWith("/dashboard");
  const groups = useMemo(
    () => navigationGroups(admin, layout),
    [admin, layout],
  );
  const section = t(admin ? "管理控制台" : "个人中心");
  const title = groups
    .flatMap(([, links]) => links)
    .find(([path]) => currentPage(pathname, path))?.[1];
  const name = layout.user_name || layout.user_username || t("我的账户");
  const sidebar = (
    <Sidebar
      admin={admin}
      groups={groups}
      pathname={pathname}
      canAccessDashboard={layout.can_access_dashboard}
      iconOnly={iconOnly}
      approvals={approvals}
      closeDrawer={closeDrawer}
    />
  );

  return (
    <Box
      sx={(theme) => ({
        display: "grid",
        // Apply the breakpoint in the browser's resize frame, before React
        // swaps the desktop sidebar for a drawer.
        gridTemplateColumns: {
          xs: "minmax(0, 1fr)",
          md: `${sidebarCollapsed ? collapsedSidebarWidth : sidebarWidth}px minmax(0, 1fr)`,
        },
        minHeight: "100dvh",
        [motionMedia]: desktop
          ? {
              "--sidebar-layout-motion": iconOnly
                ? `200ms ${theme.transitions.easing.easeInOut}`
                : "280ms var(--ease-out)",
              transition: `grid-template-columns ${sidebarMotion}`,
            }
          : undefined,
      })}
    >
      <Box
        component="a"
        href="#main-content"
        sx={{
          position: "fixed",
          top: 8,
          left: 8,
          zIndex: (theme) => theme.zIndex.tooltip + 1,
          px: 2,
          py: 1,
          borderRadius: 1,
          bgcolor: "background.paper",
          transform: "translateY(-200%)",
          "&:focus-visible": { transform: "none" },
        }}
      >
        {t("跳到主要内容")}
      </Box>
      {desktop ? (
        <Box
          component="aside"
          id="workspace-sidebar"
          data-sidebar-collapsed={iconOnly ? "" : undefined}
          sx={{
            display: { xs: "none", md: "block" },
            position: "sticky",
            top: 0,
            height: "100dvh",
            bgcolor: "var(--sidebar-bg)",
            overflow: "clip",
          }}
        >
          {sidebar}
        </Box>
      ) : (
        <Drawer
          open={open}
          onClose={closeDrawer}
          transitionDuration={reducedMotion ? 0 : { enter: 280, exit: 175 }}
          slotProps={{
            paper: {
              sx: {
                width: sidebarWidth,
                bgcolor: "var(--sidebar-bg)",
                borderRadius: 0,
                [reducedMotionMedia]: {
                  transition: "none !important",
                },
              },
            },
          }}
        >
          {sidebar}
        </Drawer>
      )}
      <Box
        sx={{
          gridColumn: { md: 2 },
          minWidth: 0,
          display: "flex",
          flexDirection: "column",
        }}
      >
        <Stack
          component="header"
          direction="row"
          sx={{
            position: "sticky",
            top: 0,
            zIndex: (theme) => theme.zIndex.appBar,
            minHeight: headerHeight,
            px: { xs: 2, sm: 3, md: "clamp(24px, 3vw, 48px)" },
            justifyContent: "space-between",
            alignItems: "center",
            gap: 1,
            bgcolor: "background.paper",
            borderBottom: 1,
            borderColor: "divider",
          }}
        >
          <Stack
            direction="row"
            sx={{
              alignItems: "center",
              gap: { xs: 0.75, md: 1.25 },
              minWidth: 0,
            }}
          >
            {desktop ? (
              <>
                <Tooltip
                  title={sidebarToggleLabel}
                  slotProps={sidebarTooltipSlots}
                >
                  <IconButton
                    aria-label={sidebarToggleLabel}
                    aria-controls="workspace-sidebar"
                    aria-expanded={!sidebarCollapsed}
                    onClick={toggleSidebar}
                    edge="start"
                  >
                    {sidebarCollapsed ? <MenuRounded /> : <MenuOpenRounded />}
                  </IconButton>
                </Tooltip>
                <Typography variant="body2" color="text.secondary" noWrap>
                  {section}
                </Typography>
                {title && (
                  <>
                    <ChevronRightRounded
                      sx={{ color: "text.secondary", fontSize: 15 }}
                    />
                    <Typography component="span" variant="subtitle2" noWrap>
                      {t(title)}
                    </Typography>
                  </>
                )}
              </>
            ) : (
              <>
                <IconButton
                  aria-label={t("打开导航")}
                  aria-expanded={open}
                  onClick={() => setOpen(true)}
                  edge="start"
                >
                  <MenuRounded />
                </IconButton>
                <Brand iconOnly={compactHeader} />
              </>
            )}
          </Stack>
          <Stack
            direction="row"
            sx={{
              alignItems: "center",
              flexShrink: 0,
              gap: { xs: 0, sm: 0.75 },
            }}
          >
            <InboxBell
              key={`${layout.inbox_scope}:${inboxScope}`}
              scope={layout.inbox_scope}
            />
            <ThemeSwitcher />
            <LanguageSwitcher />
            <Button
              aria-label={t("账户菜单")}
              aria-haspopup="menu"
              aria-expanded={!!accountAnchor}
              onClick={(event) => setAccountAnchor(event.currentTarget)}
              color="inherit"
              sx={{
                minWidth: 40,
                px: 0.5,
                ml: 0.5,
                gap: 1,
                color: "text.primary",
              }}
            >
              <Avatar
                src={layout.user_avatar_url || undefined}
                sx={{ width: 34, height: 34 }}
              >
                {Array.from(name)[0]}
              </Avatar>
              <Box
                sx={{
                  display: { xs: "none", sm: "block" },
                  maxWidth: 135,
                  textAlign: "left",
                }}
              >
                <Typography
                  variant="subtitle2"
                  noWrap
                  sx={{ lineHeight: 1.25 }}
                >
                  {name}
                </Typography>
                <Typography
                  variant="caption"
                  component="span"
                  color="text.secondary"
                >
                  {t(admin ? "管理工作空间" : "个人工作空间")}
                </Typography>
              </Box>
              <KeyboardArrowDownRounded
                sx={{ display: { xs: "none", sm: "block" }, fontSize: 16 }}
              />
            </Button>
            <Menu
              anchorEl={accountAnchor}
              open={!!accountAnchor}
              onClose={() => setAccountAnchor(null)}
              anchorOrigin={{ vertical: "bottom", horizontal: "right" }}
              transformOrigin={{ vertical: "top", horizontal: "right" }}
            >
              <MenuItem
                component={RouterLink}
                to="/account/profile"
                onClick={() => setAccountAnchor(null)}
                sx={{ gap: 1 }}
              >
                <PersonOutlined fontSize="small" /> {t("个人资料")}
              </MenuItem>
              <MenuItem
                component={RouterLink}
                to="/account/security"
                onClick={() => setAccountAnchor(null)}
                sx={{ gap: 1 }}
              >
                <ShieldOutlined fontSize="small" /> {t("账户安全")}
              </MenuItem>
              <MenuItem
                onClick={() => {
                  setAccountAnchor(null);
                  onLogout();
                }}
                sx={{ gap: 1 }}
              >
                <LogoutOutlined fontSize="small" /> {t("退出登录")}
              </MenuItem>
            </Menu>
          </Stack>
        </Stack>
        <Box
          component="main"
          id="main-content"
          tabIndex={-1}
          sx={{
            flex: 1,
            width: "100%",
            maxWidth: 1450,
            mx: "auto",
            pt: { xs: 2.75, md: 4.125 },
            pb: 5,
            minWidth: 0,
            px: { xs: 2, sm: 3, md: "clamp(24px, 3vw, 48px)" },
            "&:focus": { outline: "none" },
          }}
        >
          <div className="workspace-entry">
            <MessageReturn />
            {children}
          </div>
        </Box>
        <Box
          component="footer"
          sx={{
            px: { xs: 2, sm: 3, md: "clamp(24px, 3vw, 48px)" },
            py: 2,
            borderTop: 1,
            borderColor: "divider",
            textAlign: "end",
          }}
        >
          <FilingLink />
        </Box>
      </Box>
    </Box>
  );
}
