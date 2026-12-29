import { InboxBell, MessageReturn } from "./inbox";
import { FilingLink } from "./components/filing-link";
import AdminPanelSettingsOutlined from "@mui/icons-material/AdminPanelSettingsOutlined";
import ApartmentOutlined from "@mui/icons-material/ApartmentOutlined";
import AppsOutlined from "@mui/icons-material/AppsOutlined";
import ArrowOutwardRounded from "@mui/icons-material/ArrowOutwardRounded";
import AssignmentOutlined from "@mui/icons-material/AssignmentOutlined";
import ChevronRightRounded from "@mui/icons-material/ChevronRightRounded";
import DashboardOutlined from "@mui/icons-material/DashboardOutlined";
import DevicesOutlined from "@mui/icons-material/DevicesOutlined";
import FactCheckOutlined from "@mui/icons-material/FactCheckOutlined";
import FingerprintOutlined from "@mui/icons-material/FingerprintOutlined";
import GroupOutlined from "@mui/icons-material/GroupOutlined";
import GroupsOutlined from "@mui/icons-material/GroupsOutlined";
import HistoryOutlined from "@mui/icons-material/HistoryOutlined";
import MonitorHeartOutlined from "@mui/icons-material/MonitorHeartOutlined";
import HomeOutlined from "@mui/icons-material/HomeOutlined";
import InboxOutlined from "@mui/icons-material/InboxOutlined";
import KeyboardArrowDownRounded from "@mui/icons-material/KeyboardArrowDownRounded";
import LinkOutlined from "@mui/icons-material/LinkOutlined";
import LogoutOutlined from "@mui/icons-material/LogoutOutlined";
import MenuOpenRounded from "@mui/icons-material/MenuOpenRounded";
import MenuRounded from "@mui/icons-material/MenuRounded";
import NotificationsOutlined from "@mui/icons-material/NotificationsOutlined";
import PersonAddAltOutlined from "@mui/icons-material/PersonAddAltOutlined";
import PersonOutlined from "@mui/icons-material/PersonOutlined";
import ShieldOutlined from "@mui/icons-material/ShieldOutlined";
import VerifiedUserOutlined from "@mui/icons-material/VerifiedUserOutlined";
import {
  Avatar,
  Box,
  Button,
  Drawer,
  IconButton,
  List,
  ListItemButton,
  Menu,
  MenuItem,
  Stack,
  Tooltip,
  Typography,
  useMediaQuery,
} from "@mui/material";
import { useEffect, useState, type ReactNode } from "react";
import { Link as RouterLink, useLocation } from "react-router-dom";
import logoUrl from "./assets/logo.svg?no-inline";
import type { ApprovalSummary, UserLayout } from "./contracts";
import { t, useLocale } from "./i18n";
import { LanguageSwitcher } from "./language-switcher";
import { can, canDiagnose, canReviewAppRequests, isSuper } from "./permissions";
import { ThemeSwitcher } from "./theme-switcher";

const sidebarWidth = 226;
const collapsedSidebarWidth = 64;
const sidebarInset = 1.875;
const navIconSize = 18;
const sidebarCollapsedKey = "pero.sidebarCollapsed";
const headerHeight = 65;
const motionMedia = "@media (prefers-reduced-motion: no-preference)";
const reducedMotionMedia = "@media (prefers-reduced-motion: reduce)";
const sidebarMotion = "var(--sidebar-layout-motion, 0ms)";
const sidebarTooltipSlots = {
  popper: {
    sx: {
      [reducedMotionMedia]: {
        "&, & .MuiTooltip-tooltip": { transition: "none !important" },
      },
    },
  },
} as const;
const sidebarLabel = {
  display: "grid",
  gridTemplateRows: "minmax(0, 1fr)",
  overflow: "hidden",
  [motionMedia]: {
    transition: `grid-template-rows ${sidebarMotion}, opacity 150ms var(--ease-out) 50ms`,
  },
  "[data-sidebar-collapsed] &": {
    gridTemplateRows: "minmax(0, 0fr)",
    opacity: 0,
    visibility: "hidden",
    [motionMedia]: {
      transition: `grid-template-rows ${sidebarMotion}, opacity 90ms var(--ease-out), visibility 0s 90ms`,
    },
  },
} as const;

type NavLink = readonly [path: string, label: string, icon: ReactNode];
type NavGroup = readonly [label: string, links: readonly NavLink[]];

const accountGroups: readonly NavGroup[] = [
  [
    "账户",
    [
      ["/account/profile", "个人资料", <PersonOutlined />],
      ["/account/tenants", "我的空间与组织", <GroupOutlined />],
      ["/account/requests", "我的申请与邀请", <FactCheckOutlined />],
    ],
  ],
  [
    "安全",
    [
      ["/account/security", "账户安全", <ShieldOutlined />],
      ["/account/sessions", "登录设备", <DevicesOutlined />],
      ["/account/activity", "登录记录", <HistoryOutlined />],
      ["/account/identities", "关联账号", <LinkOutlined />],
    ],
  ],
  [
    "应用",
    [
      ["/account/applications", "我的应用", <AssignmentOutlined />],
      ["/account/authorizations", "已授权应用", <VerifiedUserOutlined />],
    ],
  ],
];

const adminGroups: readonly NavGroup[] = [
  [
    "管理控制台",
    [
      ["/dashboard", "管理概览", <DashboardOutlined />],
      ["/dashboard/apps", "应用管理", <AppsOutlined />],
      ["/dashboard/approvals", "访问审批", <InboxOutlined />],
      ["/dashboard/access-diagnostics", "访问诊断", <FactCheckOutlined />],
    ],
  ],
  [
    "平台",
    [
      ["/dashboard/users", "用户管理", <GroupOutlined />],
      ["/dashboard/groups", "用户组", <GroupsOutlined />],
      ["/dashboard/tenants", "租户管理", <ApartmentOutlined />],
      ["/dashboard/admins", "管理员", <AdminPanelSettingsOutlined />],
      ["/dashboard/providers", "身份提供方", <FingerprintOutlined />],
    ],
  ],
  [
    "运维",
    [
      ["/dashboard/monitor", "认证运行监控", <MonitorHeartOutlined />],
      ["/dashboard/events", "登录记录", <HistoryOutlined />],
      ["/dashboard/registration", "注册与邀请", <PersonAddAltOutlined />],
      ["/dashboard/notifications", "通知投递", <NotificationsOutlined />],
      ["/dashboard/audit", "操作审计", <FactCheckOutlined />],
    ],
  ],
];

function permitted(layout: UserLayout | undefined, path: string) {
  if (!layout?.can_access_dashboard) return false;
  if (path === "/dashboard/monitor")
    return (
      layout.operations_monitor === true &&
      (can(layout, "events.read") || can(layout, "notifications.read"))
    );
  if (isSuper(layout) || path === "/dashboard") return true;
  if (path === "/dashboard/approvals") return canReviewAppRequests(layout);
  if (path === "/dashboard/access-diagnostics") return canDiagnose(layout);
  if (path === "/dashboard/apps")
    return (
      layout.has_visible_apps ??
      Object.values(layout.admin_access?.app_grants ?? {}).some((grants) =>
        grants.includes("apps.read"),
      )
    );
  const permissions: Record<string, string> = {
    "/dashboard/users": "users.read",
    "/dashboard/providers": "providers.read",
    "/dashboard/events": "events.read",
    "/dashboard/notifications": "notifications.read",
    "/dashboard/audit": "audit.read",
  };
  return can(layout, permissions[path]);
}

function currentPage(pathname: string, path: string) {
  if (pathname === path) return true;
  if (pathname === "/dashboard/portal/categories")
    return path === "/dashboard/apps";
  if (
    path === "/account/security" &&
    ["/account/change-password", "/account/reauth"].includes(pathname)
  )
    return true;
  return path !== "/dashboard" && pathname.startsWith(path + "/");
}

export function Brand({
  sidebar = false,
  iconOnly = false,
}: {
  sidebar?: boolean;
  iconOnly?: boolean;
}) {
  useLocale();
  return (
    <Stack
      component={RouterLink}
      to="/"
      aria-label={iconOnly ? "Pero" : undefined}
      direction="row"
      spacing={1.25}
      sx={{
        alignItems: "center",
        width: "fit-content",
        maxWidth: sidebar ? "100%" : undefined,
        color: sidebar ? "#fff" : "text.primary",
      }}
    >
      <Box
        component="img"
        src={logoUrl}
        alt=""
        width={sidebar ? 35 : 30}
        height={sidebar ? 35 : 30}
      />
      <Box
        hidden={!sidebar && iconOnly}
        sx={sidebar ? { ...sidebarLabel, flexShrink: 0 } : undefined}
      >
        <Box>
          <Typography
            component="span"
            sx={{
              display: "block",
              fontSize: sidebar ? 25 : 20,
              fontWeight: 760,
              letterSpacing: "-.05em",
              lineHeight: 1.05,
            }}
          >
            {sidebar ? (
              "Pero"
            ) : (
              <>
                pero
                <Box component="span" sx={{ color: "primary.main" }}>
                  .
                </Box>
              </>
            )}
          </Typography>
          {sidebar && (
            <Typography
              component="span"
              variant="caption"
              sx={{ display: "block", mt: 0.5, color: "var(--sidebar-text)" }}
            >
              {t("身份认证中心")}
            </Typography>
          )}
        </Box>
      </Box>
    </Stack>
  );
}

const navItem = {
  minHeight: 40,
  px: 1.5,
  gap: 1.25,
  borderRadius: 1,
  color: "var(--sidebar-text)",
  overflow: "hidden",
  "& > .MuiSvgIcon-root": {
    fontSize: navIconSize,
    flexShrink: 0,
    // Offset the changing sidebar inset to keep the icon on the rail's axis.
    "#workspace-sidebar &": { translate: "-4px 0" },
    "#workspace-sidebar[data-sidebar-collapsed] &": { translate: "3px 0" },
    [motionMedia]: { transition: `translate ${sidebarMotion}` },
  },
  "&:hover": { bgcolor: "var(--sidebar-hover)", color: "#fff" },
  "&.Mui-selected, &.Mui-selected:hover": {
    bgcolor: "var(--sidebar-selected)",
    color: "#f4f0ff",
    "& > .MuiSvgIcon-root": { color: "#c6b9ff" },
  },
} as const;

function SidebarLink({
  to,
  label,
  icon,
  iconOnly,
  selected,
  count = 0,
  trailingIcon,
  onClick,
}: {
  to: string;
  label: string;
  icon: ReactNode;
  iconOnly: boolean;
  selected?: boolean;
  count?: number;
  trailingIcon?: ReactNode;
  onClick: () => void;
}) {
  const name = count
    ? `${label} · ${t("待审批 {{0}} 项", { "0": count })}`
    : label;
  return (
    <Tooltip
      title={iconOnly ? name : ""}
      placement="right"
      slotProps={sidebarTooltipSlots}
    >
      <ListItemButton
        component={RouterLink}
        to={to}
        onClick={onClick}
        selected={selected}
        aria-current={selected ? "page" : undefined}
        aria-label={name}
        sx={navItem}
      >
        {icon}
        <Box
          sx={(theme) => ({
            ...sidebarLabel,
            flex: 1,
            minWidth: 0,
            "#workspace-sidebar &": {
              // Keep the expanded wrapping width while the row clips and fades.
              minWidth: `calc(${sidebarWidth - navIconSize}px - ${theme.spacing(2 * (sidebarInset + navItem.px) + navItem.gap)})`,
            },
          })}
        >
          <Box sx={{ display: "flex", alignItems: "center", gap: navItem.gap }}>
            <Typography
              variant="body2"
              sx={{ flex: 1, fontWeight: selected ? 700 : 550 }}
            >
              {label}
            </Typography>
            {!!count && (
              <Box
                component="span"
                sx={{
                  flexShrink: 0,
                  bgcolor: "#35314d",
                  color: "#e0d6ff",
                  borderRadius: 0.625,
                  px: 0.875,
                  fontSize: 12,
                  fontVariantNumeric: "tabular-nums",
                }}
              >
                {count}
              </Box>
            )}
            {trailingIcon}
          </Box>
        </Box>
        {!!count && (
          <Box
            component="span"
            aria-hidden="true"
            sx={{
              position: "absolute",
              top: 6,
              right: 6,
              width: 6,
              height: 6,
              borderRadius: "50%",
              bgcolor: "#c6b9ff",
              opacity: iconOnly ? 1 : 0,
              [motionMedia]: { transition: "opacity 120ms var(--ease-out)" },
            }}
          />
        )}
      </ListItemButton>
    </Tooltip>
  );
}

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
  const closeDrawer = () => setOpen(false);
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
  const groups = (admin ? adminGroups : accountGroups)
    .map(
      ([label, links]) =>
        [
          label,
          links.filter(([path]) => !admin || permitted(layout, path)),
        ] as const,
    )
    .filter(([, links]) => links.length);
  const section = t(admin ? "管理控制台" : "个人中心");
  const title = groups
    .flatMap(([, links]) => links)
    .find(([path]) => currentPage(pathname, path))?.[1];
  const name = layout.user_name || layout.user_username || t("我的账户");
  const pending =
    Object.values(approvals?.apps ?? {}).reduce(
      (sum, count) => sum + count,
      0,
    ) +
    (approvals?.registrations ?? 0) +
    (approvals?.tenants ?? 0);

  const sidebar = (
    <Stack
      sx={{
        height: "100%",
        px: iconOnly ? 1 : sidebarInset,
        pt: 3.125,
        pb: 2,
        color: "var(--sidebar-text)",
        [motionMedia]: { transition: `padding-inline ${sidebarMotion}` },
      }}
    >
      <Box
        sx={{
          // Center the logo in the narrow rail without changing its flex alignment.
          pl: iconOnly ? "6.5px" : 1,
          pb: 3.5,
          [motionMedia]: { transition: `padding-left ${sidebarMotion}` },
        }}
      >
        <Brand sidebar iconOnly={iconOnly} />
      </Box>
      <Box
        component="nav"
        aria-label={t("主导航")}
        sx={{ flex: 1, minHeight: 0, overflowY: "auto", overflowX: "hidden" }}
      >
        {groups.map(([label, links]) => (
          <Box key={label} sx={{ mb: 2.5 }}>
            <Typography
              component="div"
              variant="caption"
              sx={{
                ...sidebarLabel,
                whiteSpace: "nowrap",
                px: 1.5,
                fontWeight: 650,
                color: "var(--sidebar-muted)",
              }}
            >
              <Box component="span" sx={{ display: "block", pb: 0.75 }}>
                {t(label)}
              </Box>
            </Typography>
            <List disablePadding sx={{ display: "grid", gap: 0.375 }}>
              {links.map(([to, label, icon]) => (
                <SidebarLink
                  key={to}
                  to={to}
                  label={t(label)}
                  icon={icon}
                  selected={currentPage(pathname, to)}
                  count={to === "/dashboard/approvals" ? pending : 0}
                  iconOnly={iconOnly}
                  onClick={closeDrawer}
                />
              ))}
            </List>
          </Box>
        ))}
      </Box>
      <Stack
        sx={{
          pt: 1.5,
          mt: 1,
          borderTop: "1px solid var(--sidebar-line)",
          flexShrink: 0,
        }}
      >
        {layout.can_access_dashboard && (
          <SidebarLink
            to={admin ? "/account/profile" : "/dashboard"}
            label={t(admin ? "返回个人中心" : "管理控制台")}
            icon={admin ? <PersonOutlined /> : <DashboardOutlined />}
            trailingIcon={
              <ArrowOutwardRounded sx={{ fontSize: 14, flexShrink: 0 }} />
            }
            iconOnly={iconOnly}
            onClick={closeDrawer}
          />
        )}
        <SidebarLink
          to="/"
          label={t("返回首页")}
          icon={<HomeOutlined />}
          iconOnly={iconOnly}
          onClick={closeDrawer}
        />
      </Stack>
    </Stack>
  );

  return (
    <Box
      sx={(theme) => ({
        display: "grid",
        gridTemplateColumns: desktop
          ? `${iconOnly ? collapsedSidebarWidth : sidebarWidth}px minmax(0, 1fr)`
          : "minmax(0, 1fr)",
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
      <Box sx={{ minWidth: 0, display: "flex", flexDirection: "column" }}>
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
              key={`${layout.inbox_scope ?? layout.user_username}:${inboxScope}`}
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
