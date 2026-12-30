import AdminPanelSettingsOutlined from "@mui/icons-material/AdminPanelSettingsOutlined";
import ApartmentOutlined from "@mui/icons-material/ApartmentOutlined";
import AppsOutlined from "@mui/icons-material/AppsOutlined";
import ArrowOutwardRounded from "@mui/icons-material/ArrowOutwardRounded";
import AssignmentOutlined from "@mui/icons-material/AssignmentOutlined";
import DashboardOutlined from "@mui/icons-material/DashboardOutlined";
import DevicesOutlined from "@mui/icons-material/DevicesOutlined";
import FactCheckOutlined from "@mui/icons-material/FactCheckOutlined";
import FingerprintOutlined from "@mui/icons-material/FingerprintOutlined";
import GroupOutlined from "@mui/icons-material/GroupOutlined";
import GroupsOutlined from "@mui/icons-material/GroupsOutlined";
import HistoryOutlined from "@mui/icons-material/HistoryOutlined";
import HomeOutlined from "@mui/icons-material/HomeOutlined";
import InboxOutlined from "@mui/icons-material/InboxOutlined";
import LinkOutlined from "@mui/icons-material/LinkOutlined";
import MonitorHeartOutlined from "@mui/icons-material/MonitorHeartOutlined";
import NotificationsOutlined from "@mui/icons-material/NotificationsOutlined";
import PersonAddAltOutlined from "@mui/icons-material/PersonAddAltOutlined";
import PersonOutlined from "@mui/icons-material/PersonOutlined";
import ShieldOutlined from "@mui/icons-material/ShieldOutlined";
import VerifiedUserOutlined from "@mui/icons-material/VerifiedUserOutlined";
import {
  Box,
  List,
  ListItemButton,
  Stack,
  Tooltip,
  Typography,
} from "@mui/material";
import { memo, type ReactNode } from "react";
import { Link as RouterLink } from "react-router-dom";
import type { ApprovalSummary, UserLayout } from "@/api/contracts";
import { Brand } from "@/components/brand";
import { t, useLocale } from "@/i18n";
import {
  can,
  canDiagnose,
  canReviewAppRequests,
  isSuper,
} from "@/shared/permissions";

export const sidebarWidth = 226;
export const motionMedia = "@media (prefers-reduced-motion: no-preference)";
export const reducedMotionMedia = "@media (prefers-reduced-motion: reduce)";
export const sidebarMotion = "var(--sidebar-layout-motion, 0ms)";
export const sidebarTooltipSlots = {
  popper: {
    sx: {
      [reducedMotionMedia]: {
        "&, & .MuiTooltip-tooltip": { transition: "none !important" },
      },
    },
  },
} as const;
const sidebarInset = 1.875;
const navIconSize = 18;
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
  if (path === "/dashboard/apps") return layout.has_visible_apps;
  const permissions: Record<string, string> = {
    "/dashboard/users": "users.read",
    "/dashboard/providers": "providers.read",
    "/dashboard/events": "events.read",
    "/dashboard/notifications": "notifications.read",
    "/dashboard/audit": "audit.read",
  };
  return can(layout, permissions[path]);
}

export function currentPage(pathname: string, path: string) {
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

export function navigationGroups(
  admin: boolean,
  layout: UserLayout,
): readonly NavGroup[] {
  if (!admin) return accountGroups;
  return adminGroups
    .map(
      ([label, links]) =>
        [label, links.filter(([path]) => permitted(layout, path))] as const,
    )
    .filter(([, links]) => links.length);
}

export const Sidebar = memo(function Sidebar({
  admin,
  groups,
  pathname,
  canAccessDashboard,
  iconOnly,
  approvals,
  closeDrawer,
}: {
  admin: boolean;
  groups: readonly NavGroup[];
  pathname: string;
  canAccessDashboard: boolean;
  iconOnly: boolean;
  approvals?: ApprovalSummary;
  closeDrawer: () => void;
}) {
  useLocale();
  const pending =
    Object.values(approvals?.apps ?? {}).reduce(
      (sum, count) => sum + count,
      0,
    ) +
    (approvals?.registrations ?? 0) +
    (approvals?.tenants ?? 0);

  return (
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
        <Brand
          sidebar
          iconOnly={iconOnly}
          labelSx={{ ...sidebarLabel, flexShrink: 0 }}
        />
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
        {canAccessDashboard && (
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
});
