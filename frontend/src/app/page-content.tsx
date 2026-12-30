import { memo } from "react";
import type { Approvals, ViewEnvelope } from "@/api/contracts";
import { useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { diagnosticScope } from "@/shared/permissions";
import { Auth, Home, lazyPage } from "./page-modules";

const Enrollment = lazyPage(
  () => import("@/features/enrollment/enrollment"),
  (m) => m.Enrollment,
);
const EnrollmentAdmin = lazyPage(
  () => import("@/features/enrollment/enrollment-admin"),
  (m) => m.EnrollmentAdmin,
);
const AccountRequests = lazyPage(
  () => import("@/features/account/account-requests"),
  (m) => m.AccountRequests,
);
const AppMembers = lazyPage(
  () => import("@/features/access/app-members"),
  (m) => m.AppMembers,
);
const SecurityCenter = lazyPage(
  () => import("@/features/account/security-center"),
  (m) => m.SecurityCenter,
);
const AdminRoles = lazyPage(
  () => import("@/features/management/admin-roles"),
  (m) => m.AdminRoles,
);
const Profile = lazyPage(
  () => import("@/features/account/profile"),
  (m) => m.Profile,
);
const ApplicationPortal = lazyPage(
  () => import("@/features/applications/application-portal"),
  (m) => m.ApplicationPortal,
);
const OperationsMonitor = lazyPage(
  () => import("@/features/dashboard/operations-monitor"),
  (m) => m.OperationsMonitor,
);
const AccessGroups = lazyPage(
  () => import("@/features/access/groups/group-list"),
  (m) => m.AccessGroups,
);
const GroupDetail = lazyPage(
  () => import("@/features/access/groups/group-detail"),
  (m) => m.GroupDetail,
);
const DashboardOverview = lazyPage(
  () => import("@/features/dashboard/dashboard"),
  (m) => m.DashboardOverview,
);
const ApprovalQueue = lazyPage(
  () => import("@/features/access/approval-records"),
  (m) => m.ApprovalQueue,
);
const UserLifecycle = lazyPage(
  () => import("@/features/management/user-lifecycle"),
  (m) => m.UserLifecycle,
);
const UserSecurity = lazyPage(
  () => import("@/features/management/user-security"),
  (m) => m.UserSecurity,
);
const AccessDiagnostics = lazyPage(
  () => import("@/features/access/access-diagnostics"),
  (m) => m.AccessDiagnostics,
);
const TenantAdmin = lazyPage(
  () => import("@/features/organizations/tenant-admin"),
  (m) => m.TenantAdmin,
);
const TenantAdminDetail = lazyPage(
  () => import("@/features/organizations/tenant-admin-detail"),
  (m) => m.TenantAdminDetail,
);
const TenantList = lazyPage(
  () => import("@/features/organizations/tenants"),
  (m) => m.TenantList,
);
const TenantDetail = lazyPage(
  () => import("@/features/organizations/tenant-detail"),
  (m) => m.TenantDetail,
);
const TenantChoice = lazyPage(
  () => import("@/features/organizations/tenant-choice"),
  (m) => m.TenantChoice,
);
const Integration = lazyPage(
  () => import("@/features/applications/integration"),
  (m) => m.Integration,
);
const Notifications = lazyPage(
  () => import("@/features/messaging/notifications"),
  (m) => m.Notifications,
);
const securityModule = () => import("@/features/account/security");
const Security = lazyPage(securityModule, (m) => m.Security);
const AuditDetail = lazyPage(securityModule, (m) => m.AuditDetail);
const ManagementForm = lazyPage(
  () => import("@/features/management/management-form"),
  (m) => m.ManagementForm,
);
const ManagementList = lazyPage(
  () => import("@/features/management/management-list"),
  (m) => m.ManagementList,
);
const PortalCategories = lazyPage(
  () => import("@/features/management/portal-categories"),
  (m) => m.PortalCategories,
);
const AppDetail = lazyPage(
  () => import("@/features/management/app-detail"),
  (m) => m.AppDetail,
);
const UserDetail = lazyPage(
  () => import("@/features/management/user-detail"),
  (m) => m.UserDetail,
);
const ProviderDetail = lazyPage(
  () => import("@/features/management/provider-detail"),
  (m) => m.ProviderDetail,
);
const PortalSettings = lazyPage(
  () => import("@/features/applications/portal-settings"),
  (m) => m.PortalSettings,
);
const accountForms = () => import("@/features/account/account-forms");
const ChangePassword = lazyPage(accountForms, (m) => m.ChangePassword);
const VerifyContact = lazyPage(accountForms, (m) => m.VerifyContact);
const Inbox = lazyPage(
  () => import("@/features/messaging/inbox"),
  (m) => m.Inbox,
);

export const PageContent = memo(function PageContent({
  page,
  actions,
  follow,
  approvalQueue,
}: {
  page: ViewEnvelope;
  actions: Actions;
  follow: (target: string) => void;
  approvalQueue?: Approvals | null;
}) {
  useLocale();
  const { mutate } = actions;
  const { view, data } = page;
  switch (view) {
    case "TenantAdminView":
      return <TenantAdmin data={data} ask={actions.ask} />;
    case "TenantAdminDetailView":
      return (
        <TenantAdminDetail
          data={data}
          ask={actions.ask}
          editor={actions.editor}
        />
      );
    case "TenantListView":
      return <TenantList data={data} editor={actions.editor} />;
    case "TenantDetailView":
      return <TenantDetail data={data} {...actions} />;
    case "TenantChoiceView":
      return <TenantChoice data={data} />;
    case "AccessDiagnosticsView":
      return (
        <AccessDiagnostics
          key={`${diagnosticScope(data.layout)}:${data.app?.id}:${data.user?.id}:${data.tenant?.id}:${data.result?.checked_at}`}
          data={data}
        />
      );
    case "UserLifecycleView":
      return (
        <UserLifecycle
          key={`${data.current.id}:${data.current.status}`}
          data={data}
          mutate={mutate}
        />
      );
    case "UserSecurityView":
      return <UserSecurity data={data} {...actions} />;
    case "IntegrationView":
      return (
        <Integration key={data.selected_client} data={data} {...actions} />
      );
    case "EnrollmentView":
      return <Enrollment data={data} mutate={mutate} />;
    case "EnrollmentAdminView":
      return <EnrollmentAdmin data={data} {...actions} />;
    case "AccessGroupsView":
      return <AccessGroups data={data} {...actions} />;
    case "AccessGroupDetailView":
      return <GroupDetail key={data.id} data={data} {...actions} />;
    case "AppMembersView":
      return <AppMembers data={data} {...actions} />;
    case "PortalCategoriesView":
      return <PortalCategories data={data} {...actions} />;
    case "PortalSettingsView":
      return (
        <PortalSettings
          key={`${data.settings.id}:${data.settings.revision}:${!!data.settings.clients}`}
          data={data.settings}
          mutate={mutate}
        />
      );
    case "AdmissionView":
      return <ApplicationPortal data={data} {...actions} />;
    case "AccountMessagesView":
      return <Inbox key={data.csrf_token} data={data} {...actions} />;
    case "AccountRequestsView":
      return <AccountRequests data={data} {...actions} />;
    case "MonitorView":
      return <OperationsMonitor data={data} />;
    case "NotificationListView":
      return <Notifications data={data} {...actions} />;
    case "SecurityView":
      return <SecurityCenter key={data.csrf_token} data={data} {...actions} />;
    case "DashboardOverviewView":
      return <DashboardOverview data={data} approvals={approvalQueue} />;
    case "ApprovalQueueView":
      return <ApprovalQueue review={data.review} editor={actions.editor} />;
    case "AdminRolesView":
      return <AdminRoles data={data} mutate={mutate} ask={actions.ask} />;
    case "AuditDetailView":
      return <AuditDetail data={data} />;
    case "SessionListView":
    case "ActivityListView":
    case "AuthorizationListView":
    case "IdentityListView":
    case "AuditListView":
      return <Security page={page} {...actions} />;
    case "HomeView":
      return <Home data={data} />;
    case "AppAccessDeniedView":
    case "SelectAccountView":
    case "LoginView":
    case "AccountLoginView":
    case "ForgotPasswordView":
    case "ResetPasswordView":
    case "DeviceView":
    case "ConsentView":
    case "SocialLinkView":
    case "ConfirmLogoutView":
    case "EndSessionView":
    case "ErrorView":
    case "ForbiddenView":
      return <Auth page={page} mutate={mutate} />;
    case "ProfileView":
      return <Profile data={data} {...actions} />;
    case "ChangePasswordView":
      return <ChangePassword data={data} mutate={mutate} follow={follow} />;
    case "VerifyContactView":
      return <VerifyContact data={data} mutate={mutate} />;
    case "AppListView":
    case "UserListView":
    case "ProviderListView":
      return (
        <ManagementList
          page={page}
          appRequests={approvalQueue?.approvals.apps}
        />
      );
    case "AppFormView":
    case "UserFormView":
    case "ProviderFormView":
      return <ManagementForm page={page} {...actions} />;
    case "AppDetailView":
      return (
        <AppDetail
          data={data}
          pending={approvalQueue?.approvals.apps[data.app.id]}
          {...actions}
        />
      );
    case "UserDetailView":
      return <UserDetail data={data} {...actions} />;
    case "ProviderDetailView":
      return <ProviderDetail data={data} {...actions} />;
    default:
      page satisfies never;
      return null;
  }
});
