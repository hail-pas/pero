interface AdminAccess {
  super_admin: boolean;
  revision: number;
  global_permissions: string[];
  app_grants: Record<string, string[]>;
}
export interface ApprovalSummary {
  registrations: number;
  apps: Record<string, number>;
  tenants: number;
}
export interface Approvals {
  approvals: ApprovalSummary;
  approval_apps: { id: string; name: string }[];
}
interface PermissionDefinition {
  code: string;
  scope: string;
  name: string;
  group: string;
  dependencies: string[];
  risk: string;
}
export type Values = Record<
  string,
  string | boolean | number | null | undefined
>;
export type DateValue = string;
type AppOption = [id: string, code: string, name: string, system: boolean];
export interface AccessSnapshot {
  id: string;
  username: string;
  status: string;
  admin: string | null;
  sessions: number;
  pending: number;
  can_create: boolean;
  groups: {
    id: string;
    name: string;
    code: string;
    enabled: boolean;
    until: string | null;
  }[];
  organizations: { id: string; name: string; role: string; handoff: boolean }[];
  apps: {
    id: string;
    name: string;
    system: boolean;
    enabled: boolean;
    access: AccessSummary;
  }[];
}
export interface AccessSummary {
  revision: number;
  origin: "explicit" | "organization" | "none" | "blocked";
  organization: boolean;
  direct: string | null;
  until: string | null;
  direct_until: string | null;
  groups: { name: string | null; until: string | null }[];
}
export interface DiagnosticChoice {
  id: string;
  label: string;
  system: boolean;
}
export interface AccessReport {
  checked_at: string;
  session: "unknown";
  app_active: boolean;
  blocked: boolean;
  decision: "allowed" | "conditional" | "apply" | "denied" | "member_only";
  origin: "explicit" | "organization" | "none";
  direct: string | null;
  direct_active: boolean;
  direct_until: string | null;
  explicit_until: string | null;
  groups: {
    name: string | null;
    enabled: boolean;
    live: boolean;
    deadline: string | null;
    member_until: string | null;
    binding_until: string | null;
  }[];
  more_groups: boolean;
  group_page: number;
  account_active?: boolean;
  tenant_mode?: "personal" | "organization" | "both";
  organization_access?: "open" | "restricted";
  organization_auto_access?: boolean;
  space?: {
    id: string;
    name: string;
    kind: "personal" | "organization";
    status: string;
    membership: string | null;
    role: string | null;
    granted: boolean;
    request: string | null;
  } | null;
  eligible?: boolean;
  active?: boolean;
  organization_fallback?: boolean;
  first_login?: "super_admin" | "organization" | "personal" | null;
  mfa_required?: boolean;
  withdrawn?: boolean;
  policy?: "managed" | "open" | "approval";
  paused?: boolean;
  email_condition?: string | null;
  request?: string | null;
  can_apply?: boolean;
}
export interface GroupItem {
  id: string;
  name: string;
  code: string | null;
}
interface GroupInfo extends GroupItem {
  description: string;
  revision: number;
  status: string;
}
export interface GroupImpact {
  username: string;
  app: string;
  origin: string;
  until: string | null;
  admin: boolean;
}
export interface UserLayout {
  inbox_scope: string;
  user_name: string;
  user_username: string;
  user_avatar_url: string;
  can_access_dashboard: boolean;
  operations_monitor: boolean;
  has_visible_apps: boolean;
  admin_access: AdminAccess | null;
}
export interface AppSummary {
  id: string;
  code: string;
  name: string;
  description: string | null;
  homepage_url: string | null;
  logo_url: string | null;
  status: string;
  system: boolean;
  tenant_mode: string;
  organization_access: string;
  organization_auto_access: boolean;
  enforce_mfa: boolean;
  max_sessions: number;
  created_at: DateValue;
}
interface UserSummary {
  id: string;
  username: string;
  email: string | null;
  phone: string | null;
  nickname: string | null;
  avatar_url: string | null;
  status: string;
  created_at: DateValue;
}
interface ProviderSummary {
  id: string;
  code: string;
  name: string;
  kind: string;
  issuer: string | null;
  client_id: string | null;
  enabled: boolean;
  created_at: DateValue;
}
export interface ClientSummary {
  credential_owner: string;
  secret_ttl_days: number;
  credential_revision: number;
  secret_idle: boolean;
  secret_issued_at: string | null;
  secret_expires_at: string | null;
  last_secret_use: string | null;
  last_previous_use: string | null;
  previous_secret_expires_at: string | null;
  id: string;
  identifier: string;
  name: string | null;
  type: string;
  login_uri: string | null;
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  backchannel_logout_uri: string | null;
  account_sync_enabled: boolean;
  account_sync_uri: string | null;
  scopes: string[];
  purpose: "service" | "user";
  service_introspection_enabled: boolean;
  grant_types: string[];
  require_pkce: boolean;
  access_token_ttl_seconds: number;
  refresh_token_ttl_seconds: number;
  id_token_ttl_seconds: number;
  status: string;
}
interface KeySummary {
  expires_at: string | null;
  safe_revoke_at: string | null;
  activate_at: string | null;
  id: string;
  kid: string;
  algorithm: string;
  active: boolean;
  revoked_at: DateValue | null;
}
interface ProfileUser {
  username: string;
  nickname: string;
  email: string;
  phone: string;
  avatar_url: string;
  created_at: string;
  email_verified: boolean;
  phone_verified: boolean;
  has_password: boolean;
  pending_email_nonce: string;
  pending_email_value: string;
  pending_phone_nonce: string;
  pending_phone_value: string;
}
export interface PortalCategory {
  id: string;
  name: string;
  enabled: boolean;
  revision: number;
}
export interface PortalApp {
  id: string;
  name: string;
  code: string;
  description: string | null;
  logo_url: string | null;
  status: string | null;
  access: AccessSummary | null;
  favorite: boolean;
  last_opened_at: string | null;
  organization_admission: boolean;
  paused: boolean;
  organization_only: boolean;
  self_service_open: boolean;
  opens_immediately: boolean;
  admission_error: string | null;
  request_id: string | null;
  request_status: string | null;
  request_reason: string | null;
  require_mfa: boolean;
  enforce_mfa: boolean;
  request_intent: string | null;
  request_until: string | null;
  request_expiry: string | null;
  request_retry_at: string | null;
  category: string | null;
  notice: string | null;
  notice_change: string | null;
  expiring: boolean;
  has_space: boolean;
  uses_client: boolean;
  entry_host: string | null;
  default_tenant_id: string | null;
  space_reselection_required: boolean;
  spaces: { id: string; name: string; kind: string; role: string }[];
  guidance?: {
    id: string;
    name: string;
    kind: string;
    next: "login" | "request" | "suggest" | "pending" | "sent" | "access";
  }[];
  invited?: {
    id: string;
    tenant_id: string;
    name: string;
    host: string;
    expires_at: DateValue;
  };
}
export type PortalListing = Omit<PortalApp, "access"> & {
  access: Pick<AccessSummary, "until" | "direct_until" | "organization"> | null;
};
interface CsrfPage {
  csrf_token: string;
}
interface AccountPage extends CsrfPage {
  layout: UserLayout;
}
interface LoginPage extends CsrfPage {
  passkey_enabled: boolean;
  error: string;
  providers: { key: string; name: string; icon: string }[];
}
interface ListPage extends AccountPage {
  page: number;
  total_pages: number;
}
interface FormPage extends AccountPage {
  mode: "create" | "edit";
  form: Values;
  error: string;
}
export interface Delivery {
  id: string;
  attempts: number;
  last_error: string | null;
  status: string;
  can_retry: boolean;
  created_at: string;
}
export interface ClientDelivery extends Delivery {
  identifier: string;
}

interface RowsPage<T> extends ListPage {
  rows: T[];
}
interface ProgressRow {
  id: string;
  app_id: string | null;
  app_name: string | null;
  group_invitation: boolean;
  organization_role: string | null;
  group_name: string | null;
  email: string;
  invitation: boolean;
  status: string;
  reason: string;
  created_at: string;
  expires_at: string;
}
export interface ProgressList {
  rows: ProgressRow[];
  page: number;
  total_pages: number;
  pending_count: number;
}
export type ReviewPage = {
  page: number;
  more: boolean;
  items: {
    event_id: string;
    request_id: string;
    kind: "registration" | "organization" | "join" | "renew";
    applicant: string | null;
    reviewer: string | null;
    tenant_id: string | null;
    tenant_name: string | null;
    app_id: string | null;
    app_name: string | null;
    note: string;
    reason: string;
    status: string;
    requested_at: string;
    decided_at: string | null;
    requested_until: string | null;
    approved_until: string | null;
    expires_at: string | null;
    urgent: boolean;
    can_approve: boolean;
  }[];
};
type ApprovalQueueData = AccountPage & Approvals;
export interface StageReport {
  stage: "primary" | "mfa" | "authorization" | "device" | "token";
  terminals: number;
  success_rate: number | null;
  success: number;
  rejected: number;
  restricted: number;
  rate_limited: number;
  dependency: number;
  expired: number;
  cancelled: number;
  unknown: number;
  pending: number;
  slow_down: number;
}
interface BacklogReport {
  pending: number;
  overdue: number;
  failing: number;
  oldest_seconds: number;
}
export interface EndpointReport {
  path: string;
  requests: number;
  errors: number;
  p50: number;
  p95: number;
  p99: number;
}
export interface SignInDay {
  day: string;
  success: number;
  failure: number;
}
export interface ViewDataMap {
  DashboardOverviewView: ApprovalQueueData & {
    credential_alerts: {
      app_id: string;
      name: string;
      identifier: string;
      expires_at: string;
      expired: boolean;
    }[];
    applications: { total: number; active: number } | null;
    active_users: number | null;
    activity: {
      days: SignInDay[];
      recent: Pick<
        ViewDataMap["ActivityListView"]["rows"][number],
        "id" | "username" | "provider_name" | "event_type" | "created_at"
      >[];
    } | null;
  };
  ApprovalQueueView: ApprovalQueueData & { review: ReviewPage };
  MonitorView: AccountPage & {
    observed_at: number;
    coverage?: {
      from: number;
      started: number;
      local_started: number;
      instances: number;
      shared: boolean;
      missing_minutes: number;
      partial: boolean;
    };
    stages: StageReport[] | null;
    routes: EndpointReport[] | null;
    sessions: { browser: number; device: number; clients: number } | null;
    queues: Record<
      "notifications" | "sync" | "logout",
      BacklogReport | null
    > | null;
  };
  SecurityView: {
    passkey_enabled: boolean;
    passkey_reauth: boolean | null;
    passkeys: {
      id: string;
      name: string;
      created_at: string;
      last_used_at: string | null;
    }[];
    current_device?: { user_agent: string | null; last_seen_at: string };
    layout: UserLayout;
    csrf_token: string;
    enabled: boolean;
    required: boolean;
    pending: boolean;
    recovery: boolean;
    single_super_admin: boolean;
    can_replace_authenticator: boolean;
    has_password: boolean;
    readiness: {
      password: boolean;
      oidc: boolean;
      verified_contact: boolean;
      password_recovery: boolean;
      recovery_codes_remaining: number;
    };
    secret: string;
    qr: string;
    codes: string[];
    redirect: string;
    error: string;
    mfa_verification?: {
      token: string;
      mfa_only: boolean;
      recovery_requires_login: boolean;
    };
    reauth_mfa_required: boolean;
    oidc_reauth_ready: boolean;
    providers: LoginPage["providers"];
  };
  UserSecurityView: RowsPage<ViewDataMap["SessionListView"]["rows"][number]> & {
    user: UserSummary;
    mfa_enabled: boolean;
    can_recover: boolean;
    login_lock: {
      failed_attempts: number;
      locked: boolean;
      retry_after_seconds: number;
    };
  };
  AccessDiagnosticsView: AccountPage & {
    app: DiagnosticChoice | null;
    user: DiagnosticChoice | null;
    tenant: DiagnosticChoice | null;
    options: DiagnosticChoice[];
    more: boolean;
    result: AccessReport | null;
  };
  IntegrationView: AccountPage & {
    app: AppSummary;
    clients: ClientSummary[];
    selected_client: string | null;
    token_activity: StageReport | null;
    active_sessions: number | null;
    grant_checks: { verification_uri: string };
    diagnostic_tenants: ViewDataMap["TenantChoiceView"]["choices"];
    test_tenant_id: string | null;
    issuer: string;
    callback_uri: string;
    checks: { code: string; passed: boolean }[];
    test: string;
    test_ready: boolean;
    test_success: boolean;
    error: string;
  };
  AdminRolesView: AccountPage & {
    current_user_id: string;
    page: number;
    total_pages: number;
    rows: ({
      user_id: string;
      username: string;
    } & (
      | { role: "admin"; grants: Omit<AdminAccess, "super_admin"> }
      | { role: "super_admin"; grants: null }
    ))[];
    catalog: PermissionDefinition[];
    apps: AppOption[];
  };
  SessionListView: RowsPage<{
    id: string;
    ip: string | null;
    user_agent: string | null;
    current: boolean;
    authentication_pending: boolean;
    app_sessions: {
      id: string;
      app_id: string;
      sso_session_id: string;
      session_kind: "device" | "browser";
      app_name: string;
      max_sessions: number;
      created_at: string;
    }[];
    created_at: string;
    last_seen_at: string;
    expires_at: string;
  }>;
  ActivityListView: RowsPage<{
    id: string;
    user_id: string | null;
    username: string;
    provider_name: string;
    event_type: string;
    ip: string | null;
    user_agent: string | null;
    created_at: string;
  }>;
  AuthorizationListView: RowsPage<{
    client_id: string;
    client_name: string;
    app_id: string;
    app_name: string;
    scopes: string[];
    granted_at: string;
  }>;
  IdentityListView: AccountPage & {
    rows: {
      id: string;
      provider_name: string;
      provider_icon: string;
      enabled: boolean;
      last_login_at: string | null;
    }[];
    providers: LoginPage["providers"];
    has_password: boolean;
    error: string;
  };
  AuditDetailView: AccountPage & {
    event: ViewDataMap["AuditListView"]["rows"][number] & {
      details: Record<string, unknown>;
    };
  };
  AuditListView: RowsPage<{
    id: string;
    actor_id: string;
    actor_username: string;
    user_agent: string | null;
    action: string;
    target: string;
    outcome: string;
    http_status: number | null;
    ip: string | null;
    request_id: string | null;
    created_at: string;
  }>;
  NotificationListView: RowsPage<
    Delivery & {
      kind: string;
      channel: string;
      recipient: string;
      http_status: number | null;
      updated_at: string;
    }
  > & {
    enabled: boolean;
    summary: { pending: number; overdue: number; failing: number };
  };
  HomeView: { layout: UserLayout | null };
  AppAccessDeniedView: CsrfPage & {
    app_id?: string;
    token: string;
    app_name: string;
    username: string;
    expired: boolean;
    diagnostic?: boolean;
    can_request?: boolean;
    tenant_unavailable?: boolean;
    opens_immediately?: boolean;
    admission_error?: string | null;
    granted?: boolean;
    application?: { id: string; status: string; reason: string } | null;
    login_url?: string | null;
  };
  SelectAccountView: CsrfPage & {
    token: string;
    username: string;
    redirect: string;
  };
  LoginView: LoginPage & {
    registration_url: string | null;
    auth_request_id: string | null;
  };
  AccountLoginView: LoginPage & {
    redirect: string;
    flow: string | null;
    mfa_recovery: boolean;
  };
  EnrollmentView: CsrfPage & {
    mode: string;
    app: string | null;
    email: string;
    phone: string;
    app_name: string;
    status: string;
    reason: string;
    social: boolean;
    tenant_name: string;
    tenant_invitation: boolean;
    tenant_role: "admin" | "member" | null;
    account_invitation: boolean;
    group_invitation: boolean;
    manual_delivery: boolean;
    password_policy: {
      min_length: number;
      max_length: number;
      require_uppercase: boolean;
      require_lowercase: boolean;
      require_digit: boolean;
      require_special: boolean;
    };
    existing_account: boolean;
    signed_in: boolean;
    matching_account: boolean;
    allowed_methods: string[];
    providers: LoginPage["providers"];
    flow: string;
    can_act: boolean;
    can_resend: boolean;
    already_admitted: boolean;
    error: string;
    expires_at: string | null;
  };
  EnrollmentAdminView: AccountPage &
    ProgressList & {
      app_name: string | null;
      policy: {
        app_id: string | null;
        mode: string;
        domains: string[];
        first_login_auto_access: boolean;
        approval_required: boolean;
        emergency_stop: boolean;
        version: number;
      };
      inherited: boolean;
      supports_personal_enrollment: boolean;
      can_invite: boolean;
    };
  AccountMessagesView: AccountPage & {
    snapshot: string | null;
    archived: boolean;
    unread: boolean;
    more: boolean;
    rows: {
      id: string;
      kind: string;
      target:
        | "invitation"
        | "tenant"
        | "request"
        | "application"
        | "sessions"
        | "identities"
        | "profile"
        | "password"
        | "security"
        | null;
      target_id: string | null;
      app_name: string | null;
      tenant_name: string | null;
      current: boolean;
      unread: boolean;
      created_at: string;
      deadline: string | null;
    }[];
  };
  AccountRequestsView: AccountPage & {
    history: ReviewPage | null;
    target_id: string | null;
    progress: ProgressList | null;
    applications: {
      id: string;
      intent: string | null;
      until: string | null;
      app_id: string;
      app_name: string;
      app_code: string;
      tenant_id: string | null;
      tenant_name: string | null;
      status: string;
      reason: string | null;
      updated_at: string;
    }[];
    invitations: {
      id: string;
      tenant_name: string;
      tenant_id: string | null;
      app_id: string | null;
      role: string;
      status: string;
      expires_at: string;
    }[];
  };
  PortalCategoriesView: AccountPage & { categories: PortalCategory[] };
  PortalSettingsView: AccountPage & {
    settings: {
      id: string;
      name: string;
      revision: number;
      notice: string | null;
      notice_from: string | null;
      notice_until: string | null;
      launch_client_id?: string;
      clients?: { id: string; identifier: string; login_uri: string }[];
    };
  };
  AdmissionView: AccountPage & {
    observed_at: string;
    mfa_enabled: boolean;
    rows: PortalListing[];
    selected_app: PortalApp | null;
    reminder_id: string | null;
    page: number;
    has_next: boolean;
    categories: PortalCategory[];
  };
  ForgotPasswordView: CsrfPage & {
    error: string;
    success: boolean;
    registration: boolean;
  };
  ResetPasswordView: CsrfPage & {
    flow: string;
    error: string;
    success: string;
    registration: boolean;
  };
  DeviceView: CsrfPage & {
    signed_in: boolean;
    username?: string;
    result?: string;
    preview: {
      code: string;
      token: string;
      app: string;
      client: string | null;
      identifier: string;
      allows_refresh: boolean;
      setup_mfa?: boolean;
      scopes: string[];
      choices: { id: string; kind: string; name: string }[];
      first_login: boolean;
      evict?: string;
      expires_at: number;
    };
  };
  ConsentView: CsrfPage & {
    diagnostic: boolean;
    app_name: string;
    first_login: boolean;
    session_takeover: boolean;
    request_token: string;
    client_name: string;
    user_name: string;
    scopes: string[];
  };
  SocialLinkView: CsrfPage & {
    has_password: boolean;
    can_confirm: boolean;
    nonce: string;
    provider_name: string;
    account_email: string;
    error: string;
  };
  ConfirmLogoutView: CsrfPage & {
    session_id: string;
    id_token_hint: string;
    post_logout_redirect_uri: string;
    state: string;
  };
  EndSessionView: null;
  ErrorView: { code: string };
  ForbiddenView: { code: string };
  ProfileView: AccountPage & { user: ProfileUser };
  ChangePasswordView: AccountPage & { has_password: boolean };
  VerifyContactView: AccountPage & {
    nonce: string;
    masked_value: string;
    change_type: string;
  };
  AppListView: ListPage & {
    apps: (AppSummary & { category: string | null })[];
    q: string;
    status_filter: string;
  };
  UserListView: ListPage & {
    users: UserSummary[];
    q: string;
    status_filter: string;
  };
  ProviderListView: ListPage & { providers: ProviderSummary[] };
  AppFormView: FormPage & { app_id: string; categories: PortalCategory[] };
  UserFormView: FormPage & {
    user_id: string;
    invitation_domains: string[] | null;
  };
  ProviderFormView: FormPage & { provider_id: string };
  AccessGroupsView: RowsPage<GroupInfo & { members: number; apps: number }>;
  AccessGroupDetailView: RowsPage<
    GroupItem & { granted_at: string; expires_at: string | null }
  > &
    GroupInfo & { invitation_domains?: string[] | null };
  AppMembersView: RowsPage<{
    access: AccessSummary;
    user_id: string;
    username: string;
    nickname: string | null;
    status: string;
  }> & {
    app_id: string;
    app_name: string;
    app_status: string;
    system: boolean;
    requests: {
      id: string;
      username: string;
      intent: string;
      request_note: string;
      requested_until: string | null;
      current_until: string | null;
    }[];
    requests_page: number;
    more_requests: boolean;
  };
  AppDetailView: AccountPage & {
    app: AppSummary;
    clients: ClientSummary[];
    invitation_domains: string[] | null;
    error: string;
  };
  UserLifecycleView: AccountPage & {
    current: AccessSnapshot;
    groups: { id: string; name: string; code: string }[];
    q: string;
  };
  UserDetailView: AccountPage & {
    tenant_creation_policy: TenantCreationPolicy | null;
    user: UserSummary;
    identities: {
      id: string;
      kind: string;
      provider_name: string;
      provider_code: string;
      last_login_at: string | null;
    }[];
    access_list: {
      access_revision: number;
      direct: boolean;
      until: string | null;
      app_id: string;
      app_code: string;
      app_name: string;
      app_logo_url: string | null;
      status: string;
    }[];
    all_apps: AppOption[];
    error: string;
  };
  TenantAdminView: AccountPage & {
    tenants: TenantAdminList;
    pending_requests: {
      tenant_id: string;
      tenant_name: string;
      tenant_status: string;
      app_id: string;
      app_name: string;
      app_status: string;
      requested_by: string;
    }[];
    pending_page: number;
    pending_total_pages: number;
  };
  TenantAdminDetailView: AccountPage & {
    tenant: TenantAdminRow;
    members: TenantAdminMembers;
    apps: (TenantAdminApp & { clients: number; sessions: number })[];
  };
  TenantListView: AccountPage & {
    tenants: TenantSummary[];
    creation_policy: TenantCreationPolicy;
  };
  TenantDetailView: AccountPage & {
    tenant: TenantSummary;
    members: TenantAdminMembers;
    member_count: number;
    invitations: TenantInvitation[];
    email_enabled: boolean;
    email_page: number;
    email_total_pages: number;
    email_invitations: {
      id: string;
      address: string;
      role: "admin" | "member";
      status: string;
      expires_at: string;
    }[];
    current_user_id: string;
    can_invite: boolean;
    apps: TenantAdminApp[];
  };
  TenantChoiceView: CsrfPage & {
    token: string;
    choices: { id: string; kind: string; name: string; role: string }[];
  };
  ProviderDetailView: AccountPage & {
    provider: ProviderSummary;
    keys: KeySummary[];
    signing_health: { healthy: boolean; expiring: boolean } | null;
    error: string;
  };
}
type TenantCreationPolicy = {
  enabled: boolean;
  max_tenants: number;
  tenant_count: number;
};
type TenantSummary = {
  id: string;
  kind: string;
  name: string;
  slug: string | null;
  role: string;
  status: string;
  platform_suspended: boolean;
  max_members: number;
};
type TenantAdminRow = {
  id: string;
  name: string;
  slug: string | null;
  status: string;
  platform_suspended: boolean;
  members: number;
  max_members: number;
  created_by: string | null;
  owner_name: string | null;
  created_at: string;
};
type TenantAdminList = {
  rows: TenantAdminRow[];
  page: number;
  total_pages: number;
  q: string;
  status: string;
};
export type TenantAdminMembers = {
  rows: TenantMember[];
  total: number;
  page: number;
  total_pages: number;
  q: string;
};
type TenantAdminApp = {
  reason: string | null;
  request_note: string | null;
  id: string;
  name: string;
  code: string;
  status: string;
  organization_access: string;
  granted: boolean;
  request_status: string | null;
  request_id: string | null;
};
export type TenantMember = {
  user_id: string;
  username: string;
  name: string;
  role: string;
  status: string;
};
export type UserOption = { id: string; username: string };
type TenantInvitation = {
  id: string;
  username: string | null;
  role: string;
  status: string;
  expires_at: string;
};
type ViewName = keyof ViewDataMap;
export type ViewEnvelope<V extends ViewName = ViewName> = {
  [K in V]: { view: K; data: ViewDataMap[K] };
}[V];
export type AuthView =
  | "AppAccessDeniedView"
  | "SelectAccountView"
  | "LoginView"
  | "AccountLoginView"
  | "ForgotPasswordView"
  | "ResetPasswordView"
  | "DeviceView"
  | "ConsentView"
  | "SocialLinkView"
  | "ConfirmLogoutView"
  | "EndSessionView"
  | "ErrorView"
  | "ForbiddenView";
export type ListView = "AppListView" | "UserListView" | "ProviderListView";
export type FormView = "AppFormView" | "UserFormView" | "ProviderFormView";
export type DetailView =
  "AppDetailView" | "UserDetailView" | "ProviderDetailView";
export type ActionResponse = {
  redirect?: string;
  error?: string;
  code?: number;
  data?: Partial<Approvals> & {
    ceremony_id?: string;
    publicKey?:
      | PublicKeyCredentialCreationOptionsJSON
      | PublicKeyCredentialRequestOptionsJSON;
    unread_count?: number;
    approval_scope?: string;
    inbox_scope?: string;
    users?: UserOption[];
    options?: GroupItem[];
    before?: GroupImpact[];
    after?: GroupImpact[];
    preview_digest?: string;
    baseline?: AccessSnapshot;
    proposed?: AccessSnapshot;
    revoked_invitations?: number;
    secret?: string;
    nonce?: string;
    purpose: string;
  };
  view?: never;
};
export type Envelope = ViewEnvelope | ActionResponse;
