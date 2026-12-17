export interface AdminAccess {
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
export interface PermissionDefinition {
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
export interface AccessSummary {
  revision: number;
  origin: "explicit" | "organization" | "none" | "blocked";
  organization: boolean;
  direct: string | null;
  until: string | null;
  direct_until: string | null;
  groups: { name: string | null; until: string | null }[];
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
  user_name: string;
  user_username: string;
  user_avatar_url: string;
  can_access_dashboard: boolean;
  has_visible_apps?: boolean;
  admin_access?: AdminAccess | null;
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
  max_sessions: number;
  created_at: DateValue;
}
export interface UserSummary {
  id: string;
  username: string;
  email: string | null;
  phone: string | null;
  nickname: string | null;
  avatar_url: string | null;
  status: string;
  created_at: DateValue;
}
export interface ProviderSummary {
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
  previous_secret_expires_at: string | null;
  id: string;
  identifier: string;
  name: string | null;
  type: string;
  login_uri?: string | null;
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  backchannel_logout_uri: string | null;
  account_sync_enabled: boolean;
  account_sync_uri: string | null;
  scopes: string[];
  purpose?: "service" | "user";
  service_introspection_enabled?: boolean;
  grant_types: string[];
  require_pkce: boolean;
  access_token_ttl_seconds: number;
  refresh_token_ttl_seconds: number;
  id_token_ttl_seconds: number;
  status: string;
}
export interface KeySummary {
  expires_at: string | null;
  safe_revoke_at: string | null;
  activate_at: string | null;
  id: string;
  kid: string;
  algorithm: string;
  active: boolean;
  revoked_at: DateValue | null;
}
export interface ProfileUser {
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
interface CsrfPage {
  csrf_token: string;
}
interface AccountPage extends CsrfPage {
  layout: UserLayout;
}
interface LoginPage extends CsrfPage {
  passkey_enabled?: boolean;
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
export interface RowsPage<T> extends ListPage {
  rows: T[];
}
export interface ProgressRow {
  id: string;
  app_id: string | null;
  app_name: string | null;
  group_invitation: boolean;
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
export type ApprovalQueueData = AccountPage & Approvals;
export interface SignInDay {
  day: string;
  success: number;
  failure: number;
}
export interface ViewDataMap {
  DashboardOverviewView: ApprovalQueueData & {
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
  ApprovalQueueView: ApprovalQueueData;
  SecurityView: {
    passkey_enabled?: boolean;
    passkeys?: {
      id: string;
      name: string;
      created_at: string;
      last_used_at: string | null;
    }[];
    current_device?: { user_agent: string | null; last_seen_at: string };
    layout?: UserLayout;
    csrf_token: string;
    enabled: boolean;
    required: boolean;
    pending: boolean;
    recovery: boolean;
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
    providers: { key: string; name: string }[];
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
  IntegrationView: AccountPage & {
    app: AppSummary;
    clients: ClientSummary[];
    selected_client: string | null;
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
    rows: {
      user_id: string;
      username: string;
      role: string;
      grants: Omit<AdminAccess, "super_admin"> | null;
    }[];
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
      session_kind?: "device" | "browser";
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
    event: ViewDataMap["AuditListView"]["rows"][number];
  };
  AuditListView: RowsPage<{
    id: string;
    actor_id: string;
    actor_username: string;
    user_agent: string | null;
    details: Record<string, { before: unknown; after: unknown }>;
    action: string;
    target: string;
    outcome: string;
    http_status: number | null;
    ip: string | null;
    request_id: string | null;
    created_at: string;
  }>;
  NotificationListView: RowsPage<{
    id: string;
    kind: string;
    channel: string;
    recipient: string;
    status: string;
    attempts: number;
    last_error: string | null;
    http_status: number | null;
    created_at: string;
    updated_at: string;
    can_retry: boolean;
  }> & {
    logout_rows: {
      id: string;
      identifier: string;
      attempts: number;
      last_error: string | null;
      status: string;
      can_retry: boolean;
      created_at: string;
    }[];
    sync_rows: {
      id: string;
      user_id: string;
      kind: string;
      identifier: string;
      attempts: number;
      last_error: string | null;
      status: string;
      can_retry: boolean;
      created_at: string;
    }[];
    enabled: boolean;
    summary: { pending: number; overdue: number; failing: number };
  };
  HomeView: { layout: UserLayout | null };
  AppAccessDeniedView: CsrfPage & {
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
    tenant_name?: string;
    tenant_invitation?: boolean;
    tenant_role?: "admin" | "member" | null;
    account_invitation?: boolean;
    group_invitation: boolean;
    manual_delivery?: boolean;
    password_policy?: {
      min_length: number;
      max_length: number;
      require_uppercase: boolean;
      require_lowercase: boolean;
      require_digit: boolean;
      require_special: boolean;
    };
    existing_account?: boolean;
    signed_in?: boolean;
    matching_account?: boolean;
    allowed_methods?: string[];
    providers?: LoginPage["providers"];
    flow: string;
    can_act?: boolean;
    can_resend?: boolean;
    already_admitted?: boolean;
    error?: string;
    expires_at?: string | null;
  };
  EnrollmentAdminView: AccountPage &
    ProgressList & {
      app_name: string | null;
      policy: {
        app_id: string | null;
        mode: string;
        domains: string[];
        first_login_auto_access?: boolean;
        approval_required: boolean;
        emergency_stop: boolean;
        version: number;
      };
      inherited: boolean;
      supports_personal_enrollment: boolean;
      can_invite: boolean;
    };
  AccountMessagesView: AccountPage & {
    archived: boolean;
    unread: boolean;
    more: boolean;
    rows: {
      id: string;
      kind: string;
      app_name: string | null;
      tenant_name: string | null;
      current: boolean;
      unread: boolean;
      created_at: string;
      deadline: string | null;
    }[];
  };
  AccountRequestsView: AccountPage & {
    progress: ProgressList;
    applications: {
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
      role: string;
      status: string;
      expires_at: string;
    }[];
  };
  AdmissionView: AccountPage & {
    mfa_enabled: boolean;
    username: string;
    rows: {
      id: string;
      name: string;
      code: string;
      description: string | null;
      homepage_url: string | null;
      logo_url: string | null;
      status: string | null;
      access: AccessSummary | null;
      favorite?: boolean;
      last_opened_at?: string | null;
      organization_admission: boolean;
      organization_only: boolean;
      self_service_open?: boolean;
      opens_immediately?: boolean;
      admission_error?: string | null;
      request_id: string | null;
      request_status?: string | null;
      request_reason?: string | null;
      require_mfa: boolean;
    }[];
  };
  ForgotPasswordView: CsrfPage & {
    error: string;
    success: boolean;
    registration?: boolean;
  };
  ResetPasswordView: CsrfPage & {
    token: string;
    error: string;
    success: string;
    registration?: boolean;
  };
  DeviceView: CsrfPage & {
    signed_in: boolean;
    username?: string;
    result?: string;
    preview?: {
      code: string;
      token: string;
      app: string;
      client: string | null;
      identifier: string;
      allows_refresh: boolean;
      scopes: string[];
      choices: { id: string; kind: string; name: string }[];
      first_login: boolean;
      evict?: string;
      expires_at: number;
    };
  };
  ConsentView: CsrfPage & {
    app_name: string;
    first_login?: boolean;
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
    apps: AppSummary[];
    q: string;
    status_filter: string;
  };
  UserListView: ListPage & {
    users: UserSummary[];
    q: string;
    status_filter: string;
  };
  ProviderListView: ListPage & { providers: ProviderSummary[] };
  AppFormView: FormPage & { app_id: string };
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
    requests?: {
      id: string;
      username: string;
      intent: string;
      request_note: string;
      requested_until: string | null;
      current_until: string | null;
    }[];
    requests_page?: number;
    more_requests?: boolean;
  };
  AppDetailView: AccountPage & {
    app: AppSummary;
    clients: ClientSummary[];
    invitation_domains: string[] | null;
    error: string;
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
    apps: TenantAdminApp[];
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
export type TenantCreationPolicy = {
  enabled: boolean;
  max_tenants: number;
  tenant_count: number;
};
export type TenantSummary = {
  id: string;
  kind: string;
  name: string;
  slug: string | null;
  role: string;
  status: string;
  platform_suspended: boolean;
  max_members: number;
};
export type TenantAdminRow = {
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
export type TenantAdminList = {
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
export type TenantAdminApp = {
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
export type TenantInvitation = {
  id: string;
  username: string | null;
  role: string;
  status: string;
  expires_at: string;
};
export type ViewName = keyof ViewDataMap;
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
    users?: UserOption[];
    options?: GroupItem[];
    before?: GroupImpact[];
    after?: GroupImpact[];
    preview_digest?: string;
    revoked_invitations?: number;
    secret?: string;
    nonce?: string;
    purpose?: string;
  };
  view?: never;
};
export type Envelope = ViewEnvelope | ActionResponse;
