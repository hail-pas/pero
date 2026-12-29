use serde::Deserialize;

use crate::db::entity::{apps, identity_provider_keys, identity_providers, oauth_clients, users};
use crate::db::helper::admin::AppWithCategory;
pub use crate::web::navigation::UserLayout as DashboardLayout;

#[derive(Deserialize)]
pub struct SetEnabled {
    pub csrf_token: String,
    pub enabled: bool,
}

// === Forbidden ===

#[derive(Debug, serde::Serialize)]
pub struct ForbiddenView {
    pub code: String,
}

// === App List ===

#[derive(Debug, serde::Serialize)]
pub struct AppListView {
    pub layout: DashboardLayout,
    pub csrf_token: String,
    pub apps: Vec<AppListItem>,
    pub page: u64,
    pub total_pages: u64,
    pub q: String,
    pub status_filter: String,
}

#[derive(Debug, serde::Serialize)]
pub struct AppListItem {
    #[serde(flatten)]
    pub app: AppSummary,
    pub category: Option<String>,
}

impl From<AppWithCategory> for AppListItem {
    fn from(row: AppWithCategory) -> Self {
        Self {
            app: row.app.into(),
            category: row.category,
        }
    }
}

// === App Form ===

#[derive(Debug, serde::Serialize)]
pub struct AppFormView {
    pub layout: DashboardLayout,
    pub csrf_token: String,
    pub mode: String,
    pub app_id: String,
    pub form: AppFormData,
    pub(crate) categories: Vec<crate::service::portal::management::Category>,
    pub error: String,
}

#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppFormData {
    #[serde(default)]
    pub csrf_token: String,
    pub code: String,
    pub name: String,
    pub category_id: Option<String>,
    #[serde(default)]
    pub portal_revision: i64,
    pub description: String,
    pub homepage_url: String,
    pub logo_url: String,
    #[serde(default = "default_tenant_mode")]
    pub tenant_mode: String,
    #[serde(default = "default_organization_access")]
    pub organization_access: String,
    #[serde(default)]
    pub organization_auto_access: bool,
    #[serde(default = "default_max_sessions")]
    pub max_sessions: i32,
}
fn default_max_sessions() -> i32 {
    1
}
fn default_organization_access() -> String {
    "open".to_owned()
}
fn default_tenant_mode() -> String {
    "personal".to_owned()
}

// === App Detail ===

#[derive(Debug, serde::Serialize)]
pub struct AppDetailView {
    pub layout: DashboardLayout,
    pub csrf_token: String,
    pub app: AppSummary,
    pub clients: Vec<ClientSummary>,
    pub invitation_domains: Option<Vec<String>>,
    pub error: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateClientForm {
    pub app_id: uuid::Uuid,
    pub identifier: String,
    #[serde(default)]
    pub csrf_token: String,
    pub client_type: String,
    #[serde(default)]
    pub secret: String,
    pub name: String,
    #[serde(default)]
    pub login_uri: String,
    pub redirect_uris: String,
    pub post_logout_redirect_uris: String,
    pub scopes: String,
    pub service_introspection_enabled: Option<bool>,
    pub grant_types: String,
    #[serde(default)]
    pub require_pkce: bool,
    #[serde(default = "default_access_token_ttl")]
    pub access_token_ttl: i32,
    #[serde(default = "default_refresh_token_ttl")]
    pub refresh_token_ttl: i32,
    #[serde(default = "default_id_token_ttl")]
    pub id_token_ttl: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSettingsForm {
    #[serde(default)]
    pub csrf_token: String,
    pub client_type: String,
    #[serde(default)]
    pub secret: String,
    pub name: String,
    #[serde(default)]
    pub login_uri: String,
    pub redirect_uris: String,
    pub post_logout_redirect_uris: String,
    pub scopes: String,
    pub service_introspection_enabled: Option<bool>,
    pub grant_types: String,
    #[serde(default)]
    pub require_pkce: bool,
    #[serde(default = "default_access_token_ttl")]
    pub access_token_ttl: i32,
    #[serde(default = "default_refresh_token_ttl")]
    pub refresh_token_ttl: i32,
    #[serde(default = "default_id_token_ttl")]
    pub id_token_ttl: i32,
}

impl From<CreateClientForm> for ClientSettingsForm {
    fn from(form: CreateClientForm) -> Self {
        Self {
            csrf_token: form.csrf_token,
            client_type: form.client_type,
            secret: form.secret,
            name: form.name,
            login_uri: form.login_uri,
            redirect_uris: form.redirect_uris,
            post_logout_redirect_uris: form.post_logout_redirect_uris,
            scopes: form.scopes,
            service_introspection_enabled: form.service_introspection_enabled,
            grant_types: form.grant_types,
            require_pkce: form.require_pkce,
            access_token_ttl: form.access_token_ttl,
            refresh_token_ttl: form.refresh_token_ttl,
            id_token_ttl: form.id_token_ttl,
        }
    }
}

const fn default_access_token_ttl() -> i32 {
    7200
}
const fn default_refresh_token_ttl() -> i32 {
    2592000
}
const fn default_id_token_ttl() -> i32 {
    7200
}

// === User List ===

#[derive(Debug, serde::Serialize)]
pub struct UserListView {
    pub layout: DashboardLayout,
    pub csrf_token: String,
    pub users: Vec<UserSummary>,
    pub page: u64,
    pub total_pages: u64,
    pub q: String,
    pub status_filter: String,
}

// === User Form ===

#[derive(Debug, serde::Serialize)]
pub struct UserFormView {
    pub layout: DashboardLayout,
    pub csrf_token: String,
    pub mode: String,
    pub user_id: String,
    pub form: UserFormData,
    pub invitation_domains: Option<Vec<String>>,
    pub error: String,
}

#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct UserFormData {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub username: String,
    pub email: String,
    #[serde(default)]
    pub phone: String,
    #[serde(default)]
    pub nickname: String,
    #[serde(default)]
    pub avatar_url: String,
}

// === User Detail ===

#[derive(Debug, Clone, serde::Serialize)]
pub struct UserAccessRow {
    pub access_revision: i64,
    pub direct: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub until: Option<time::OffsetDateTime>,
    pub app_id: uuid::Uuid,
    pub app_code: String,
    pub app_name: String,
    pub app_logo_url: Option<String>,
    pub status: String,
}

#[derive(Debug, serde::Serialize)]
pub struct UserDetailView {
    pub tenant_creation_policy: Option<crate::service::tenant_policy::TenantPolicy>,
    pub layout: DashboardLayout,
    pub csrf_token: String,
    pub user: UserSummary,
    pub identities: Vec<crate::db::helper::admin::UserIdentityRow>,
    pub access_list: Vec<UserAccessRow>,
    pub all_apps: Vec<(uuid::Uuid, String, String, bool)>,
    pub error: String,
}

#[derive(Debug, Deserialize, serde::Serialize)]
pub struct UserStatusForm {
    #[serde(default)]
    pub csrf_token: String,
    pub status: String,
}

#[derive(Debug, Deserialize, serde::Serialize)]
pub struct ResetPasswordForm {
    #[serde(default)]
    pub csrf_token: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize, serde::Serialize)]
pub struct GrantAppForm {
    pub access_revision: Option<i64>,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub csrf_token: String,
    pub app_id: String,
    #[serde(default)]
    pub restore: bool,
}

#[derive(Debug, Deserialize, serde::Serialize)]
pub struct RevokeAppForm {
    pub access_revision: i64,
    #[serde(default)]
    pub csrf_token: String,
    pub app_id: String,
}

// === Provider List ===

#[derive(Debug, serde::Serialize)]
pub struct ProviderListView {
    pub layout: DashboardLayout,
    pub csrf_token: String,
    pub providers: Vec<ProviderSummary>,
    pub page: u64,
    pub total_pages: u64,
}

// === Provider Form ===

#[derive(Debug, serde::Serialize)]
pub struct ProviderFormView {
    pub layout: DashboardLayout,
    pub csrf_token: String,
    pub mode: String,
    pub provider_id: String,
    pub form: ProviderFormData,
    pub error: String,
}

#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
pub struct ProviderFormData {
    #[serde(default)]
    pub csrf_token: String,
    pub code: String,
    pub name: String,
    pub kind: String,
    pub icon: String,
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub end_session_endpoint: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: String,
    pub settings: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allow_registration: bool,
}

// === Provider Detail ===

#[derive(Debug, serde::Serialize)]
pub struct ProviderDetailView {
    pub layout: DashboardLayout,
    pub csrf_token: String,
    pub provider: ProviderSummary,
    pub keys: Vec<KeySummary>,
    pub signing_health: Option<serde_json::Value>,
    pub error: String,
}

#[derive(Debug, Deserialize, serde::Serialize)]
pub struct KeyForm {
    #[serde(default)]
    pub csrf_token: String,
    pub kid: String,
    pub algorithm: String,
    #[serde(default = "signing_key_use")]
    pub key_use: String,
    pub public_key_pem: String,
    pub private_key_pem: String,
    pub certificate_pem: String,
    #[serde(default)]
    pub active: bool,
    pub not_before: String,
    pub expires_at: String,
}

fn signing_key_use() -> String {
    "sig".to_owned()
}

#[derive(Debug, serde::Serialize)]
pub struct ClientSummary {
    pub id: uuid::Uuid,
    pub identifier: String,
    pub name: Option<String>,
    pub r#type: String,
    pub login_uri: Option<String>,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub backchannel_logout_uri: Option<String>,
    pub account_sync_enabled: bool,
    pub account_sync_uri: Option<String>,
    pub scopes: Vec<String>,
    pub service_introspection_enabled: bool,
    pub purpose: String,
    pub grant_types: Vec<String>,
    pub require_pkce: bool,
    pub access_token_ttl_seconds: i32,
    pub refresh_token_ttl_seconds: i32,
    pub id_token_ttl_seconds: i32,
    #[serde(with = "time::serde::rfc3339::option")]
    pub previous_secret_expires_at: Option<time::OffsetDateTime>,
    pub status: String,
}

impl From<oauth_clients::Model> for ClientSummary {
    fn from(model: oauth_clients::Model) -> Self {
        Self {
            id: model.id,
            identifier: model.identifier,
            name: model.name,
            r#type: model.r#type.to_string(),
            login_uri: model.login_uri,
            redirect_uris: model.redirect_uris,
            post_logout_redirect_uris: model.post_logout_redirect_uris,
            backchannel_logout_uri: model.backchannel_logout_uri,
            account_sync_enabled: model.account_sync_enabled,
            account_sync_uri: model.account_sync_uri,
            scopes: model.scopes,
            purpose: model.purpose,
            service_introspection_enabled: model.service_introspection_enabled,
            grant_types: model.grant_types,
            require_pkce: model.require_pkce,
            access_token_ttl_seconds: model.access_token_ttl_seconds,
            refresh_token_ttl_seconds: model.refresh_token_ttl_seconds,
            id_token_ttl_seconds: model.id_token_ttl_seconds,
            previous_secret_expires_at: model.previous_secret_expires_at,
            status: model.status.to_string(),
        }
    }
}

#[derive(Debug, serde::Serialize)]
pub struct ProviderSummary {
    pub id: uuid::Uuid,
    pub code: String,
    pub name: String,
    pub kind: String,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub enabled: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: time::OffsetDateTime,
}

impl From<identity_providers::Model> for ProviderSummary {
    fn from(model: identity_providers::Model) -> Self {
        Self {
            id: model.id,
            code: model.code,
            name: model.name,
            kind: model.kind.to_string(),
            issuer: model.issuer,
            client_id: model.client_id,
            enabled: model.enabled,
            created_at: model.created_at,
        }
    }
}

#[derive(Debug, serde::Serialize)]
pub struct KeySummary {
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<time::OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub safe_revoke_at: Option<time::OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub activate_at: Option<time::OffsetDateTime>,
    pub id: uuid::Uuid,
    pub kid: String,
    pub algorithm: String,
    pub active: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<time::OffsetDateTime>,
}

impl From<identity_provider_keys::Model> for KeySummary {
    fn from(model: identity_provider_keys::Model) -> Self {
        Self {
            expires_at: model.expires_at,
            safe_revoke_at: model.last_issued_until,
            activate_at: model.activate_at,
            id: model.id,
            kid: model.kid,
            algorithm: model.algorithm.to_string(),
            active: model.active,
            revoked_at: model.revoked_at,
        }
    }
}

#[derive(Debug, serde::Serialize)]
pub struct AppSummary {
    pub id: uuid::Uuid,
    pub code: String,
    pub name: String,
    pub description: Option<String>,
    pub homepage_url: Option<String>,
    pub logo_url: Option<String>,
    pub status: String,
    pub system: bool,
    pub tenant_mode: String,
    pub organization_access: String,
    pub organization_auto_access: bool,
    pub max_sessions: i32,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: time::OffsetDateTime,
}

impl From<apps::Model> for AppSummary {
    fn from(model: apps::Model) -> Self {
        Self {
            id: model.id,
            code: model.code,
            name: model.name,
            description: model.description,
            homepage_url: model
                .homepage_url
                .filter(|v| crate::service::app::homepage(v).is_some()),
            logo_url: model.logo_url,
            status: model.status.to_string(),
            system: model.system,
            tenant_mode: model.tenant_mode,
            organization_access: model.organization_access,
            organization_auto_access: model.organization_auto_access,
            max_sessions: model.max_sessions,
            created_at: model.created_at,
        }
    }
}

#[derive(Debug, serde::Serialize)]
pub struct UserSummary {
    pub id: uuid::Uuid,
    pub username: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub nickname: Option<String>,
    pub avatar_url: Option<String>,
    pub status: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: time::OffsetDateTime,
}

impl From<users::Model> for UserSummary {
    fn from(model: users::Model) -> Self {
        Self {
            id: model.id,
            username: model.username,
            email: model.email,
            phone: model.phone,
            nickname: model.nickname,
            avatar_url: model.avatar_url,
            status: model.status.to_string(),
            created_at: model.created_at,
        }
    }
}

impl UserSummary {
    pub fn from_authorized(
        user: users::Model,
        access: &crate::service::permissions::Access,
    ) -> Self {
        let mut row = Self::from(user);
        if !access.can_global(crate::service::permissions::Permission::UsersSensitiveRead) {
            row.email = row.email.map(|_| "***".into());
            row.phone = row.phone.map(|_| "***".into());
        }
        row
    }
}
