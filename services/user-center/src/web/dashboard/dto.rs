use crate::{
    db::{
        entity::{apps, identity_provider_keys, identity_providers, oauth_clients, users},
        helper::admin::{AppWithCategory, UserAccessRow},
    },
    service::administration::permissions,
    web::navigation::UserLayout,
};
use serde::Deserialize;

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
    pub layout: UserLayout,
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
    pub layout: UserLayout,
    pub csrf_token: String,
    pub mode: String,
    pub app_id: String,
    pub form: AppFormData,
    pub(crate) categories: Vec<crate::service::applications::portal::management::Category>,
    pub error: String,
}

#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppFormData {
    #[serde(skip_serializing)]
    pub csrf_token: String,
    pub code: String,
    pub name: String,
    pub category_id: Option<String>,
    pub portal_revision: i64,
    pub description: String,
    pub homepage_url: String,
    pub logo_url: String,
    pub tenant_mode: String,
    pub organization_access: String,
    pub organization_auto_access: bool,
    pub max_sessions: i32,
}

// === App Detail ===

#[derive(Debug, serde::Serialize)]
pub struct AppDetailView {
    pub layout: UserLayout,
    pub csrf_token: String,
    pub app: AppSummary,
    pub clients: Vec<ClientSummary>,
    pub invitation_domains: Option<Vec<String>>,
    pub error: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientForm {
    pub csrf_token: String,
    // Creation requires both fields. Neither can be changed by an edit.
    pub app_id: Option<uuid::Uuid>,
    pub identifier: Option<String>,
    pub client_type: String,
    pub name: String,
    pub login_uri: String,
    pub redirect_uris: String,
    pub post_logout_redirect_uris: String,
    pub scopes: String,
    // Only authorized operators receive this control.
    pub service_introspection_enabled: Option<bool>,
    pub grant_types: String,
    pub require_pkce: bool,
    pub access_token_ttl: i32,
    pub refresh_token_ttl: i32,
    pub id_token_ttl: i32,
}

// === User List ===

#[derive(Debug, serde::Serialize)]
pub struct UserListView {
    pub layout: UserLayout,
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
    pub layout: UserLayout,
    pub csrf_token: String,
    pub mode: String,
    pub user_id: String,
    pub form: UserFormData,
    pub invitation_domains: Option<Vec<String>>,
    pub error: String,
}

#[derive(Debug, Default, serde::Serialize)]
pub struct UserFormData {
    pub username: String,
    pub email: String,
    pub phone: String,
    pub nickname: String,
    pub avatar_url: String,
}

// === User Detail ===

#[derive(Debug, serde::Serialize)]
pub struct UserDetailView {
    pub tenant_creation_policy: Option<crate::service::organizations::tenant_policy::TenantPolicy>,
    pub layout: UserLayout,
    pub csrf_token: String,
    pub user: UserSummary,
    pub identities: Vec<crate::db::helper::admin::UserIdentityRow>,
    pub access_list: Vec<UserAccessRow>,
    pub all_apps: Vec<(uuid::Uuid, String, String, bool)>,
    pub error: String,
}

#[derive(Deserialize)]
pub struct UserStatusForm {
    #[serde(default)]
    pub csrf_token: String,
    pub status: String,
}

#[derive(Deserialize)]
pub struct ResetPasswordForm {
    #[serde(default)]
    pub csrf_token: String,
    pub new_password: String,
}

#[derive(Deserialize)]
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

#[derive(Deserialize)]
pub struct RevokeAppForm {
    pub access_revision: i64,
    #[serde(default)]
    pub csrf_token: String,
    pub app_id: String,
}

// === Provider List ===

#[derive(Debug, serde::Serialize)]
pub struct ProviderListView {
    pub layout: UserLayout,
    pub csrf_token: String,
    pub providers: Vec<ProviderSummary>,
    pub page: u64,
    pub total_pages: u64,
}

// === Provider Form ===

#[derive(serde::Serialize)]
pub struct ProviderFormView {
    pub layout: UserLayout,
    pub csrf_token: String,
    pub mode: String,
    pub provider_id: String,
    pub form: ProviderFormData,
    pub error: String,
}

#[derive(Clone, Default, Deserialize, serde::Serialize)]
pub struct ProviderFormData {
    #[serde(skip_serializing)]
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
    #[serde(skip_serializing)]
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
    pub layout: UserLayout,
    pub csrf_token: String,
    pub provider: ProviderSummary,
    pub keys: Vec<KeySummary>,
    pub signing_health: Option<serde_json::Value>,
    pub error: String,
}

#[derive(Deserialize)]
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
    pub credential_owner: String,
    pub credential_revision: i64,
    pub secret_idle: bool,
    pub secret_ttl_days: i32,
    #[serde(with = "time::serde::rfc3339::option")]
    pub secret_issued_at: Option<time::OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub secret_expires_at: Option<time::OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_secret_use: Option<time::OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_previous_use: Option<time::OffsetDateTime>,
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
            credential_owner: model.credential_owner,
            credential_revision: model.credential_revision,
            secret_idle: model
                .last_secret_use
                .or(model.secret_issued_at)
                .is_some_and(|t| t < time::OffsetDateTime::now_utc() - time::Duration::days(90)),
            secret_ttl_days: model.secret_ttl_days,
            secret_issued_at: model.secret_issued_at,
            secret_expires_at: model.secret_expires_at,
            last_secret_use: model.last_secret_use,
            last_previous_use: model.last_previous_use,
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
    pub enforce_mfa: bool,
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
                .filter(|v| crate::service::applications::app::homepage(v).is_some()),
            logo_url: model.logo_url,
            status: model.status.to_string(),
            system: model.system,
            tenant_mode: model.tenant_mode,
            enforce_mfa: model.enforce_mfa,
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
    pub fn from_authorized(user: users::Model, access: &permissions::Access) -> Self {
        let mut row = Self::from(user);
        if !access.can_global(permissions::Permission::UsersSensitiveRead) {
            row.email = row.email.map(|_| "***".into());
            row.phone = row.phone.map(|_| "***".into());
        }
        row
    }
}
