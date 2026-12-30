// Commit client policy changes and grant revocation as one operation.
use crate::{
    db::{
        entity::{apps, oauth_clients},
        enums::{CommonStatus, OauthClientType},
    },
    service::{
        ManagementError,
        administration::permissions::{self, Actor, Permission as P},
        oauth2::scope,
    },
};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QuerySelect, Set,
    TransactionTrait,
};

pub const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub const SERVICE_GRANT: &str = "client_credentials";
pub(crate) const SUPPORTED_GRANT_TYPES: &[&str] = &[
    "authorization_code",
    "refresh_token",
    DEVICE_GRANT,
    SERVICE_GRANT,
];

pub(crate) fn device_scopes(scopes: &[String]) -> bool {
    !scopes.is_empty()
        && scopes
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            == scopes.len()
        && scopes
            .iter()
            .all(|s| scope::valid_token(s) && !s.starts_with("svc."))
}

pub(crate) fn service_ttl(seconds: i32) -> bool {
    (60..=900).contains(&seconds)
}

pub fn service_scope(scope: &str) -> bool {
    scope.strip_prefix("svc.").is_some_and(|s| {
        s.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().all(|v| {
                    v.is_ascii_lowercase() || v.is_ascii_digit() || matches!(v, b'-' | b'_')
                })
        })
    })
}

/// A sampled usage write is not a policy change. Do not spuriously reject
/// concurrent token issuance or an edit that does not write these columns.
pub(crate) fn same_policy(
    current: Option<oauth_clients::Model>,
    expected: &oauth_clients::Model,
) -> bool {
    current.is_some_and(|mut value| {
        value.last_secret_use = expected.last_secret_use;
        value.last_previous_use = expected.last_previous_use;
        value == *expected
    })
}

pub async fn credential_policy(
    db: &DatabaseConnection,
    actor: &Actor,
    id: uuid::Uuid,
    revision: i64,
    owner: &str,
    days: i32,
) -> Result<(), ManagementError> {
    let current = find(db, id).await?;
    if revision != current.credential_revision {
        return Err(ManagementError::Invalid("policy_conflict"));
    }
    let owner = owner.trim();
    if current.r#type != OauthClientType::Confidential
        || owner.chars().count() > 80
        || owner.chars().any(char::is_control)
        || !(0..=365).contains(&days)
    {
        return Err(ManagementError::Invalid("invalid_request"));
    }
    let mut active: oauth_clients::ActiveModel = current.clone().into();
    active.credential_owner = Set(owner.to_owned());
    active.secret_ttl_days = Set(days);
    active.updated_at = Set(time::OffsetDateTime::now_utc());
    save_security_change(db, actor, P::ClientsSecretRotate, &current, active, None).await
}

pub(crate) async fn save_security_change(
    db: &DatabaseConnection,
    actor: &Actor,
    permission: P,
    expected: &oauth_clients::Model,
    mut active: oauth_clients::ActiveModel,
    revoke_reason: Option<&str>,
) -> Result<(), ManagementError> {
    if active.app_id.as_ref() != &expected.app_id {
        return Err(ManagementError::Invalid("invalid_request"));
    }
    let txn = db.begin().await?;
    let access = permissions::authorize(&txn, actor).await?;
    permissions::app(&txn, &access, expected.app_id, permission).await?;
    if !access.super_admin
        && (expected.purpose == "service"
            || expected.service_introspection_enabled
            || active.service_introspection_enabled.as_ref()
                != &expected.service_introspection_enabled)
    {
        return Err(ManagementError::Invalid("forbidden"));
    }
    if active.purpose.as_ref() != &expected.purpose
        || (expected.purpose == "service"
            && (*active.account_sync_enabled.as_ref()
                || active.backchannel_logout_uri.as_ref().is_some()))
    {
        return Err(ManagementError::Invalid("invalid_client"));
    }
    // Sync access exposes member data without a user grant.
    if !access.super_admin
        && (active.account_sync_enabled.as_ref() != &expected.account_sync_enabled
            || active.account_sync_uri.as_ref() != &expected.account_sync_uri
            || expected.account_sync_enabled
                && (active.r#type.as_ref() != &expected.r#type
                    || active.scopes.as_ref() != &expected.scopes
                    || active.secret_hash.as_ref() != &expected.secret_hash
                    || (expected.status == CommonStatus::Disabled
                        && *active.status.as_ref() == CommonStatus::Active)
                    || permission == P::ClientsSecretRotate))
    {
        return Err(ManagementError::Invalid("forbidden"));
    }
    if *active.account_sync_enabled.as_ref()
        && !expected.account_sync_enabled
        && apps::Entity::find_by_id(expected.app_id)
            .one(&txn)
            .await?
            .is_some_and(|app| app.system)
    {
        return Err(ManagementError::Invalid("system_app_protected"));
    }
    if permission == P::ClientsManage
        && (active.r#type.as_ref() != &expected.r#type
            || active.secret_hash.as_ref() != &expected.secret_hash)
    {
        access.require_app(expected.app_id, P::ClientsSecretRotate)?;
    }

    // Policy updates do not change client keys. Allow foreign-key checks from
    // logout deliveries while serializing policy edits and token issuance.
    let current = oauth_clients::Entity::find_by_id(expected.id)
        .lock(sea_orm::sea_query::LockType::NoKeyUpdate)
        .one(&txn)
        .await?;
    // Hashing runs before this transaction; do not overwrite a concurrent policy edit.
    if !same_policy(current, expected) {
        return Err(ManagementError::Invalid("policy_conflict"));
    }
    if *active.secret_ttl_days.as_ref() != expected.secret_ttl_days
        && expected
            .secret_expires_at
            .is_some_and(|at| at <= time::OffsetDateTime::now_utc())
    {
        return Err(ManagementError::Invalid("client_secret_expired"));
    }
    // The portal sends tenant_id to this URI. Binding and client edits share
    // the policy lock, so a delegated editor cannot replace a reviewed target.
    if !access.super_admin
        && active.login_uri.as_ref() != &expected.login_uri
        && txn
            .query_one_raw(crate::db::pg(
                "SELECT 1 FROM app_portal_settings WHERE app_id=$1 AND launch_client_id=$2",
                [expected.app_id.into(), expected.id.into()],
            ))
            .await?
            .is_some()
    {
        return Err(ManagementError::Invalid("forbidden"));
    }
    // As on issuance, lock the client before checking the application. Disabling
    // an app must not race a new device grant; unrelated edits stay possible.
    let adds_device = active
        .grant_types
        .as_ref()
        .iter()
        .any(|g| g == DEVICE_GRANT)
        && !expected.grant_types.iter().any(|g| g == DEVICE_GRANT);
    if (adds_device
        || (*active.service_introspection_enabled.as_ref()
            && !expected.service_introspection_enabled))
        && apps::Entity::find_by_id(expected.app_id)
            .lock_shared()
            .one(&txn)
            .await?
            .is_none_or(|app| app.system || app.status != CommonStatus::Active)
    {
        return Err(ManagementError::Invalid("invalid_app"));
    }
    if !active.is_changed() {
        return Ok(());
    }
    if revoke_reason.is_some() {
        active.token_version = Set(expected.token_version + 1);
    }
    let updated = active.update(&txn).await?;
    if let Some(reason) = revoke_reason {
        // A new code recipient cannot inherit silent authorization. A removed
        // scope must not silently return if the client later requests it again.
        let new_recipient = updated.r#type != expected.r#type
            || updated
                .redirect_uris
                .iter()
                .any(|uri| !expected.redirect_uris.contains(uri));
        if new_recipient || !scope::allowed(&expected.scopes, &updated.scopes) {
            txn.execute_raw(crate::db::pg(
                "DELETE FROM user_consents WHERE client_id=$1 AND ($2 OR NOT scopes <@ $3::text[])",
                [
                    updated.id.into(),
                    new_recipient.into(),
                    updated.scopes.into(),
                ],
            ))
            .await?;
        }
        crate::service::authentication::session::SessionService::revoke_client_grants(
            &txn, updated.id, reason,
        )
        .await?;
    }
    txn.commit().await?;
    Ok(())
}

pub struct ClientInput {
    pub service_introspection_enabled: Option<bool>,
    pub client_type: OauthClientType,
    pub name: Option<String>,
    pub login_uri: Option<String>,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub grant_types: Vec<String>,
    pub require_pkce: bool,
    pub access_token_ttl: i32,
    pub refresh_token_ttl: i32,
    pub id_token_ttl: i32,
}

pub(crate) fn valid_login_uri(uri: &str) -> bool {
    uri.starts_with("https://")
        && !uri.contains('?')
        && pero_utils::redirect::validate_oauth_redirect_uri(uri, false).is_ok()
}

pub(crate) fn browser_login_uri(client: &oauth_clients::Model) -> Option<&str> {
    client.login_uri.as_deref().filter(|uri| {
        client.status == CommonStatus::Active
            && client.purpose == "user"
            && client.grant_types.iter().any(|g| g == "authorization_code")
            && valid_login_uri(uri)
    })
}

impl ClientInput {
    fn service(&self) -> bool {
        self.grant_types.iter().any(|g| g == SERVICE_GRANT)
    }
    fn device(&self) -> bool {
        self.grant_types.iter().any(|g| g == DEVICE_GRANT)
    }
    fn validate(&self) -> Result<(), ManagementError> {
        if self
            .grant_types
            .iter()
            .any(|grant| !SUPPORTED_GRANT_TYPES.contains(&grant.as_str()))
        {
            return Err(ManagementError::Invalid("unsupported_grant_type"));
        }
        if self.scopes.iter().any(|scope| !scope::valid_token(scope)) {
            return Err(ManagementError::Invalid("invalid_scope"));
        }
        if self.access_token_ttl <= 0 || self.refresh_token_ttl <= 0 || self.id_token_ttl <= 0 {
            return Err(ManagementError::Invalid("invalid_token_ttl"));
        }
        if self
            .grant_types
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != self.grant_types.len()
            || (self.service_introspection_enabled == Some(true)
                && self.client_type != OauthClientType::Confidential)
        {
            return Err(ManagementError::Invalid("invalid_request"));
        }
        if self.service() {
            if self.client_type != OauthClientType::Confidential
                || self.grant_types.len() != 1
                || self.require_pkce
                || self.service_introspection_enabled == Some(true)
                || self.login_uri.is_some()
                || !self.redirect_uris.is_empty()
                || !self.post_logout_redirect_uris.is_empty()
            {
                return Err(ManagementError::Invalid("invalid_request"));
            }
            if !service_ttl(self.access_token_ttl) {
                return Err(ManagementError::Invalid("invalid_token_ttl"));
            }
            if self.scopes.is_empty()
                || !self.scopes.iter().all(|s| service_scope(s))
                || self
                    .scopes
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    != self.scopes.len()
            {
                return Err(ManagementError::Invalid("invalid_scope"));
            }
            return Ok(());
        }
        let device = self.device();
        let browser = self.grant_types.iter().any(|g| g == "authorization_code");
        if !device && !browser {
            return Err(ManagementError::Invalid("unsupported_grant_type"));
        }
        if device && !device_scopes(&self.scopes) {
            return Err(ManagementError::Invalid("invalid_scope"));
        }
        let pure_device = !browser;
        if pure_device && (self.login_uri.is_some() || !self.post_logout_redirect_uris.is_empty()) {
            return Err(ManagementError::Invalid("invalid_redirect_uri"));
        }
        if !pure_device && self.redirect_uris.is_empty() {
            return Err(ManagementError::Invalid("invalid_redirect_uri"));
        }
        if self
            .login_uri
            .as_deref()
            .is_some_and(|uri| !valid_login_uri(uri))
        {
            return Err(ManagementError::Invalid("invalid_redirect_uri"));
        }
        let allow_private_scheme = self.client_type == OauthClientType::Public;
        for uris in [&self.redirect_uris, &self.post_logout_redirect_uris] {
            pero_utils::redirect::validate_oauth_redirect_uris(uris, allow_private_scheme)
                .map_err(|_| ManagementError::Invalid("invalid_redirect_uri"))?;
        }
        Ok(())
    }

    fn apply(self, active: &mut oauth_clients::ActiveModel) {
        active.purpose = Set(if self.service() { "service" } else { "user" }.to_string());
        if let Some(enabled) = self.service_introspection_enabled {
            active.service_introspection_enabled = Set(enabled);
        }
        active.require_pkce = Set(self.require_pkce || self.client_type == OauthClientType::Public);
        if self.client_type == OauthClientType::Public {
            active.service_introspection_enabled = Set(false);
            active.account_sync_enabled = Set(false);
            active.account_sync_uri = Set(None);
        }
        active.r#type = Set(self.client_type);
        active.name = Set(self.name);
        active.login_uri = Set(self.login_uri);
        active.redirect_uris = Set(self.redirect_uris);
        active.post_logout_redirect_uris = Set(self.post_logout_redirect_uris);
        active.scopes = Set(self.scopes);
        active.grant_types = Set(self.grant_types);
        active.access_token_ttl_seconds = Set(self.access_token_ttl);
        active.refresh_token_ttl_seconds = Set(self.refresh_token_ttl);
        active.id_token_ttl_seconds = Set(self.id_token_ttl);
        active.updated_at = Set(time::OffsetDateTime::now_utc());
    }
}

async fn find(
    db: &DatabaseConnection,
    id: uuid::Uuid,
) -> Result<oauth_clients::Model, ManagementError> {
    oauth_clients::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))
}

pub(crate) enum Endpoint {
    Logout(Option<String>),
    AccountSync { enabled: bool, uri: Option<String> },
}

pub(crate) async fn set_endpoint(
    db: &DatabaseConnection,
    actor: &Actor,
    id: uuid::Uuid,
    endpoint: Endpoint,
) -> Result<(), ManagementError> {
    let (uri, error) = match &endpoint {
        Endpoint::Logout(uri) => (uri, "invalid_logout_uri"),
        Endpoint::AccountSync { uri, .. } => (uri, "invalid_url"),
    };
    pero_utils::redirect::validate_optional_provider_endpoint_uri(uri.as_deref())
        .map_err(|_| ManagementError::Invalid(error))?;
    let current = find(db, id).await?;
    let mut active: oauth_clients::ActiveModel = current.clone().into();
    match endpoint {
        Endpoint::Logout(uri) => active.backchannel_logout_uri = Set(uri),
        Endpoint::AccountSync { enabled, uri } => {
            if enabled && current.r#type != OauthClientType::Confidential {
                return Err(ManagementError::Invalid("invalid_client_type"));
            }
            active.account_sync_enabled = Set(enabled);
            active.account_sync_uri = Set(uri);
        }
    }
    active.updated_at = Set(time::OffsetDateTime::now_utc());
    save_security_change(db, actor, P::ClientsManage, &current, active, None).await
}

pub async fn create(
    db: &DatabaseConnection,
    actor: &Actor,
    app_id: uuid::Uuid,
    identifier: &str,
    input: ClientInput,
) -> Result<Option<String>, ManagementError> {
    let txn = db.begin().await?;
    let access = permissions::authorize(&txn, actor).await?;
    permissions::app(&txn, &access, app_id, P::ClientsManage).await?;
    input.validate()?;
    if (input.service() || input.service_introspection_enabled == Some(true)) && !access.super_admin
    {
        return Err(ManagementError::Invalid("forbidden"));
    }
    if identifier.is_empty() || identifier.starts_with("urn:pero:app:") {
        return Err(ManagementError::Invalid("identifier_required"));
    }
    if apps::Entity::find_by_id(app_id)
        .lock_shared()
        .one(&txn)
        .await?
        .is_none_or(|app| {
            (input.service() || input.device() || input.service_introspection_enabled == Some(true))
                && (app.system || app.status != CommonStatus::Active)
        })
    {
        return Err(ManagementError::Invalid("invalid_app"));
    }
    // The unique index arbitrates concurrent creates. Map its violation below.
    let (secret, hash) = if input.client_type == OauthClientType::Confidential {
        let (secret, hash) = pero_utils::crypto::generate_client_secret();
        (Some(secret), Some(hash))
    } else {
        (None, None)
    };
    let mut active = oauth_clients::ActiveModel {
        id: Set(uuid::Uuid::now_v7()),
        app_id: Set(app_id),
        identifier: Set(identifier.to_owned()),
        secret_hash: Set(hash),
        status: Set(CommonStatus::Active),
        created_at: Set(time::OffsetDateTime::now_utc()),
        ..Default::default()
    };
    input.apply(&mut active);
    active.insert(&txn).await.map_err(|error| {
        if crate::db::error::is_unique_violation(&error) {
            ManagementError::Invalid("identifier_exists")
        } else {
            error.into()
        }
    })?;
    txn.commit().await?;
    Ok(secret)
}

pub async fn update(
    db: &DatabaseConnection,
    actor: &Actor,
    id: uuid::Uuid,
    input: ClientInput,
) -> Result<Option<String>, ManagementError> {
    input.validate()?;
    let current = find(db, id).await?;
    let scopes_changed = !same_set(&input.scopes, &current.scopes);
    let grants_changed = !same_set(&input.grant_types, &current.grant_types);
    let public = input.client_type == OauthClientType::Public;
    let generates_secret = !public && current.r#type == OauthClientType::Public;
    let changed = (input.service() && input.access_token_ttl != current.access_token_ttl_seconds)
        || current.r#type != input.client_type
        || generates_secret
        || scopes_changed
        || grants_changed
        || !same_set(&current.redirect_uris, &input.redirect_uris)
        || current.require_pkce != (input.require_pkce || public);
    let mut active: oauth_clients::ActiveModel = current.clone().into();
    let mut generated_secret = None;
    if public {
        active.previous_secret_hash = Set(None);
        active.previous_secret_expires_at = Set(None);
        active.secret_hash = Set(None);
    } else if generates_secret {
        let (secret, hash) = pero_utils::crypto::generate_client_secret();
        active.secret_hash = Set(Some(hash));
        active.previous_secret_hash = Set(None);
        active.previous_secret_expires_at = Set(None);
        generated_secret = Some(secret);
    }
    input.apply(&mut active);
    save_security_change(
        db,
        actor,
        P::ClientsManage,
        &current,
        active,
        changed.then_some("client_security_changed"),
    )
    .await?;
    Ok(generated_secret)
}

fn same_set(left: &[String], right: &[String]) -> bool {
    use std::collections::HashSet;

    left == right || left.iter().collect::<HashSet<_>>() == right.iter().collect::<HashSet<_>>()
}

pub async fn reset_secret(
    db: &DatabaseConnection,
    actor: &Actor,
    id: uuid::Uuid,
) -> Result<String, ManagementError> {
    let current = find(db, id).await?;
    if current.r#type == OauthClientType::Public {
        return Err(ManagementError::Invalid("invalid_client_type"));
    }
    let (secret, hash) = pero_utils::crypto::generate_client_secret();
    let mut active: oauth_clients::ActiveModel = current.clone().into();
    active.secret_hash = Set(Some(hash));
    active.previous_secret_hash = Set(None);
    active.previous_secret_expires_at = Set(None);
    active.updated_at = Set(time::OffsetDateTime::now_utc());
    save_security_change(
        db,
        actor,
        P::ClientsSecretRotate,
        &current,
        active,
        Some("client_secret_reset"),
    )
    .await?;
    Ok(secret)
}

pub async fn set_enabled(
    db: &DatabaseConnection,
    actor: &Actor,
    id: uuid::Uuid,
    enabled: bool,
) -> Result<(), ManagementError> {
    let current = find(db, id).await?;
    let mut active: oauth_clients::ActiveModel = current.clone().into();
    let status = CommonStatus::from(enabled);
    let changed = current.status != status;
    if changed {
        active.status = Set(status);
        active.updated_at = Set(time::OffsetDateTime::now_utc());
    }
    save_security_change(
        db,
        actor,
        P::ClientsManage,
        &current,
        active,
        changed.then_some("client_status_changed"),
    )
    .await?;
    Ok(())
}

/// Two credential slots allow a bounded deployment overlap without revoking user grants.
pub async fn rotate_secret(
    db: &DatabaseConnection,
    actor: &Actor,
    id: uuid::Uuid,
    grace_seconds: i64,
) -> Result<String, ManagementError> {
    if !(60..=604800).contains(&grace_seconds) {
        return Err(ManagementError::Invalid("invalid_request"));
    }
    let current = find(db, id).await?;
    if current.r#type != OauthClientType::Confidential {
        return Err(ManagementError::Invalid("invalid_client_type"));
    }
    if current
        .previous_secret_expires_at
        .is_some_and(|at| at > time::OffsetDateTime::now_utc())
    {
        return Err(ManagementError::Invalid("secret_rotation_pending"));
    }
    let (secret, hash) = pero_utils::crypto::generate_client_secret();
    let mut active: oauth_clients::ActiveModel = current.clone().into();
    active.previous_secret_hash = Set(current.secret_hash.clone());
    active.previous_secret_expires_at = Set(Some(
        time::OffsetDateTime::now_utc() + time::Duration::seconds(grace_seconds),
    ));
    active.secret_hash = Set(Some(hash));
    active.updated_at = Set(time::OffsetDateTime::now_utc());
    save_security_change(db, actor, P::ClientsSecretRotate, &current, active, None).await?;
    Ok(secret)
}
pub async fn retire_secret(
    db: &DatabaseConnection,
    actor: &Actor,
    id: uuid::Uuid,
) -> Result<(), ManagementError> {
    let current = find(db, id).await?;
    let mut active: oauth_clients::ActiveModel = current.clone().into();
    active.previous_secret_hash = Set(None);
    active.previous_secret_expires_at = Set(None);
    active.updated_at = Set(time::OffsetDateTime::now_utc());
    save_security_change(db, actor, P::ClientsSecretRotate, &current, active, None).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::same_set;

    #[test]
    fn policy_sets_ignore_order_and_duplicates_but_detect_changes() {
        let original = ["openid".to_owned(), "openid".to_owned()];
        let changed = ["openid".to_owned(), "email".to_owned()];
        assert!(!same_set(&original, &changed));
        assert!(!same_set(&changed, &original));
        assert!(same_set(&original, &["openid".to_owned()]));
        assert!(same_set(
            &changed,
            &["email".to_owned(), "openid".to_owned()]
        ));
    }
}
