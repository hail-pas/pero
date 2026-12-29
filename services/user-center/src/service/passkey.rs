//! Discoverable WebAuthn credentials. Only the server keeps ceremony state.
use super::{ManagementError as Error, account_security, security, session::SessionService};
use crate::{
    config::SsoConfig,
    db::entity::{sso_sessions, users},
    state::{app::AppState, session::SsoSession},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ipnetwork::IpNetwork;
use sea_orm::{
    ConnectionTrait, DatabaseTransaction, DbBackend, FromQueryResult, Statement, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use webauthn_rs::prelude::*;

pub fn relying_party(config: &SsoConfig) -> Option<Webauthn> {
    let url = Url::parse(&config.base_url).ok()?;
    let host = url.domain()?;
    if host != "localhost" && url.scheme() != "https" {
        return None;
    }
    WebauthnBuilder::new(host, &url)
        .ok()?
        .rp_name("Pero")
        .build()
        .ok()
}

#[derive(Serialize, FromQueryResult)]
pub struct Summary {
    id: Uuid,
    name: String,
    #[serde(with = "time::serde::rfc3339")]
    created_at: time::OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    last_used_at: Option<time::OffsetDateTime>,
}

pub async fn list(state: &AppState, user: Uuid) -> Result<Vec<Summary>, sea_orm::DbErr> {
    Summary::find_by_statement(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT id,name,created_at,last_used_at FROM user_passkeys WHERE user_id=$1 ORDER BY created_at DESC",
        [user.into()])).all(&state.db).await
}

#[derive(Serialize, Deserialize)]
pub struct Registration {
    session: Uuid,
    name: String,
    challenge: PasskeyRegistration,
}

fn name(value: &str) -> Result<&str, Error> {
    let name = value.trim();
    if !(1..=64).contains(&name.chars().count()) || name.chars().any(char::is_control) {
        return Err(Error::Invalid("name_required"));
    }
    Ok(name)
}

#[derive(FromQueryResult)]
struct LoginMethods {
    backup: bool,
    keys: i64,
}

// The caller holds the account lock through the credential change.
async fn login_methods(txn: &DatabaseTransaction, user: Uuid) -> Result<LoginMethods, Error> {
    LoginMethods::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT EXISTS (
             SELECT 1 FROM identities i JOIN identity_providers p ON p.id=i.provider_id
             WHERE i.user_id=$1 AND i.unbound_at IS NULL AND (
                 (i.kind='password' AND i.password_hash<>'') OR
                 (i.kind='oauth' AND p.kind='oidc' AND p.enabled)
             )
         ) AS backup, (SELECT count(*) FROM user_passkeys WHERE user_id=$1) AS keys",
        [user.into()],
    ))
    .one(txn)
    .await?
    .ok_or(Error::Invalid("unauthorized"))
}

async fn enrollment_user(
    txn: &DatabaseTransaction,
    session: &SsoSession,
    config: &SsoConfig,
) -> Result<users::Model, Error> {
    let user = account_security::lock_recent_account_session(txn, session, config).await?;
    let methods = login_methods(txn, user.id).await?;
    if !methods.backup {
        return Err(Error::Invalid("passkey_backup_required"));
    }
    if methods.keys >= 10 {
        return Err(Error::Invalid("passkey_limit"));
    }
    Ok(user)
}

pub async fn start_registration(
    state: &AppState,
    session: &SsoSession,
    label: &str,
) -> Result<(Value, Registration), Error> {
    let rp = state
        .webauthn
        .as_ref()
        .ok_or(Error::Invalid("passkey_disabled"))?;
    let label = name(label)?;
    let key = crate::cache::passkey_attempt.key(&session.user_id.to_string())?;
    pero_cache_redis::enforce_rate_limit(&state.cache, &key, 10)
        .await
        .map_err(|e| match e {
            pero_cache_redis::RateLimitError::Denied { .. } => Error::Invalid("rate_limited"),
            pero_cache_redis::RateLimitError::Redis(e) => Error::Credential(e),
        })?;
    let txn = state.db.begin().await?;
    let user = enrollment_user(&txn, session, &state.config.sso).await?;
    // enrollment_user holds the user lock. Reuse the stable handle without a no-op update.
    let sql = "WITH created AS (
        INSERT INTO passkey_users(user_id) VALUES($1) ON CONFLICT(user_id) DO NOTHING RETURNING handle
    ) SELECT handle FROM created UNION ALL SELECT handle FROM passkey_users WHERE user_id=$1";
    let handle = txn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            [user.id.into()],
        ))
        .await?
        .ok_or(Error::Invalid("unauthorized"))?
        .try_get("", "handle")?;
    let exclude = txn
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT credential_id FROM user_passkeys WHERE user_id=$1",
            [user.id.into()],
        ))
        .await?
        .iter()
        .map(|row| row.try_get::<Vec<u8>>("", "credential_id"))
        .collect::<Result<Vec<_>, _>>()?;
    txn.commit().await?;
    let (options, challenge) = rp
        .start_passkey_registration(
            handle,
            &user.username,
            user.nickname.as_deref().unwrap_or(&user.username),
            Some(exclude),
        )
        .map_err(|_| Error::Invalid("passkey_failed"))?;
    // webauthn-rs defaults to optional discoverability. Login has no username step.
    let mut options = json!(options.public_key);
    options["authenticatorSelection"]["residentKey"] = json!("required");
    options["authenticatorSelection"]["requireResidentKey"] = json!(true);
    Ok((
        options,
        Registration {
            session: session.id,
            name: label.to_owned(),
            challenge,
        },
    ))
}

fn check_credential(id: &str, raw: &[u8], kind: &str, client_data: &[u8]) -> Result<(), Error> {
    if kind != "public-key"
        || !(1..=1023).contains(&raw.len())
        || URL_SAFE_NO_PAD.encode(raw) != id
        || serde_json::from_slice::<Value>(client_data)
            .map_err(|_| Error::Invalid("invalid_credentials"))?["crossOrigin"]
            == true
    {
        return Err(Error::Invalid("invalid_credentials"));
    }
    Ok(())
}

async fn audit(
    txn: &DatabaseTransaction,
    user: &users::Model,
    action: &str,
    key: Uuid,
) -> Result<(), Error> {
    security::execute(
        txn,
        "INSERT INTO audit_events(actor_id,actor_username,action,target,outcome)
         VALUES($1,$2,$3,$4,'success')",
        vec![
            user.id.into(),
            user.username.clone().into(),
            action.into(),
            key.to_string().into(),
        ],
    )
    .await?;
    Ok(())
}

pub async fn finish_registration(
    state: &AppState,
    session: &SsoSession,
    registration: Registration,
    credential: &str,
) -> Result<(), Error> {
    let rp = state
        .webauthn
        .as_ref()
        .ok_or(Error::Invalid("passkey_disabled"))?;
    if registration.session != session.id {
        return Err(Error::Invalid("unauthorized"));
    }
    let response: RegisterPublicKeyCredential =
        serde_json::from_str(credential).map_err(|_| Error::Invalid("passkey_failed"))?;
    check_credential(
        &response.id,
        &response.raw_id,
        &response.type_,
        &response.response.client_data_json,
    )?;
    let key = rp
        .finish_passkey_registration(&response, &registration.challenge)
        .map_err(|_| Error::Invalid("passkey_failed"))?;
    if key.cred_id().as_slice() != response.raw_id
        || response
            .extensions
            .cred_props
            .is_some_and(|props| props.rk == Some(false))
    {
        return Err(Error::Invalid("passkey_failed"));
    }
    let txn = state.db.begin().await?;
    let user = enrollment_user(&txn, session, &state.config.sso).await?;
    let id = txn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO user_passkeys(user_id,credential_id,credential,name) VALUES($1,$2,$3,$4)
             ON CONFLICT (credential_id) DO NOTHING RETURNING id",
            [
                user.id.into(),
                response.raw_id.into(),
                json!(key).into(),
                registration.name.into(),
            ],
        ))
        .await?
        .ok_or(Error::Invalid("passkey_failed"))?
        .try_get("", "id")?;
    audit(&txn, &user, "passkey_added", id).await?;
    security::notify(&txn, &user, "passkey_added").await?;
    txn.commit().await?;
    Ok(())
}

pub(super) async fn reset(txn: &DatabaseTransaction, user: Uuid) -> Result<(), sea_orm::DbErr> {
    security::execute(
        txn,
        "DELETE FROM passkey_users WHERE user_id=$1",
        vec![user.into()],
    )
    .await
}

pub async fn manage(
    state: &AppState,
    session: &SsoSession,
    id: Uuid,
    rename: Option<&str>,
) -> Result<(), Error> {
    let txn = state.db.begin().await?;
    let user =
        account_security::lock_recent_account_session(&txn, session, &state.config.sso).await?;
    let mut args = vec![user.id.into(), id.into()];
    let (sql, action) = if let Some(label) = rename {
        args.push(name(label)?.into());
        (
            "UPDATE user_passkeys SET name=$3 WHERE user_id=$1 AND id=$2",
            "passkey_renamed",
        )
    } else {
        (
            "DELETE FROM user_passkeys WHERE user_id=$1 AND id=$2",
            "passkey_removed",
        )
    };
    if txn
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            args,
        ))
        .await?
        .rows_affected()
        == 0
    {
        return Err(Error::Invalid("not_found"));
    }
    if rename.is_none() {
        let remaining = login_methods(&txn, user.id).await?;
        if remaining.keys == 0 && !remaining.backup {
            return Err(Error::Invalid("passkey_backup_required"));
        }
        SessionService::revoke_all_login_state_for_user_in_db(&txn, user.id, action).await?;
        security::notify(&txn, &user, action).await?;
    }
    audit(&txn, &user, action, id).await?;
    txn.commit().await?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
pub struct Reauthentication {
    user: Uuid,
    session: Uuid,
    allowed: Vec<Uuid>,
    challenge: DiscoverableAuthentication,
    pub(crate) redirect: String,
    pub(crate) mfa_deadline: Option<time::OffsetDateTime>,
    pub(super) deadline: time::OffsetDateTime,
}

pub(crate) fn can_reauthenticate(state: &AppState, session: &sso_sessions::Model) -> bool {
    state.webauthn.is_some()
        && !session.recovery_pending
        && (!session.mfa_required || session.mfa_verified_at.is_some())
        && !security::RecentAuthPolicy::from(&state.config.sso)
            .recent_primary(session, time::OffsetDateTime::now_utc())
}

pub(crate) async fn has_key(state: &AppState, user: Uuid) -> Result<bool, sea_orm::DbErr> {
    Ok(state
        .db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT 1 FROM user_passkeys WHERE user_id=$1 LIMIT 1",
            [user.into()],
        ))
        .await?
        .is_some())
}

pub(crate) async fn start_reauthentication(
    state: &AppState,
    session: &sso_sessions::Model,
    redirect: String,
    mfa_deadline: Option<time::OffsetDateTime>,
) -> Result<(Value, Reauthentication), Error> {
    let rp = state
        .webauthn
        .as_ref()
        .ok_or(Error::Invalid("passkey_disabled"))?;
    if !can_reauthenticate(state, session) {
        return Err(Error::Invalid("unauthorized"));
    }
    let key = crate::cache::passkey_reauth_attempt.key(&session.user_id.to_string())?;
    pero_cache_redis::enforce_rate_limit(&state.cache, &key, 10)
        .await
        .map_err(|e| match e {
            pero_cache_redis::RateLimitError::Denied { .. } => Error::Invalid("rate_limited"),
            pero_cache_redis::RateLimitError::Redis(e) => Error::Credential(e),
        })?;
    let now = time::OffsetDateTime::now_utc();
    let policy = security::RecentAuthPolicy::from(&state.config.sso);
    if !policy.recent_mfa(session, now)
        && (session.mfa_required || security::mfa_enabled(&state.db, session.user_id).await?)
        && mfa_deadline.is_none_or(|d| d <= now)
    {
        return Err(Error::Invalid("mfa_challenge_expired"));
    }
    let rows = state
        .db
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT id,credential_id FROM user_passkeys WHERE user_id=$1 LIMIT 10",
            [session.user_id.into()],
        ))
        .await?;
    if rows.is_empty() {
        return Err(Error::Invalid("passkey_failed"));
    }
    // Use the same single-credential verifier as login. Store only record IDs so
    // completion checks the latest key and signature counter, not a cached copy.
    let (options, challenge) = rp
        .start_discoverable_authentication()
        .map_err(|_| Error::Invalid("passkey_failed"))?;
    let mut options = json!(options.public_key);
    let mut allowed = Vec::with_capacity(rows.len());
    let mut descriptors = Vec::with_capacity(rows.len());
    for row in rows {
        allowed.push(row.try_get("", "id")?);
        let raw: Vec<u8> = row.try_get("", "credential_id")?;
        descriptors.push(json!({"type":"public-key","id":URL_SAFE_NO_PAD.encode(raw)}));
    }
    options["allowCredentials"] = Value::Array(descriptors);
    Ok((
        options,
        Reauthentication {
            user: session.user_id,
            session: session.id,
            allowed,
            challenge,
            redirect,
            mfa_deadline,
            deadline: now + time::Duration::seconds(120),
        },
    ))
}

fn assertion(credential: &str) -> Result<PublicKeyCredential, Error> {
    let response: PublicKeyCredential =
        serde_json::from_str(credential).map_err(|_| Error::Invalid("invalid_credentials"))?;
    check_credential(
        &response.id,
        &response.raw_id,
        &response.type_,
        &response.response.client_data_json,
    )?;
    Ok(response)
}

pub(super) async fn verify_reauthentication(
    state: &AppState,
    txn: &DatabaseTransaction,
    current: &sso_sessions::Model,
    proof: Reauthentication,
    credential: &str,
) -> Result<(), Error> {
    if current.id != proof.session
        || current.user_id != proof.user
        || !can_reauthenticate(state, current)
    {
        return Err(Error::Invalid("unauthorized"));
    }
    if proof.deadline <= time::OffsetDateTime::now_utc() {
        return Err(Error::Invalid("passkey_expired"));
    }
    let rp = state
        .webauthn
        .as_ref()
        .ok_or(Error::Invalid("passkey_disabled"))?;
    verify_assertion(
        txn,
        rp,
        proof.user,
        assertion(credential)?,
        proof.challenge,
        Some(&proof.allowed),
    )
    .await?;
    // The credential lock can outlive the Redis reservation.
    if proof.deadline <= time::OffsetDateTime::now_utc() {
        return Err(Error::Invalid("passkey_expired"));
    }
    Ok(())
}

pub async fn login(
    state: &AppState,
    challenge: DiscoverableAuthentication,
    credential: &str,
    expected_user: Option<Uuid>,
    ip: Option<IpNetwork>,
    agent: Option<String>,
) -> Result<String, Error> {
    let rp = state
        .webauthn
        .as_ref()
        .ok_or(Error::Invalid("passkey_disabled"))?;
    let invalid = || Error::Invalid("invalid_credentials");
    let response = assertion(credential)?;
    let (handle, _) = rp
        .identify_discoverable_authentication(&response)
        .map_err(|_| invalid())?;
    let txn = state.db.begin().await?;
    // All credential mutations take the same account lock before changing a key.
    let sql = "SELECT u.id FROM passkey_users p JOIN users u ON u.id=p.user_id WHERE p.handle=$1 AND u.status='active' AND u.deleted_at IS NULL FOR NO KEY UPDATE OF u";
    let user = txn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            [handle.into()],
        ))
        .await?
        .ok_or_else(invalid)?
        .try_get::<Uuid>("", "id")?;
    if expected_user.is_some_and(|expected| user != expected) {
        return Err(invalid());
    }
    verify_assertion(&txn, rp, user, response, challenge, None).await?;
    let (token, _) = state
        .session_service()
        .create_passkey(&txn, user, ip, agent)
        .await?;
    txn.commit().await?;
    Ok(token)
}

async fn verify_assertion(
    txn: &DatabaseTransaction,
    rp: &Webauthn,
    user: Uuid,
    response: PublicKeyCredential,
    challenge: DiscoverableAuthentication,
    allowed: Option<&[Uuid]>,
) -> Result<(), Error> {
    let invalid = || Error::Invalid("invalid_credentials");
    let sql =
        "SELECT k.id,k.credential,p.handle FROM user_passkeys k JOIN passkey_users p USING(user_id)
        WHERE k.user_id=$1 AND k.credential_id=$2 FOR UPDATE OF k";
    let row = txn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            [user.into(), response.raw_id.clone().into()],
        ))
        .await?
        .ok_or_else(invalid)?;
    let id: Uuid = row.try_get("", "id")?;
    let handle: Uuid = row.try_get("", "handle")?;
    if allowed.is_some_and(|ids| !ids.contains(&id))
        || response
            .get_user_unique_id()
            .is_some_and(|h| h != handle.as_bytes())
    {
        return Err(invalid());
    }
    let mut key: Passkey =
        serde_json::from_value(row.try_get("", "credential")?).map_err(|_| invalid())?;
    let result = rp
        .finish_discoverable_authentication_v2(&response, challenge, &key)
        .map_err(|_| invalid())?;
    if !result.user_verified() || key.update_credential(&result).is_none() {
        return Err(invalid());
    }
    security::execute(
        txn,
        "UPDATE user_passkeys SET last_used_at=now(),credential=$2 WHERE id=$1",
        vec![id.into(), json!(key).into()],
    )
    .await?;
    Ok(())
}
