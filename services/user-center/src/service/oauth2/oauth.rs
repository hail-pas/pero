use crate::{
    cache::{PendingReqValue, pending_req},
    config::{OAuth2Config, SsoConfig},
    db::{
        entity::{apps, authorization_requests, oauth_clients, user_consents},
        enums::{CommonStatus, OauthClientType},
        helper::{auth_code, auth_request},
    },
    service::{
        admission::access, authentication::security, oauth2::scope, organizations::tenant_context,
    },
    state::session::SsoSession,
};
use pero_cache_redis::RedisCacheStore;
use pero_error::AppError;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction,
    EntityTrait, QueryFilter, QuerySelect, Set, TransactionTrait,
};
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

pub struct OAuthService<'a> {
    db: &'a DatabaseConnection,
    cache: &'a RedisCacheStore,
    config: &'a OAuth2Config,
    sso_config: &'a SsoConfig,
}

impl<'a> OAuthService<'a> {
    pub fn new(
        db: &'a DatabaseConnection,
        cache: &'a RedisCacheStore,
        config: &'a OAuth2Config,
        sso_config: &'a SsoConfig,
    ) -> Self {
        Self {
            db,
            cache,
            config,
            sso_config,
        }
    }

    /// 校验 OAuth2 客户端：identifier 查找 → 状态检查 → redirect_uri 白名单 → scope 白名单
    pub async fn validate_client(
        &self,
        client_identifier: &str,
        redirect_uri: &str,
        scopes: &[String],
    ) -> Result<oauth_clients::Model, OAuthError> {
        let client = oauth_clients::Entity::find()
            .filter(oauth_clients::Column::Identifier.eq(client_identifier))
            .one(self.db)
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;

        let client = client.ok_or(OAuthError::InvalidClient("Client not found"))?;

        validate_client_parameters(&client, redirect_uri, scopes)?;
        Ok(client)
    }

    pub(crate) async fn validate_pending_authorization(
        &self,
        request: &authorization_requests::Model,
    ) -> Result<(oauth_clients::Model, apps::Model), OAuthError> {
        let client = pending_client(self.db, request, false).await?;
        let app = self.validate_app(&client).await?;
        Ok((client, app))
    }

    /// Keep the callback and application policy stable until the request mutation commits.
    pub(crate) async fn lock_pending_authorization_policy(
        txn: &DatabaseTransaction,
        request: &authorization_requests::Model,
    ) -> Result<(), OAuthError> {
        pending_client(txn, request, true).await?;
        let app = apps::Entity::find_by_id(request.app_id)
            .lock_shared()
            .one(txn)
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;
        if !app.is_some_and(|app| app.status == CommonStatus::Active) {
            return Err(OAuthError::AccessDenied);
        }
        Ok(())
    }

    pub(crate) async fn begin_authorization_choice(
        &self,
        request: &authorization_requests::Model,
        session_id: Uuid,
        user_id: Uuid,
    ) -> Result<DatabaseTransaction, OAuthError> {
        let db_error = |error| OAuthError::Internal(crate::db::error::to_app_error(error));
        let txn = self.db.begin().await.map_err(db_error)?;
        Self::lock_pending_authorization_policy(&txn, request).await?;
        // Credential changes lock the user before modifying its sessions.
        let user = crate::db::entity::users::Entity::find_by_id(user_id)
            .lock_shared()
            .one(&txn)
            .await
            .map_err(db_error)?;
        if !user.is_some_and(|user| {
            user.status == crate::db::enums::UserStatus::Active && user.deleted_at.is_none()
        }) {
            return Err(OAuthError::AccessDenied);
        }

        let session = crate::db::helper::session::primary_query(
            OffsetDateTime::now_utc(),
            self.sso_config.session_idle_ttl_seconds,
        )
        .filter(crate::db::entity::sso_sessions::Column::Id.eq(session_id))
        .filter(crate::db::entity::sso_sessions::Column::UserId.eq(user_id))
        .lock_shared()
        .one(&txn)
        .await
        .map_err(db_error)?;
        session.map(|_| txn).ok_or(OAuthError::AccessDenied)
    }

    /// 校验客户端关联的 App 是否存在且 active
    pub async fn validate_app(
        &self,
        client: &oauth_clients::Model,
    ) -> Result<apps::Model, OAuthError> {
        let app = apps::Entity::find_by_id(client.app_id)
            .one(self.db)
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?
            .ok_or(OAuthError::InvalidClient("App not found"))?;

        if app.status != CommonStatus::Active {
            return Err(OAuthError::InvalidClient("App is disabled"));
        }

        Ok(app)
    }

    /// 创建 authorization_request 记录（DB.W），用于追踪整个授权流程状态
    pub async fn create_authorization_request(
        &self,
        params: auth_request::CreateParams,
    ) -> Result<authorization_requests::Model, OAuthError> {
        let expires_at = OffsetDateTime::now_utc()
            + time::Duration::seconds(self.config.authorization_request_ttl_seconds as i64);

        auth_request::create(self.db, params, expires_at, None)
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))
    }

    /// An interactive request may activate existing organization eligibility.
    pub async fn ensure_app_access(
        &self,
        session: &SsoSession,
        app_id: Uuid,
        tenant: Uuid,
    ) -> Result<bool, OAuthError> {
        access::ensure_oauth_app_access(
            self.db,
            session,
            app_id,
            tenant,
            self.sso_config.session_idle_ttl_seconds,
        )
        .await
        .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))
    }

    /// 检查用户是否已同意所有请求的 scope（user_consents 表）
    pub async fn check_consent(
        &self,
        user_id: Uuid,
        client_id: Uuid,
        requested_scopes: &[String],
    ) -> Result<bool, OAuthError> {
        let consent = user_consents::Entity::find_by_id((user_id, client_id))
            .one(self.db)
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;

        Ok(consent.is_some_and(|consent| scope::allowed(requested_scopes, &consent.scopes)))
    }

    /// 签发 authorization code，可选写入 consent，标记 auth_request 完成
    ///
    /// 事务内：SELECT FOR LOCK → INSERT auth_code → (可选) UPSERT consent → UPDATE completed_at → commit
    pub async fn issue_auth_code_with_consent(
        &self,
        auth_request_id: Uuid,
        session: &SsoSession,
        grant_consent: bool,
        confirm_takeover: bool,
    ) -> Result<String, OAuthError> {
        self.issue_confirmed_code(
            auth_request_id,
            session,
            grant_consent,
            confirm_takeover,
            None,
        )
        .await
    }

    pub(crate) async fn issue_confirmed_code(
        &self,
        auth_request_id: Uuid,
        session: &SsoSession,
        grant_consent: bool,
        confirm_takeover: bool,
        first: Option<access::FirstLogin>,
    ) -> Result<String, OAuthError> {
        let raw_code = pero_utils::crypto::generate_token();
        let code_hash = pero_utils::crypto::sha256_hex(&raw_code);
        let expires_at = OffsetDateTime::now_utc()
            + time::Duration::seconds(self.config.auth_code_ttl_seconds as i64);

        let txn = self
            .db
            .begin()
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;

        // Read the owner without locking the request. All grant paths acquire
        // client -> app -> access -> user policy locks before a grant/request lock.
        let request = authorization_requests::Entity::find_by_id(auth_request_id)
            .one(&txn)
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?
            .ok_or(OAuthError::AccessDenied)?;
        // Read Redis before acquiring any policy locks. Compare the snapshot
        // again below against the live, locked grant, not the consent page.
        let diagnostic = if request.diagnostic_session_id.is_some() {
            Some(
                crate::service::applications::integration::request_binding(
                    self.cache, session, &request,
                )
                .await
                .map_err(OAuthError::Internal)?
                .ok_or(OAuthError::AccessDenied)?,
            )
        } else {
            None
        };
        let open_access = grant_consent
            && request.tenant_id.is_some()
            && request.diagnostic_session_id.is_none()
            && !has_prompt(request.prompt.as_deref(), "none")
            && access::can_open_super_admin_access(&txn, session.user_id, request.app_id)
                .await
                .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;
        if open_access || first.is_some() {
            // Keep role and policy changes serialized ahead of client/app locks.
            crate::service::administration::admin::read_lock_policy(&txn)
                .await
                .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;
        }
        let client = pending_client(&txn, &request, true).await?;
        if let Some(proof) = first
            && (!grant_consent
                || open_access
                || request.diagnostic_session_id.is_some()
                || has_prompt(request.prompt.as_deref(), "none")
                || proof.request != request.id
                || proof.session != session.id
                || proof.client != client.id
                || proof.client_version != client.token_version
                || Some(proof.tenant) != request.tenant_id
                || !access::open_first(&txn, session.user_id, request.app_id, &proof)
                    .await
                    .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?)
        {
            return Err(OAuthError::AccessDenied);
        }
        let opened_access = open_access
            && access::open_super_admin_access(&txn, session.user_id, request.app_id)
                .await
                .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;
        let access = access::lock_grant_access(&txn, session.user_id, request.app_id)
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?
            .ok_or(OAuthError::AccessDenied)?;

        let live_session = access
            .lock_session(&txn, session.id, self.sso_config.session_idle_ttl_seconds)
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?
            .filter(|live_session| !opened_access || live_session.mfa_verified_at.is_some())
            .ok_or(OAuthError::AccessDenied)?;

        if !tenant_context::lock_context(&txn, session.user_id, request.tenant_id)
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?
        {
            return Err(OAuthError::AccessDenied);
        }
        super::app_session::lock_devices(&txn, session.user_id, request.app_id, Some(session.id))
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;

        if !grant_consent {
            let consent = user_consents::Entity::find_by_id((session.user_id, client.id))
                .one(&txn)
                .await
                .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;
            if !consent.is_some_and(|consent| scope::allowed(&request.scopes, &consent.scopes)) {
                return Err(OAuthError::AccessDenied);
            }
        }
        let auth_request = authorization_requests::Entity::find_by_id(auth_request_id)
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?
            .ok_or_else(|| {
                OAuthError::Internal(AppError::bad_request(
                    "invalid_authorization_request",
                    "Authorization request not found",
                ))
            })?;

        if auth_request
            .diagnostic_session_id
            .is_some_and(|id| id != session.id)
        {
            return Err(OAuthError::AccessDenied);
        }

        let now = OffsetDateTime::now_utc();
        security::RecentAuthPolicy::from(self.sso_config)
            .require_live(&live_session, now)
            .map_err(|_| OAuthError::AccessDenied)?;
        if auth_request.completed_at.is_some()
            || auth_request.expires_at <= now
            || auth_request.tenant_id != request.tenant_id
        {
            return Err(OAuthError::AccessDenied);
        }

        if !step_up_satisfied(&auth_request, &live_session, self.sso_config, now) {
            return Err(OAuthError::InteractionRequired);
        }

        if requires_reauthentication(
            auth_request.prompt.as_deref(),
            auth_request.max_age,
            live_session.reauthenticated_at,
            live_session.created_at,
            auth_request.created_at,
            now,
        ) {
            return Err(OAuthError::LoginRequired);
        }

        let tenant = match (access.app.system, auth_request.tenant_id) {
            (true, None) => None,
            (false, Some(tenant)) => Some(
                tenant_context::active(&txn, session.user_id, auth_request.app_id, tenant)
                    .await
                    .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?
                    .ok_or(OAuthError::AccessDenied)?,
            ),
            _ => return Err(OAuthError::AccessDenied),
        };
        if let Some(binding) = diagnostic
            && (binding.client_version != client.token_version
                || binding.access_version != access.token_version
                || binding.expires_at <= now.unix_timestamp()
                || binding.workspace
                    != crate::cache::key::DiagnosticWorkspace::from_context(tenant.as_ref()))
        {
            return Err(OAuthError::AccessDenied);
        }
        let takeover_allowed = grant_consent
            && confirm_takeover
            && !has_prompt(auth_request.prompt.as_deref(), "none");
        if !takeover_allowed
            && super::app_session::needs_confirmation(
                &txn,
                session.user_id,
                auth_request.app_id,
                session.id,
                self.sso_config.session_idle_ttl_seconds,
            )
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?
        {
            return Err(OAuthError::InteractionRequired);
        }
        let expires_at = tenant
            .as_ref()
            .and_then(|t| t.access_until)
            .map_or(expires_at, |end| end.min(expires_at));
        if expires_at <= OffsetDateTime::now_utc() {
            return Err(OAuthError::AccessDenied);
        }
        auth_code::create(
            &txn,
            auth_code::CreateParams {
                code_hash,
                request: Some(&auth_request),
                user_id: session.user_id,
                app_id: auth_request.app_id,
                tenant,
                client_id: auth_request.client_id,
                session_id: session.id,
                takeover_allowed,
                redirect_uri: auth_request.redirect_uri.clone(),
                scopes: auth_request.scopes.clone(),
                nonce: auth_request.nonce.clone(),
                code_challenge: auth_request.code_challenge.clone(),
                expires_at,
            },
        )
        .await
        .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;

        if grant_consent && auth_request.diagnostic_session_id.is_none() {
            // A new approval adds consent, not an implicit withdrawal. Merge under
            // the conflict row lock so concurrent approvals cannot lose scopes.
            // The client policy is locked above; never retain disallowed scopes.
            txn.execute_raw(crate::db::pg("INSERT INTO user_consents(user_id,client_id,scopes,granted_at) VALUES($1,$2,$3,$4)
                 ON CONFLICT(user_id,client_id) DO UPDATE SET
                 scopes=ARRAY(SELECT DISTINCT scope FROM unnest(user_consents.scopes || EXCLUDED.scopes) AS granted(scope)
                              WHERE scope=ANY($5::text[]) ORDER BY scope),
                 granted_at=EXCLUDED.granted_at",
                [
                    session.user_id.into(),
                    auth_request.client_id.into(),
                    auth_request.scopes.clone().into(),
                    now.into(),
                    client.scopes.clone().into(),
                ],
            ))
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;
        }
        if opened_access {
            access::record_grant(
                &txn,
                session.user_id,
                auth_request.app_id,
                session.user_id,
                access::GrantSource::SuperAdmin,
                None,
            )
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;
        }

        let mut active: authorization_requests::ActiveModel = auth_request.into();
        active.completed_at = Set(Some(now));
        active.authorized_user_id = Set(Some(session.user_id));
        active
            .update(&txn)
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;

        txn.commit()
            .await
            .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?;

        Ok(raw_code)
    }

    /// Reject only this request; existing consent is withdrawn by explicit revocation.
    pub async fn deny_authorization_request(
        &self,
        request: &authorization_requests::Model,
        session: &SsoSession,
    ) -> Result<(), OAuthError> {
        let txn = self
            .db
            .begin()
            .await
            .map_err(|error| OAuthError::Internal(crate::db::error::to_app_error(error)))?;
        Self::lock_pending_authorization_policy(&txn, request).await?;
        let finished = self
            .finish_authorization_request(&txn, request.id, session, true)
            .await
            .map_err(|error| OAuthError::Internal(crate::db::error::to_app_error(error)))?;
        if !finished {
            return Err(OAuthError::AccessDenied);
        }
        txn.commit()
            .await
            .map_err(|error| OAuthError::Internal(crate::db::error::to_app_error(error)))
    }

    /// Complete a cancellation or denial while the initiating session is still live.
    pub(crate) async fn finish_authorization_request<C: ConnectionTrait>(
        &self,
        db: &C,
        auth_request_id: Uuid,
        session: &SsoSession,
        record_user: bool,
    ) -> Result<bool, sea_orm::DbErr> {
        let idle_cutoff = OffsetDateTime::now_utc()
            - time::Duration::seconds(self.sso_config.session_idle_ttl_seconds as i64);
        // Denial writes a user foreign key. Lock the user before the session
        // and request, in the same order as issuance and credential changes.
        db.execute_raw(crate::db::pg(
            "WITH live_user AS MATERIALIZED (
                    SELECT id FROM users
                    WHERE id=$3 AND status='active' AND deleted_at IS NULL FOR SHARE
                ), live_session AS MATERIALIZED (
                    SELECT s.id FROM sso_sessions s JOIN live_user u ON s.user_id=u.id
                    WHERE s.id=$2 AND s.revoked_at IS NULL AND NOT s.recovery_pending
                      AND s.expires_at>clock_timestamp() AND s.last_seen_at>$4 FOR SHARE OF s
                )
                UPDATE authorization_requests SET completed_at=clock_timestamp(),
                    authorized_user_id=CASE WHEN $5 THEN $3 ELSE authorized_user_id END
                WHERE id=$1 AND completed_at IS NULL AND expires_at>clock_timestamp()
                  AND (diagnostic_session_id IS NULL OR diagnostic_session_id=$2)
                  AND EXISTS (SELECT 1 FROM live_session)",
            [
                auth_request_id.into(),
                session.id.into(),
                session.user_id.into(),
                idle_cutoff.into(),
                record_user.into(),
            ],
        ))
        .await
        .map(|result| result.rows_affected() == 1)
    }

    /// 将 authorization_request ID 存入 Redis（短命 pending），返回 nonce 作为 cookie 值
    pub(crate) async fn store_pending_request(
        &self,
        pending: PendingReqValue,
    ) -> Result<String, OAuthError> {
        let nonce = pero_utils::crypto::generate_nonce();
        let key = pending_req
            .key_with_ttl(
                Duration::from_secs(self.config.authorization_request_ttl_seconds),
                &nonce,
            )
            .map_err(|e| {
                OAuthError::Internal(
                    AppError::internal("cache_key_error", "cache key error").with_source(e),
                )
            })?;

        self.cache
            .set(key, &pending)
            .await
            .map_err(OAuthError::Internal)?;

        Ok(nonce)
    }

    pub(crate) async fn active_authorization_request(
        &self,
        request_id: Uuid,
    ) -> Result<Option<authorization_requests::Model>, sea_orm::DbErr> {
        let request = authorization_requests::Entity::find_by_id(request_id)
            .one(self.db)
            .await?;
        Ok(request.filter(|request| {
            request.completed_at.is_none() && request.expires_at > OffsetDateTime::now_utc()
        }))
    }

    /// Atomically consume the authorization continuation (Redis GETDEL).
    pub(crate) async fn consume_pending_request(
        &self,
        nonce: &str,
    ) -> Result<Option<PendingReqValue>, AppError> {
        self.cache.take(pending_req.key(nonce)?).await
    }

    pub(crate) async fn pending_request(
        &self,
        nonce: &str,
    ) -> Result<Option<PendingReqValue>, AppError> {
        let Ok(key) = pending_req.key(nonce) else {
            return Ok(None);
        };
        self.cache.get(key).await
    }
}

fn validate_client_parameters(
    client: &oauth_clients::Model,
    redirect_uri: &str,
    scopes: &[String],
) -> Result<(), OAuthError> {
    if client.status != CommonStatus::Active {
        return Err(OAuthError::InvalidClient("Client is disabled"));
    }
    if !client.redirect_uris.iter().any(|uri| uri == redirect_uri)
        || pero_utils::redirect::validate_oauth_redirect_uri(
            redirect_uri,
            client.r#type == OauthClientType::Public,
        )
        .is_err()
    {
        return Err(OAuthError::InvalidRedirectUri);
    }
    if let Some(scope) = scopes
        .iter()
        .find(|scope| !scope::contains(&client.scopes, scope))
    {
        return Err(OAuthError::InvalidScope(scope.clone()));
    }
    Ok(())
}

async fn pending_client<C: ConnectionTrait>(
    db: &C,
    request: &authorization_requests::Model,
    lock: bool,
) -> Result<oauth_clients::Model, OAuthError> {
    let query = oauth_clients::Entity::find_by_id(request.client_id);
    let query = if lock { query.lock_shared() } else { query };
    query
        .one(db)
        .await
        .map_err(|error| OAuthError::Internal(crate::db::error::to_app_error(error)))?
        .filter(|client| client_allows_authorization(client, request))
        .ok_or(OAuthError::AccessDenied)
}

fn client_allows_authorization(
    client: &oauth_clients::Model,
    request: &authorization_requests::Model,
) -> bool {
    client.app_id == request.app_id
        && client
            .grant_types
            .iter()
            .any(|grant| grant == "authorization_code")
        && (request.code_challenge.is_some()
            || (!client.require_pkce && client.r#type != OauthClientType::Public))
        && validate_client_parameters(client, &request.redirect_uri, &request.scopes).is_ok()
}

#[derive(Debug)]
pub enum OAuthError {
    InvalidClient(&'static str),
    InvalidRedirectUri,
    InvalidScope(String),
    AccessDenied,
    LoginRequired,
    InteractionRequired,
    Internal(AppError),
}

impl From<OAuthError> for AppError {
    fn from(value: OAuthError) -> Self {
        match value {
            OAuthError::InvalidClient(msg) => AppError::bad_request("invalid_client", msg),
            OAuthError::InvalidRedirectUri => {
                AppError::bad_request("invalid_redirect_uri", "Redirect URI not allowed")
            }
            OAuthError::InvalidScope(scope) => {
                AppError::bad_request("invalid_scope", format!("Scope '{}' not allowed", scope))
            }
            OAuthError::AccessDenied => {
                AppError::forbidden("access_denied", "Access denied to this application")
            }
            OAuthError::LoginRequired => {
                AppError::bad_request("login_required", "Primary authentication expired")
            }
            OAuthError::InteractionRequired => {
                AppError::bad_request("interaction_required", "Device confirmation required")
            }
            OAuthError::Internal(e) => e,
        }
    }
}

/// Pero's prompt=mfa requests a new factor proof for this authorization,
/// independent of max_age (primary authentication).
pub(crate) fn step_up_satisfied(
    request: &authorization_requests::Model,
    session: &crate::db::entity::sso_sessions::Model,
    config: &SsoConfig,
    now: OffsetDateTime,
) -> bool {
    !has_prompt(request.prompt.as_deref(), "mfa")
        || session.mfa_verified_at.is_some_and(|at| {
            at >= request.created_at
                && security::within_max_age(at, now, config.mfa_max_age_seconds)
        })
}

pub fn has_prompt(prompt: Option<&str>, expected: &str) -> bool {
    prompt.is_some_and(|p| p.split_whitespace().any(|value| value == expected))
}

pub(crate) fn requires_credential_time(request: &authorization_requests::Model) -> bool {
    has_prompt(request.prompt.as_deref(), "login") || request.max_age.is_some()
}

pub(crate) fn request_requires_login(
    request: &authorization_requests::Model,
    session: &SsoSession,
) -> bool {
    requires_reauthentication(
        request.prompt.as_deref(),
        request.max_age,
        session.reauthenticated_at,
        session.created_at,
        request.created_at,
        OffsetDateTime::now_utc(),
    )
}

pub fn requires_reauthentication(
    prompt: Option<&str>,
    max_age: Option<i64>,
    credential_at: Option<OffsetDateTime>,
    session_created_at: OffsetDateTime,
    requested_at: OffsetDateTime,
    now: OffsetDateTime,
) -> bool {
    if (has_prompt(prompt, "login") || max_age == Some(0))
        && (session_created_at < requested_at
            || credential_at.is_none_or(|at| at.unix_timestamp() < requested_at.unix_timestamp()))
    {
        return true;
    }
    max_age.is_some_and(|age| {
        age > 0
            && credential_at
                .is_none_or(|at| now.unix_timestamp().saturating_sub(at.unix_timestamp()) > age)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authentication_age_is_enforced_without_reauthenticating_a_fresh_zero_age_flow() {
        let request = OffsetDateTime::now_utc();
        let old = request - time::Duration::seconds(60);
        let fresh = request + time::Duration::seconds(1);
        assert!(requires_reauthentication(
            Some("login consent"),
            None,
            Some(old),
            old,
            request,
            request
        ));
        assert!(requires_reauthentication(
            None,
            Some(0),
            Some(old),
            old,
            request,
            request
        ));
        assert!(requires_reauthentication(
            Some("none"),
            Some(10),
            Some(old),
            old,
            request,
            request
        ));
        assert!(!requires_reauthentication(
            None,
            Some(60),
            Some(old),
            old,
            request,
            request
        ));
        assert!(!requires_reauthentication(
            Some("login"),
            Some(0),
            Some(fresh),
            fresh,
            request,
            fresh + time::Duration::seconds(10)
        ));
        assert!(!requires_reauthentication(
            None, None, None, old, request, request
        ));
        assert!(requires_reauthentication(
            None,
            Some(1),
            Some(fresh),
            fresh,
            request,
            fresh + time::Duration::seconds(2)
        ));
        assert!(requires_reauthentication(
            Some("none"),
            Some(60),
            None,
            fresh,
            request,
            fresh
        ));
        assert!(requires_reauthentication(
            Some("login"),
            None,
            None,
            fresh,
            request,
            fresh
        ));
    }
}
