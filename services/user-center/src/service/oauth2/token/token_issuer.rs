use super::{OAuth2ErrorCode, TokenEndpointError};
use crate::db::entity::{oauth_clients as oc, refresh_tokens, sso_sessions};
use crate::service::organizations::tenant_context::TenantContext;
use crate::state::app::AppState;
use sea_orm::{ConnectionTrait, EntityTrait, Set};
use time::OffsetDateTime;

pub(super) struct TokenIssuer<'a> {
    state: &'a AppState,
    client: &'a oc::Model,
    signing: &'a crate::db::helper::signing_key::SigningKeyMaterial,
    session: &'a sso_sessions::Model,
    client_session_id: uuid::Uuid,
    issued: OffsetDateTime,
    deadline: Option<OffsetDateTime>,
    tenant: Option<&'a TenantContext>,
}

pub(super) struct AuthorizationCodeClaims<'a> {
    pub nonce: Option<&'a str>,
    pub access_token: &'a str,
    pub authorization_code: Option<&'a str>,
}

impl<'a> TokenIssuer<'a> {
    pub(super) fn new(
        state: &'a AppState,
        client: &'a oc::Model,
        signing: &'a crate::db::helper::signing_key::SigningKeyMaterial,
        tenant: Option<&'a TenantContext>,
        session: &'a sso_sessions::Model,
        client_session_id: uuid::Uuid,
    ) -> Result<Self, TokenEndpointError> {
        // The session lookup can predate waits on the grant, device or signing key.
        let now = OffsetDateTime::now_utc();
        crate::service::authentication::security::RecentAuthPolicy::from(&state.config.sso)
            .require_live(session, now)
            .map_err(|_| TokenEndpointError::invalid_grant("Session expired"))?;
        let deadline = tenant
            .and_then(|t| t.access_until)
            .into_iter()
            .chain((session.session_kind == "device").then_some(session.expires_at))
            .min();
        if deadline.is_some_and(|end| (end - now).whole_seconds() < 1) {
            return Err(TokenEndpointError::error(OAuth2ErrorCode::InvalidGrant));
        }
        Ok(Self {
            issued: now,
            deadline,
            session,
            client_session_id,
            tenant,
            state,
            client,
            signing,
        })
    }

    fn expires_at(&self, configured: i32) -> OffsetDateTime {
        let expiry = self.issued + time::Duration::seconds(i64::from(configured));
        self.deadline.map_or(expiry, |end| end.min(expiry))
    }

    /// Persist the original grant, even when the new access token is downscoped.
    pub(super) async fn issue_refresh_token(
        &self,
        db: &impl ConnectionTrait,
        granted_scopes: &[String],
        now: OffsetDateTime,
    ) -> Result<String, TokenEndpointError> {
        let raw = pero_utils::crypto::generate_token();
        let record = refresh_tokens::ActiveModel {
            id: Set(uuid::Uuid::now_v7()),
            token_hash: Set(pero_utils::crypto::sha256_hex(&raw)),
            user_id: Set(self.session.user_id),
            app_id: Set(self.client.app_id),
            tenant_id: Set(self.tenant.map(|c| c.tenant_id)),
            tenant_version: Set(self.tenant.map(|c| c.tenant_version)),
            tenant_member_version: Set(self.tenant.map(|c| c.tenant_member_version)),
            client_id: Set(self.client.id),
            session_id: Set(self.session.id),
            client_session_id: Set(Some(self.client_session_id)),
            scopes: Set(granted_scopes.to_vec()),
            created_at: Set(now),
            expires_at: Set(self.expires_at(self.client.refresh_token_ttl_seconds)),
            revoked_at: Set(None),
            revoke_reason: Set(None),
        };
        match refresh_tokens::Entity::insert(record)
            .exec_without_returning(db)
            .await
        {
            Ok(1) => Ok(raw),
            _ => {
                tracing::error!("Refresh token insert failed");
                Err(TokenEndpointError::error(OAuth2ErrorCode::ServerError))
            }
        }
    }

    pub(super) fn ttl(&self, configured: i32) -> i64 {
        self.expires_at(configured).unix_timestamp() - self.issued.unix_timestamp()
    }

    pub(super) fn issue_access_token(
        &self,
        scopes: &str,
        access_version: i64,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let tenant = self.tenant;
        let sid = self.client_session_id.to_string();
        let tenant_id = tenant.map(|c| c.tenant_id.to_string());
        pero_utils::oauth::jwt::sign_access_token_with_key(
            &pero_utils::oauth::jwt::AccessTokenParams {
                issuer: &self.state.config.oidc.issuer,
                user_id: &self.session.user_id.to_string(),
                client_identifier: &self.client.identifier,
                scopes,
                client_version: self.client.token_version,
                access_version,
                tenant_id: tenant_id.as_deref(),
                tenant_kind: tenant.map(|c| c.tenant_kind.clone()),
                tenant_version: tenant.map(|c| c.tenant_version),
                tenant_member_version: tenant.map(|c| c.tenant_member_version),
                issued_at: self.issued.unix_timestamp(),
                ttl_seconds: self.ttl(self.client.access_token_ttl_seconds),
                session_id: Some(&sid),
                kid: Some(&self.signing.kid),
            },
            self.state
                .signing_keys
                .get(&self.signing.private_key)?
                .as_ref(),
        )
    }

    pub(super) fn issue_id_token(
        &self,
        user: &crate::db::entity::users::Model,
        scopes: &[String],
        claims: AuthorizationCodeClaims<'_>,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let sid = self.client_session_id.to_string();
        let tenant_id = self.tenant.map(|c| c.tenant_id.to_string());
        let id_user = crate::service::oauth2::scope::user_claims(user, scopes);
        let access_hash = pero_utils::oauth::jwt::oidc_hash(claims.access_token);
        let code_hash = claims
            .authorization_code
            .map(pero_utils::oauth::jwt::oidc_hash);
        pero_utils::oauth::jwt::sign_id_token_with_key(
            &pero_utils::oauth::jwt::IdTokenParams {
                issuer: &self.state.config.oidc.issuer,
                user_id: &user.id.to_string(),
                client_identifier: &self.client.identifier,
                nonce: claims.nonce,
                tenant_id: tenant_id.as_deref(),
                auth_time: self
                    .session
                    .reauthenticated_at
                    .map(time::OffsetDateTime::unix_timestamp),
                at_hash: Some(&access_hash),
                c_hash: code_hash.as_deref(),
                user: &id_user,
                issued_at: self.issued.unix_timestamp(),
                ttl_seconds: self.ttl(self.client.id_token_ttl_seconds),
                session_id: Some(&sid),
                kid: Some(&self.signing.kid),
            },
            self.state
                .signing_keys
                .get(&self.signing.private_key)?
                .as_ref(),
        )
    }
}
