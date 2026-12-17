use crate::db::entity::oauth_clients as oc;
use crate::service::tenant_context::TenantContext;
use crate::state::app::AppState;
use time::OffsetDateTime;

pub(super) struct TokenIssuer<'a> {
    state: &'a AppState,
    client: &'a oc::Model,
    signing: &'a crate::db::helper::signing_key::SigningKeyMaterial,
    issued: OffsetDateTime,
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
    ) -> Result<Self, super::TokenEndpointError> {
        let now = OffsetDateTime::now_utc();
        let end = tenant.and_then(|t| t.access_until);
        if end.is_some_and(|end| (end - now).whole_seconds() < 1) {
            return Err(super::TokenEndpointError::error(
                super::OAuth2ErrorCode::InvalidGrant,
            ));
        }
        Ok(Self {
            issued: now,
            tenant,
            state,
            client,
            signing,
        })
    }

    fn expires_at(&self, configured: i32) -> OffsetDateTime {
        let expiry = self.issued + time::Duration::seconds(i64::from(configured));
        self.tenant
            .and_then(|t| t.access_until)
            .map_or(expiry, |end| end.min(expiry))
    }

    pub(super) fn refresh_expires_at(&self) -> OffsetDateTime {
        self.expires_at(self.client.refresh_token_ttl_seconds)
    }

    pub(super) fn ttl(&self, configured: i32) -> i64 {
        self.expires_at(configured).unix_timestamp() - self.issued.unix_timestamp()
    }

    pub(super) fn issue_access_token(
        &self,
        user_id: uuid::Uuid,
        scopes: &str,
        session_id: Option<uuid::Uuid>,
        access_version: i64,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let tenant = self.tenant;
        let sid = session_id.map(|id| id.to_string());
        let tenant_id = tenant.map(|c| c.tenant_id.to_string());
        pero_utils::oauth::jwt::sign_access_token_with_key(
            &pero_utils::oauth::jwt::AccessTokenParams {
                issuer: &self.state.config.oidc.issuer,
                user_id: &user_id.to_string(),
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
                session_id: sid.as_deref(),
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
        session: &crate::db::entity::sso_sessions::Model,
        client_session_id: uuid::Uuid,
        claims: AuthorizationCodeClaims<'_>,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let sid = client_session_id.to_string();
        let tenant_id = self.tenant.map(|c| c.tenant_id.to_string());
        let id_user = crate::service::scope::user_claims(user, scopes);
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
                auth_time: session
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
