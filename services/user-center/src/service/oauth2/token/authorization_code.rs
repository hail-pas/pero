use crate::{
    db::{entity::oauth_clients as oc, helper::signing_key::require_active_signing_key},
    service::{
        admission::access::GrantAccess,
        oauth2::{app_session, scope},
    },
};
use pero_api_axum::oauth::TokenSuccessBody;
use pero_error::protocol::oauth::OAuth2ErrorCode as Code;
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect, Set, TransactionTrait,
};

use super::grant::GrantKind;
use super::token_issuer::TokenIssuer;
use super::{TokenEndpointError as Error, TokenEndpointResult, TokenRequest, TokenService};

pub(super) struct UserGrant<'a> {
    pub tenant: Option<&'a crate::service::organizations::tenant_context::TenantContext>,
    pub scopes: &'a [String],
    pub code: Option<(&'a crate::db::entity::authorization_codes::Model, &'a str)>,
    pub admission: app_session::Admission,
}

enum CodeResult {
    Tokens(TokenSuccessBody),
    Diagnostic(bool),
}

impl TokenService<'_> {
    pub(super) async fn handle_authorization_code(
        &self,
        form: &TokenRequest,
        client: &oc::Model,
    ) -> TokenEndpointResult {
        match self.exchange_code(form, client, None).await? {
            CodeResult::Tokens(body) => Ok(body),
            CodeResult::Diagnostic(_) => Err(Error::error(Code::ServerError)),
        }
    }

    pub(crate) async fn diagnose(
        &self,
        form: &TokenRequest,
        source: &str,
        flow: &crate::cache::key::IntegrationTestValue,
    ) -> Result<bool, Error> {
        let client = self.authenticate_endpoint(form, source, 60).await?;
        match self.exchange_code(form, &client, Some(flow)).await? {
            CodeResult::Diagnostic(valid) => Ok(valid),
            CodeResult::Tokens(_) => Err(Error::error(Code::ServerError)),
        }
    }

    async fn exchange_code(
        &self,
        form: &TokenRequest,
        client: &oc::Model,
        diagnostic: Option<&crate::cache::key::IntegrationTestValue>,
    ) -> Result<CodeResult, Error> {
        use crate::db::entity::authorization_codes as ac;

        let code = form
            .code
            .as_deref()
            .ok_or_else(|| Error::error_desc(Code::InvalidRequest, "code is required"))?;
        let redirect_uri = form
            .redirect_uri
            .as_deref()
            .ok_or_else(|| Error::error_desc(Code::InvalidRequest, "redirect_uri is required"))?;
        let code_hash = pero_utils::crypto::sha256_hex(code);
        let (txn, locked) = self
            .lock_grant(
                client,
                form.client_secret.as_deref(),
                GrantKind::AuthorizationCode,
                &code_hash,
            )
            .await?;

        let auth_code = ac::Entity::find()
            .filter(ac::Column::CodeHash.eq(&code_hash))
            .filter(ac::Column::ClientId.eq(client.id))
            .filter(ac::Column::RedirectUri.eq(redirect_uri))
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(|error| {
                tracing::error!(%error, "Authorization code lookup failed");
                Error::error(Code::ServerError)
            })?
            .ok_or_else(|| Error::invalid_grant("Authorization code not found or expired"))?;

        locked.check_owner(
            auth_code.user_id,
            auth_code.app_id,
            auth_code.session_id,
            auth_code.tenant_id,
        )?;
        if auth_code.expires_at <= time::OffsetDateTime::now_utc() {
            return Err(Error::invalid_grant("Authorization code expired"));
        }

        let pkce_valid = match (
            auth_code.code_challenge.as_deref(),
            form.code_verifier.as_deref(),
        ) {
            (Some(challenge), Some(verifier)) => {
                pero_utils::oauth::pkce::verify_s256(verifier, challenge)
            }
            (None, None) => {
                !client.require_pkce && client.r#type != crate::db::enums::OauthClientType::Public
            }
            _ => false,
        };
        if !pkce_valid {
            return Err(Error::invalid_grant("PKCE verification failed"));
        }

        // A diagnostic code never authorizes a public exchange or replay revocation.
        match (auth_code.diagnostic_request_id, diagnostic) {
            (None, None) => {}
            (Some(id), Some(flow)) if flow.live_binding().is_some_and(|b| b.request_id == id) => {}
            _ => return Err(Error::error(Code::InvalidGrant)),
        }

        // Only a replay with the correct client, redirect URI and PKCE proof may revoke
        // the affected authorization session.
        if auth_code.consumed_at.is_some() {
            let sid = locked
                .client_session(&txn, auth_code.client_session_id)
                .await?;
            return locked
                .revoke_replay(
                    txn,
                    sid,
                    auth_code.tenant_version,
                    auth_code.tenant_member_version,
                )
                .await
                .map(CodeResult::Tokens);
        }

        let tenant = locked
            .tenant(
                &txn,
                auth_code.tenant_version,
                auth_code.tenant_member_version,
            )
            .await?;
        if !scope::allowed(&auth_code.scopes, &client.scopes)
            || !client.redirect_uris.contains(&auth_code.redirect_uri)
        {
            return Err(Error::invalid_grant("Authorization policy changed"));
        }
        let grant = UserGrant {
            tenant: tenant.as_ref(),
            scopes: &auth_code.scopes,
            code: Some((&auth_code, code)),
            admission: app_session::Admission {
                client_id: client.id,
                tenant_id: auth_code.tenant_id,
                admission_session_id: auth_code.admission_session_id,
                admission_revoked: auth_code.admission_revoked,
                takeover_allowed: auth_code.takeover_allowed,
            },
        };
        let result = if let Some(flow) = diagnostic {
            let unavailable = |_| Error::error(Code::ServerError);
            // Admission may reuse a real SID or evict another device. Verify online
            // in the same savepoint and discard issuance, including logout events.
            let probe = txn.begin().await.map_err(unavailable)?;
            let (tokens, _) = self
                .issue_user_tokens(&probe, client, grant, &locked.access, &locked.session)
                .await?;
            let valid = crate::service::applications::integration::verify(
                &probe, self.state, client, flow, &tokens, code,
            )
            .await
            .map_err(unavailable)?;
            probe.rollback().await.map_err(unavailable)?;
            // The grant is still locked. Never link the spent code to a business SID.
            ac::Entity::update_many()
                .set(ac::ActiveModel {
                    consumed_at: Set(Some(time::OffsetDateTime::now_utc())),
                    ..Default::default()
                })
                .filter(ac::Column::Id.eq(auth_code.id))
                .exec(&txn)
                .await
                .map_err(unavailable)?;
            CodeResult::Diagnostic(valid)
        } else {
            let (body, _) = self
                .issue_user_tokens(&txn, client, grant, &locked.access, &locked.session)
                .await?;
            CodeResult::Tokens(body)
        };
        txn.commit().await.map_err(|error| {
            tracing::error!(%error, "Auth code token transaction commit failed");
            Error::error(Code::ServerError)
        })?;
        Ok(result)
    }

    pub(super) async fn issue_user_tokens<C: ConnectionTrait>(
        &self,
        db: &C,
        client: &oc::Model,
        grant: UserGrant<'_>,
        access: &GrantAccess,
        active_session: &crate::db::entity::sso_sessions::Model,
    ) -> Result<(TokenSuccessBody, uuid::Uuid), Error> {
        let user = &access.user;
        let sso_session_id = active_session.id;
        let openid = scope::contains(grant.scopes, "openid");
        let ttl = if openid {
            client
                .access_token_ttl_seconds
                .max(client.id_token_ttl_seconds)
        } else {
            client.access_token_ttl_seconds
        };
        let signing = require_active_signing_key(db)
            .await
            .map_err(|_| Error::error(Code::TemporarilyUnavailable))?;
        let session_id = app_session::admit(
            db,
            access,
            &grant.admission,
            sso_session_id,
            self.state.config.sso.session_idle_ttl_seconds,
        )
        .await
        .map_err(|error| {
            tracing::error!(%error, "Application session admission failed");
            Error::error(Code::TemporarilyUnavailable)
        })?
        .ok_or(Error::invalid_grant(
            "Application session changed; authorize again",
        ))?;
        let scopes_str = grant.scopes.join(" ");
        let issuer = TokenIssuer::new(
            self.state,
            client,
            &signing,
            grant.tenant,
            active_session,
            session_id,
        )?;
        let signing_error = |error: jsonwebtoken::errors::Error| {
            tracing::error!(%error, "Token signing failed");
            Error::error(Code::TemporarilyUnavailable)
        };
        let access_token = issuer
            .issue_access_token(&scopes_str, access.token_version)
            .map_err(signing_error)?;
        let id_token = if openid {
            let claims = super::token_issuer::AuthorizationCodeClaims {
                nonce: grant.code.and_then(|(auth, _)| auth.nonce.as_deref()),
                access_token: &access_token,
                authorization_code: grant.code.map(|(_, raw)| raw),
            };
            Some(
                issuer
                    .issue_id_token(user, grant.scopes, claims)
                    .map_err(signing_error)?,
            )
        } else {
            None
        };

        let now = time::OffsetDateTime::now_utc();
        if let Some((auth_code, _)) = grant.code {
            let consumed = crate::db::helper::auth_code::consume_if_valid(
                db,
                auth_code.id,
                client.id,
                &auth_code.redirect_uri,
                now,
                session_id,
            )
            .await
            .map_err(|error| {
                tracing::error!(%error, "Authorization code consumption failed");
                Error::error(Code::ServerError)
            })?;
            if !consumed {
                return Err(Error::invalid_grant("Authorization code already used"));
            }
        }
        let refresh_token = if client
            .grant_types
            .iter()
            .any(|grant| grant == "refresh_token")
        {
            Some(issuer.issue_refresh_token(db, grant.scopes, now).await?)
        } else {
            None
        };

        if let Err(e) = signing.record_issuance(db, i64::from(ttl)).await {
            tracing::error!("Signing key issuance: {e}");
            return Err(Error::error(Code::TemporarilyUnavailable));
        }

        Ok((
            TokenSuccessBody {
                access_token,
                token_type: "Bearer".to_owned(),
                expires_in: issuer.ttl(client.access_token_ttl_seconds),
                refresh_token,
                id_token,
                scope: scopes_str,
            },
            session_id,
        ))
    }
}
