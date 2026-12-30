use crate::{
    db::{entity::oauth_clients as oc, helper::signing_key::require_active_signing_key},
    service::oauth2::scope,
};
use pero_api_axum::oauth::TokenSuccessBody;
use pero_error::protocol::oauth::OAuth2ErrorCode as Code;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QuerySelect, Set};

use super::grant::GrantKind;
use super::token_issuer::TokenIssuer;
use super::{TokenEndpointError as Error, TokenEndpointResult, TokenRequest, TokenService};

impl TokenService<'_> {
    pub(super) async fn handle_refresh_token(
        &self,
        form: &TokenRequest,
        client: &oc::Model,
    ) -> TokenEndpointResult {
        use crate::db::entity::refresh_tokens as rt;

        let rt_raw = form
            .refresh_token
            .as_deref()
            .ok_or_else(|| Error::error_desc(Code::InvalidRequest, "refresh_token is required"))?;
        let rt_hash = pero_utils::crypto::sha256_hex(rt_raw);
        let (txn, locked) = self
            .lock_grant(
                client,
                form.client_secret.as_deref(),
                GrantKind::RefreshToken,
                &rt_hash,
            )
            .await?;

        let existing = rt::Entity::find()
            .filter(rt::Column::TokenHash.eq(&rt_hash))
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(|error| {
                tracing::error!(%error, "Refresh token lookup failed");
                Error::error(Code::ServerError)
            })?
            .ok_or_else(|| Error::invalid_grant("Refresh token not found"))?;

        if existing.client_id != client.id {
            return Err(Error::invalid_grant("Client mismatch"));
        }
        locked.check_owner(
            existing.user_id,
            existing.app_id,
            existing.session_id,
            existing.tenant_id,
        )?;
        let now = time::OffsetDateTime::now_utc();
        if existing.expires_at <= now {
            return Err(Error::invalid_grant("Refresh token expired"));
        }
        let client_session_id = locked
            .client_session(&txn, existing.client_session_id)
            .await?;
        if existing.revoked_at.is_some() {
            // Explicit withdrawal is not evidence of a rotation replay.
            if existing.revoke_reason.as_deref() != Some("rotation") {
                return Err(Error::invalid_grant("Refresh token revoked"));
            }
            return locked
                .revoke_replay(
                    txn,
                    client_session_id,
                    existing.tenant_version,
                    existing.tenant_member_version,
                )
                .await;
        }
        if !scope::allowed(&existing.scopes, &client.scopes) {
            let mut rev: rt::ActiveModel = existing.into();
            rev.revoked_at = Set(Some(now));
            rev.revoke_reason = Set(Some("scope_revoked".to_owned()));
            if let Err(e) = rev.update(&txn).await {
                tracing::error!("RT revoke after scope change: {e}");
                return Err(Error::error(Code::ServerError));
            }
            if let Err(e) = txn.commit().await {
                tracing::error!("RT scope revoke transaction commit: {e}");
                return Err(Error::error(Code::ServerError));
            }
            return Err(Error::invalid_grant(
                "Refresh token scope is no longer allowed",
            ));
        }

        let active_session = &locked.session;
        let tenant = locked
            .tenant(
                &txn,
                existing.tenant_version,
                existing.tenant_member_version,
            )
            .await?;
        let requested = scope::refresh_scopes(form.scope.as_deref(), &existing.scopes)
            .ok_or_else(|| Error::error(Code::InvalidScope))?;
        let scopes_str = requested.join(" ");
        let signing = require_active_signing_key(&txn)
            .await
            .map_err(|_| Error::error(Code::ServerError))?;

        let issuer = TokenIssuer::new(
            self.state,
            client,
            &signing,
            tenant.as_ref(),
            active_session,
            client_session_id,
        )?;
        if active_session.session_kind == "device" {
            crate::db::helper::session::touch_if_due(
                &txn,
                active_session.id,
                active_session.last_seen_at,
                &self.state.config.sso,
            )
            .await?;
        }
        let access_token = match issuer.issue_access_token(&scopes_str, locked.access.token_version)
        {
            Ok(t) => t,
            Err(e) => {
                tracing::error!("AT sign: {e}");
                return Err(Error::error(Code::ServerError));
            }
        };

        // Recheck expiry after policy and signing-key lookups, using the rotation time.
        let now = time::OffsetDateTime::now_utc();
        if existing.expires_at <= now {
            return Err(Error::invalid_grant("Refresh token expired"));
        }
        let rt_raw_new = issuer
            .issue_refresh_token(&txn, &existing.scopes, now)
            .await?;

        let mut rev: rt::ActiveModel = existing.into();
        rev.revoked_at = Set(Some(now));
        rev.revoke_reason = Set(Some("rotation".to_owned()));
        if let Err(e) = rev.update(&txn).await {
            tracing::error!("RT revoke: {e}");
            return Err(Error::error(Code::ServerError));
        }

        if let Err(e) = signing
            .record_issuance(&txn, i64::from(client.access_token_ttl_seconds))
            .await
        {
            tracing::error!("Signing key issuance: {e}");
            return Err(Error::error(Code::TemporarilyUnavailable));
        }

        if let Err(e) = txn.commit().await {
            tracing::error!("RT rotation transaction commit: {e}");
            return Err(Error::error(Code::ServerError));
        }

        Ok(TokenSuccessBody {
            access_token,
            token_type: "Bearer".to_owned(),
            expires_in: issuer.ttl(client.access_token_ttl_seconds),
            refresh_token: Some(rt_raw_new),
            id_token: None,
            scope: scopes_str,
        })
    }
}
