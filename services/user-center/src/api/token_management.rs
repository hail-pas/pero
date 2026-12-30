use crate::{
    db::entity::{apps, oauth_clients, user_app_access},
    service::{
        oauth2::{
            token,
            token_status::{self, ActiveAccess, RefreshUse},
        },
        organizations::tenant_context,
    },
    state::app::AppState,
};
use axum::{Form, extract::State};
use sea_orm::{DatabaseTransaction, EntityTrait, QuerySelect};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Input {
    token: String,
    #[serde(default)]
    client_id: String,
    client_secret: Option<String>,
}
impl Input {
    async fn authenticate(
        self,
        state: &AppState,
        headers: &axum::http::HeaderMap,
        source: pero_api_axum::extractor::ClientIp,
    ) -> super::ApiResult<(DatabaseTransaction, oauth_clients::Model, String)> {
        let (db, client) = super::client_auth::authenticate(
            state,
            headers,
            self.client_id,
            self.client_secret,
            &source.for_rate_limit(),
        )
        .await?;
        Ok((db, client, self.token))
    }
}

pub async fn introspect(
    State(state): State<AppState>,
    source: pero_api_axum::extractor::ClientIp,
    headers: axum::http::HeaderMap,
    Form(input): Form<Input>,
) -> super::ApiResult<axum::Json<serde_json::Value>> {
    let (txn, client, token) = input.authenticate(&state, &headers, source).await?;
    // Public clients cannot inspect tokens: possession of client_id is not authentication.
    if client.r#type != crate::db::enums::OauthClientType::Confidential {
        return Err(axum::http::StatusCode::UNAUTHORIZED.into());
    }
    let result = inspect(&txn, &state.config, &token, &client).await?;
    txn.commit().await?;
    Ok(axum::Json(result))
}

async fn inspect(
    db: &DatabaseTransaction,
    config: &crate::config::AppConfig,
    token: &str,
    client: &oauth_clients::Model,
) -> Result<serde_json::Value, sea_orm::DbErr> {
    if let Some(c) =
        token::client_credentials::inspect(db, &config.oidc.issuer, token, client).await?
    {
        return Ok(
            serde_json::json!({"active":true,"token_type":"Bearer","principal_type":"service",
        "client_id":c.client_id,"sub":c.sub,"aud":c.aud,"iss":c.iss,"scope":c.scope,"iat":c.iat,"exp":c.exp,"jti":c.jti}),
        );
    }
    if client.purpose == "service" {
        return Ok(serde_json::json!({"active":false}));
    }
    // A confidential backend may inspect its own tokens and those issued to
    // the same application's native/public clients. Only then record activity.
    if let Some(access) = token_status::active_access_in(db, config, token).await?
        && (access.client_id == client.id || access.app_id == client.app_id && access.public_client)
    {
        access.touch_device(db, &config.sso).await?;
        let ActiveAccess {
            claims,
            user,
            is_superadmin,
            mfa_verified_at,
            tenant,
            ..
        } = access;
        let scopes = claims
            .scope
            .split_whitespace()
            .map(String::from)
            .collect::<Vec<_>>();
        let mfa_verified = mfa_verified_at.is_some();
        let mut response = serde_json::json!({
            "active":true,"client_id":claims.aud,"sub":claims.sub,"scope":claims.scope,
            "exp":claims.exp,"iat":claims.iat,"iss":claims.iss,"aud":claims.aud,"sid":claims.sid,"token_type":"Bearer",
            "is_superadmin":is_superadmin,"mfa_verified":mfa_verified,
            "mfa_verified_at": mfa_verified_at.map(time::OffsetDateTime::unix_timestamp),
            "mfa_valid_for_seconds": mfa_verified.then_some(config.sso.mfa_max_age_seconds),
            "tenant_id":claims.tenant_id,"tenant_kind":claims.tenant_kind
        });
        if let Some(context) = tenant {
            response["membership_role"] = serde_json::json!(context.membership_role);
        }
        let profile =
            serde_json::to_value(crate::service::oauth2::scope::user_claims(&user, &scopes))
                .expect("user claims contain only JSON primitives");
        if let serde_json::Value::Object(fields) = profile {
            response
                .as_object_mut()
                .expect("response object")
                .extend(fields);
        }
        return Ok(response);
    }
    let Some(rt) = token_status::live_refresh(
        db,
        client,
        token,
        config.sso.session_idle_ttl_seconds,
        RefreshUse::Inspect,
    )
    .await?
    else {
        return Ok(serde_json::json!({"active":false}));
    };
    let mut response = serde_json::json!({
        "active": true, "client_id": client.identifier, "sub": rt.user_id,
        "scope": rt.scopes.join(" "), "exp": rt.expires_at.unix_timestamp(),
        "iat": rt.created_at.unix_timestamp(), "tenant_id": rt.tenant.as_ref().map(|ctx| ctx.tenant_id)
    });
    if let Some(context) = rt.tenant {
        response["tenant_kind"] = serde_json::json!(context.tenant_kind);
        response["membership_role"] = serde_json::json!(context.membership_role);
    }
    Ok(response)
}
pub async fn revoke(
    State(state): State<AppState>,
    source: pero_api_axum::extractor::ClientIp,
    headers: axum::http::HeaderMap,
    Form(input): Form<Input>,
) -> super::ApiResult<axum::http::StatusCode> {
    use axum::http::StatusCode;
    let (txn, client, token) = input.authenticate(&state, &headers, source).await?;
    if client.purpose == "service" {
        token::client_credentials::revoke(&txn, &state.config.oidc.issuer, &token, &client).await?;
        txn.commit().await?;
        return Ok(StatusCode::OK);
    }
    let target = if let Some(rt) = token_status::live_refresh(
        &txn,
        &client,
        &token,
        state.config.sso.session_idle_ttl_seconds,
        RefreshUse::Revoke,
    )
    .await?
    {
        Some((rt.user_id, rt.client_session_id, rt.tenant))
    } else {
        token_status::active_access_in(&txn, &state.config, &token)
            .await?
            .filter(|access| access.client_id == client.id)
            .map(|access| (access.user.id, access.client_session_id, access.tenant))
    };
    if let Some((user, sid, context)) = target {
        let tenant = context.as_ref().map(|ctx| ctx.tenant_id);
        // Client policy is already locked by authenticate. Follow issuance's app/access order.
        apps::Entity::find_by_id(client.app_id)
            .lock_shared()
            .one(&txn)
            .await?;
        user_app_access::Entity::find_by_id((user, client.app_id))
            .lock_exclusive()
            .one(&txn)
            .await?;
        if !tenant_context::lock_context(&txn, user, tenant).await?
            || !tenant_context::grant_context_is_current(
                &txn,
                user,
                client.app_id,
                tenant,
                context.as_ref().map(|ctx| ctx.tenant_version),
                context.as_ref().map(|ctx| ctx.tenant_member_version),
            )
            .await?
        {
            return Ok(StatusCode::OK);
        }
        crate::service::oauth2::app_session::revoke_client(
            &txn,
            sid,
            user,
            client.id,
            "token_revoked",
        )
        .await?;
        txn.commit().await?;
    }
    Ok(StatusCode::OK)
}
