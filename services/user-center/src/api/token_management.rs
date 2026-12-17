use crate::{
    db::entity::{apps, oauth_clients, refresh_tokens, sso_sessions, user_app_access},
    service::token_status::{self, ActiveAccess},
    state::app::AppState,
};
use axum::{
    Form,
    extract::State,
    response::{IntoResponse, Response},
};
use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Input {
    token: String,
    #[serde(default)]
    client_id: String,
    client_secret: Option<String>,
}
fn json(value: serde_json::Value) -> Response {
    (
        [
            (axum::http::header::CACHE_CONTROL, "no-store"),
            (axum::http::header::PRAGMA, "no-cache"),
        ],
        axum::Json(value),
    )
        .into_response()
}
async fn refresh(
    db: &DatabaseTransaction,
    token: &str,
    client: &oauth_clients::Model,
) -> Result<Option<refresh_tokens::Model>, sea_orm::DbErr> {
    refresh_tokens::Entity::find()
        .filter(refresh_tokens::Column::TokenHash.eq(pero_utils::crypto::sha256_hex(token)))
        .filter(refresh_tokens::Column::ClientId.eq(client.id))
        .one(db)
        .await
}
pub async fn introspect(
    State(state): State<AppState>,
    source: pero_api_axum::extractor::ClientIp,
    headers: axum::http::HeaderMap,
    Form(mut input): Form<Input>,
) -> Response {
    let (txn, client) = match super::client_auth::authenticate(
        &state,
        &headers,
        &mut input.client_id,
        &mut input.client_secret,
        &source.for_rate_limit(),
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    // Public clients cannot inspect tokens: possession of client_id is not authentication.
    if client.r#type != crate::db::enums::OauthClientType::Confidential {
        return axum::http::StatusCode::UNAUTHORIZED.into_response();
    }
    match inspect(&txn, &state.config, &input.token, &client).await {
        Ok(v) => match txn.commit().await {
            Ok(()) => json(v),
            Err(e) => crate::web::util::dependency_error(e),
        },
        Err(e) => crate::web::util::dependency_error(e),
    }
}
async fn inspect(
    db: &DatabaseTransaction,
    config: &crate::config::AppConfig,
    token: &str,
    client: &oauth_clients::Model,
) -> Result<serde_json::Value, sea_orm::DbErr> {
    if let Some(c) =
        crate::service::token::client_credentials::inspect(db, &config.oidc.issuer, token, client)
            .await?
    {
        return Ok(
            serde_json::json!({"active":true,"token_type":"Bearer","principal_type":"service",
        "client_id":c.client_id,"sub":c.sub,"aud":c.aud,"iss":c.iss,"scope":c.scope,"iat":c.iat,"exp":c.exp,"jti":c.jti}),
        );
    }
    if client.purpose == "service" {
        return Ok(serde_json::json!({"active":false}));
    }
    if let Some(ActiveAccess {
        claims,
        user,
        client: owner,
        device_session,
        sso_session_id,
        mfa_verified_at,
        tenant,
        ..
    }) = token_status::active_access_in(db, config, token).await?
        && (owner.id == client.id
            || owner.app_id == client.app_id
                && owner.r#type == crate::db::enums::OauthClientType::Public)
    {
        if device_session {
            crate::db::helper::session::touch_last_seen_after(
                db,
                sso_session_id,
                config.sso.session_touch_interval_seconds,
            )
            .await?;
        }
        // A confidential backend may validate its own app's native/public access tokens.
        // Public callers, other apps and sibling confidential clients remain isolated.
        let is_superadmin = crate::service::security::role(db, user.id)
            .await?
            .as_deref()
            == Some("super_admin");
        let scopes = claims
            .scope
            .split_whitespace()
            .map(String::from)
            .collect::<Vec<_>>();
        let mfa_verified = mfa_verified_at.is_some();
        let mut response = serde_json::json!({
            "active":true,"client_id":owner.identifier,"sub":claims.sub,"scope":claims.scope,
            "exp":claims.exp,"iat":claims.iat,"iss":claims.iss,"aud":claims.aud,"sid":claims.sid,"token_type":"Bearer",
            "is_superadmin":is_superadmin,"mfa_verified":mfa_verified,
            "mfa_verified_at": mfa_verified_at.map(time::OffsetDateTime::unix_timestamp),
            "mfa_valid_for_seconds": mfa_verified.then_some(config.sso.mfa_max_age_seconds),
            "tenant_id":claims.tenant_id,"tenant_kind":claims.tenant_kind
        });
        if let Some(context) = tenant {
            response["membership_role"] = serde_json::json!(context.membership_role);
        }
        let profile = serde_json::to_value(crate::service::scope::user_claims(&user, &scopes))
            .expect("user claims contain only JSON primitives");
        response
            .as_object_mut()
            .unwrap()
            .extend(profile.as_object().unwrap().clone());
        return Ok(response);
    }
    let Some(rt) = refresh(db, token, client).await? else {
        return Ok(serde_json::json!({"active":false}));
    };
    let now = time::OffsetDateTime::now_utc();
    if rt.revoked_at.is_some()
        || rt.expires_at <= now
        || !crate::service::scope::allowed(&rt.scopes, &client.scopes)
        || crate::service::access::active_app_access(db, rt.user_id, client.app_id)
            .await?
            .is_none()
    {
        return Ok(serde_json::json!({"active":false}));
    }
    let mut tenant_context = None;
    if let Some(id) = rt.tenant_id {
        let Some(ctx) =
            crate::service::tenant_context::active(db, rt.user_id, client.app_id, id).await?
        else {
            return Ok(serde_json::json!({"active":false}));
        };
        if Some(ctx.tenant_version) != rt.tenant_version
            || Some(ctx.tenant_member_version) != rt.tenant_member_version
        {
            return Ok(serde_json::json!({"active":false}));
        }
        tenant_context = Some(ctx);
    } else {
        let app = apps::Entity::find_by_id(client.app_id).one(db).await?;
        if !app.is_some_and(|a| a.system) {
            return Ok(serde_json::json!({"active":false}));
        }
    }
    let Some(sid) = rt.client_session_id else {
        return Ok(serde_json::json!({"active":false}));
    };
    if crate::service::app_session::sso_for_client(
        db,
        sid,
        rt.user_id,
        client.id,
        client.app_id,
        rt.tenant_id,
    )
    .await?
        != Some(rt.session_id)
    {
        return Ok(serde_json::json!({"active":false}));
    }
    let session = crate::db::helper::session::app_query(
        now,
        config.sso.session_idle_ttl_seconds,
        client.app_id,
    )
    .filter(sso_sessions::Column::Id.eq(rt.session_id))
    .filter(sso_sessions::Column::UserId.eq(rt.user_id))
    .one(db)
    .await?;
    let user = crate::db::entity::users::Entity::find_by_id(rt.user_id)
        .one(db)
        .await?;
    if session.is_none()
        || !user.is_some_and(|u| {
            u.deleted_at.is_none() && u.status == crate::db::enums::UserStatus::Active
        })
    {
        return Ok(serde_json::json!({"active":false}));
    }
    let mut response = serde_json::json!({"active":true,"client_id":client.identifier,"sub":rt.user_id,"scope":rt.scopes.join(" "),"exp":rt.expires_at.unix_timestamp(),"iat":rt.created_at.unix_timestamp(),"tenant_id":rt.tenant_id});
    if let Some(context) = tenant_context {
        response["tenant_kind"] = serde_json::json!(context.tenant_kind);
        response["membership_role"] = serde_json::json!(context.membership_role);
    }
    Ok(response)
}
pub async fn revoke(
    State(state): State<AppState>,
    source: pero_api_axum::extractor::ClientIp,
    headers: axum::http::HeaderMap,
    Form(mut input): Form<Input>,
) -> Response {
    let (txn, client) = match super::client_auth::authenticate(
        &state,
        &headers,
        &mut input.client_id,
        &mut input.client_secret,
        &source.for_rate_limit(),
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let result = async {
        if client.purpose == "service" {
            crate::service::token::client_credentials::revoke(
                &txn,
                &state.config.oidc.issuer,
                &input.token,
                &client,
            )
            .await?;
            return txn.commit().await;
        }
        let target = if let Some(rt) = refresh(&txn, &input.token, &client).await? {
            if rt.expires_at <= time::OffsetDateTime::now_utc()
                || rt.revoked_at.is_some() && rt.revoke_reason.as_deref() != Some("rotation")
                || crate::db::helper::session::app_query(
                    time::OffsetDateTime::now_utc(),
                    state.config.sso.session_idle_ttl_seconds,
                    client.app_id,
                )
                .filter(sso_sessions::Column::Id.eq(rt.session_id))
                .filter(sso_sessions::Column::UserId.eq(rt.user_id))
                .one(&txn)
                .await?
                .is_none()
            {
                None
            } else {
                rt.client_session_id.map(|sid| {
                    (
                        rt.user_id,
                        sid,
                        rt.tenant_id,
                        rt.tenant_version,
                        rt.tenant_member_version,
                    )
                })
            }
        } else {
            token_status::active_access_in(&txn, &state.config, &input.token)
                .await?
                .filter(|access| access.client.id == client.id)
                .map(|access| {
                    (
                        access.user.id,
                        access.client_session_id,
                        access.tenant.as_ref().map(|ctx| ctx.tenant_id),
                        access.claims.tenant_version,
                        access.claims.tenant_member_version,
                    )
                })
        };
        if let Some((user, sid, tenant, tenant_version, member_version)) = target {
            // Client policy is already locked by authenticate. Follow issuance's app/access order.
            apps::Entity::find_by_id(client.app_id)
                .lock_shared()
                .one(&txn)
                .await?;
            user_app_access::Entity::find_by_id((user, client.app_id))
                .lock_exclusive()
                .one(&txn)
                .await?;
            if !crate::service::tenant_context::lock_context(&txn, user, tenant).await?
                || !crate::service::tenant_context::grant_context_is_current(
                    &txn,
                    user,
                    client.app_id,
                    tenant,
                    tenant_version,
                    member_version,
                )
                .await?
            {
                return Ok(());
            }
            crate::service::app_session::revoke_client(&txn, sid, user, client.id, "token_revoked")
                .await?;
            txn.commit().await?;
        }
        Ok::<_, sea_orm::DbErr>(())
    }
    .await;
    match result {
        Ok(()) => (
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            axum::http::StatusCode::OK,
        )
            .into_response(),
        Err(e) => crate::web::util::dependency_error(e),
    }
}
