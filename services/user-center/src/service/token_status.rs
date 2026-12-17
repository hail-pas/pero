//! One online access-token decision shared by UserInfo and introspection.
use crate::{
    db::{
        entity::{oauth_clients, sso_sessions, users},
        enums::{CommonStatus, UserStatus},
    },
    state::app::AppState,
};
use pero_utils::oauth::jwt::{self, AccessTokenClaims};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};

pub struct ActiveAccess {
    pub claims: AccessTokenClaims,
    pub user: users::Model,
    pub client: oauth_clients::Model,
    pub mfa_verified_at: Option<time::OffsetDateTime>,
    pub device_session: bool,
    pub sso_session_id: uuid::Uuid,
    pub client_session_id: uuid::Uuid,
    pub tenant: Option<super::tenant_context::TenantContext>,
}

pub async fn active_access(
    state: &AppState,
    token: &str,
) -> Result<Option<ActiveAccess>, sea_orm::DbErr> {
    let result = active_access_in(&state.db, &state.config, token).await?;
    if let Some(access) = result.as_ref().filter(|a| a.device_session) {
        crate::db::helper::session::touch_last_seen_after(
            &state.db,
            access.sso_session_id,
            state.config.sso.session_touch_interval_seconds,
        )
        .await?;
    }
    Ok(result)
}

pub(crate) async fn active_access_in<C: ConnectionTrait>(
    db: &C,
    config: &crate::config::AppConfig,
    token: &str,
) -> Result<Option<ActiveAccess>, sea_orm::DbErr> {
    let Ok(kid) = jwt::decode_jwt_kid(token) else {
        return Ok(None);
    };
    let Some(key) = crate::db::helper::signing_key::find_verification_key_by_kid(db, &kid).await?
    else {
        return Ok(None);
    };
    let Ok(unverified) = jwt::decode_access_token_claims_unverified(token) else {
        return Ok(None);
    };
    let Some(client) = oauth_clients::Entity::find()
        .filter(oauth_clients::Column::Identifier.eq(&unverified.aud))
        .filter(oauth_clients::Column::Status.eq(CommonStatus::Active))
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    let Ok(claims) = jwt::verify_access_token(
        token,
        &config.oidc.issuer,
        &client.identifier,
        &key.public_key_pem,
    ) else {
        return Ok(None);
    };
    let Ok(id) = uuid::Uuid::parse_str(&claims.sub) else {
        return Ok(None);
    };
    let Some(user) = users::Entity::find_by_id(id).one(db).await? else {
        return Ok(None);
    };
    if user.deleted_at.is_some()
        || user.status != UserStatus::Active
        || claims.client_version != client.token_version
    {
        return Ok(None);
    }
    let Some(access) = super::access::active_app_access(db, id, client.app_id).await? else {
        return Ok(None);
    };
    if access.token_version != claims.access_version {
        return Ok(None);
    }
    let tenant = if let Some(raw) = claims.tenant_id.as_deref() {
        let Ok(tenant_id) = uuid::Uuid::parse_str(raw) else {
            return Ok(None);
        };
        let Some(ctx) = super::tenant_context::active(db, id, client.app_id, tenant_id).await?
        else {
            return Ok(None);
        };
        if Some(ctx.tenant_version) != claims.tenant_version
            || Some(ctx.tenant_member_version) != claims.tenant_member_version
            || Some(ctx.tenant_kind.as_str()) != claims.tenant_kind.as_deref()
        {
            return Ok(None);
        }
        Some(ctx)
    } else {
        let app = crate::db::entity::apps::Entity::find_by_id(client.app_id)
            .one(db)
            .await?;
        if !app.is_some_and(|app| app.system) {
            return Ok(None);
        }
        None
    };
    let Some(sid) = claims
        .sid
        .as_deref()
        .and_then(|v| uuid::Uuid::parse_str(v).ok())
    else {
        return Ok(None);
    };
    let Some(sso_id) = super::app_session::sso_for_client(
        db,
        sid,
        id,
        client.id,
        client.app_id,
        tenant.as_ref().map(|t| t.tenant_id),
    )
    .await?
    else {
        return Ok(None);
    };
    let Some(session) = crate::db::helper::session::app_query(
        time::OffsetDateTime::now_utc(),
        config.sso.session_idle_ttl_seconds,
        client.app_id,
    )
    .filter(sso_sessions::Column::Id.eq(sso_id))
    .filter(sso_sessions::Column::UserId.eq(id))
    .one(db)
    .await?
    else {
        return Ok(None);
    };
    let scopes = claims
        .scope
        .split_whitespace()
        .map(String::from)
        .collect::<Vec<_>>();
    if !super::scope::allowed(&scopes, &client.scopes) {
        return Ok(None);
    }
    Ok(Some(ActiveAccess {
        claims,
        user,
        client,
        mfa_verified_at: session.mfa_verified_at,
        device_session: session.session_kind == "device",
        sso_session_id: session.id,
        client_session_id: sid,
        tenant,
    }))
}
