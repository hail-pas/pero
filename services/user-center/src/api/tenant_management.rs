//! Delegated tenant operations. The validated access token supplies the actor and workspace.
use crate::{
    service::{
        oauth2::token_status::{self, ActiveAccess},
        organizations::tenant as svc,
    },
    state::app::AppState,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde::Deserialize;
use uuid::Uuid;

async fn validated(state: &AppState, headers: &HeaderMap) -> super::ApiResult<ActiveAccess> {
    let token = super::extract_bearer(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    token_status::active_access(state, token)
        .await?
        .ok_or_else(|| StatusCode::UNAUTHORIZED.into())
}

async fn actor(
    s: &AppState,
    h: &HeaderMap,
    tenant: Option<Uuid>,
) -> super::ApiResult<ActiveAccess> {
    let access = validated(s, h).await?;
    if !access
        .claims
        .scope
        .split_whitespace()
        .any(|scope| scope == "tenant.manage")
        || tenant.is_some_and(|id| {
            access
                .tenant
                .as_ref()
                .is_none_or(|space| space.tenant_id != id)
        })
    {
        return Err(StatusCode::FORBIDDEN.into());
    }
    Ok(access)
}

/// A logged-in application's user may enumerate their eligible workspaces without tenant.manage.
pub async fn choices(State(s): State<AppState>, h: HeaderMap) -> super::ApiResult {
    let access = validated(&s, &h).await?;
    if access.tenant.is_none() {
        return Err(StatusCode::FORBIDDEN.into());
    }
    let rows = crate::service::organizations::tenant_context::choices(
        &s.db,
        access.user.id,
        access.app_id,
    )
    .await?;
    Ok(Json(serde_json::json!({"rows":rows})).into_response())
}

pub async fn list(State(s): State<AppState>, h: HeaderMap) -> super::ApiResult {
    let user = actor(&s, &h, None).await?.user.id;
    let rows = svc::list(&s.db, user).await?;
    Ok(Json(serde_json::json!({"rows":rows})).into_response())
}
#[derive(Deserialize)]
pub struct Create {
    name: String,
    slug: String,
}
pub async fn create(
    State(s): State<AppState>,
    h: HeaderMap,
    Json(f): Json<Create>,
) -> super::ApiResult {
    let access = actor(&s, &h, None).await?;
    let id = svc::create(
        &s.db,
        svc::Actor::Delegated(&access, &s.config.sso),
        &f.name,
        &f.slug,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({"id":id}))).into_response())
}
pub async fn detail(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
) -> super::ApiResult {
    let user = actor(&s, &h, Some(id)).await?.user.id;
    let row = svc::get(&s.db, user, id).await?;
    Ok(Json(row).into_response())
}
pub async fn members(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
    Query(filter): Query<svc::MemberFilter>,
) -> super::ApiResult {
    let user = actor(&s, &h, Some(id)).await?.user.id;
    let page = svc::members(&s.db, user, id, &filter).await?;
    Ok(Json(page).into_response())
}
#[derive(Deserialize)]
pub struct MemberChange {
    action: String,
}
pub async fn update_member(
    State(s): State<AppState>,
    h: HeaderMap,
    Path((id, target)): Path<(Uuid, Uuid)>,
    Json(f): Json<MemberChange>,
) -> super::ApiResult {
    let access = actor(&s, &h, None).await?;
    svc::update_member(
        &s.db,
        svc::Actor::Delegated(&access, &s.config.sso),
        id,
        target,
        &f.action,
    )
    .await?;
    Ok(pero_api_axum::json_ok())
}
#[derive(Deserialize)]
pub struct Invite {
    user_id: Uuid,
    role: String,
}
pub async fn invitations(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
) -> super::ApiResult {
    let user = actor(&s, &h, Some(id)).await?.user.id;
    let rows = svc::invitations(&s.db, user, id).await?;
    Ok(Json(serde_json::json!({"rows":rows})).into_response())
}

pub async fn revoke_invitation(
    State(s): State<AppState>,
    h: HeaderMap,
    Path((id, invitation)): Path<(Uuid, Uuid)>,
) -> super::ApiResult {
    let access = actor(&s, &h, None).await?;
    svc::revoke_invite(
        &s.db,
        svc::Actor::Delegated(&access, &s.config.sso),
        id,
        invitation,
    )
    .await?;
    Ok(pero_api_axum::json_ok())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailInvite {
    emails: Vec<String>,
    role: String,
}
pub async fn email_invite(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
    Json(f): Json<EmailInvite>,
) -> super::ApiResult {
    let access = actor(&s, &h, Some(id)).await?;
    crate::service::admission::enrollment::organization::invite(
        &s,
        svc::Actor::Delegated(&access, &s.config.sso),
        id,
        f.emails.iter().map(String::as_str),
        &f.role,
    )
    .await?;
    Ok(pero_api_axum::json_ok())
}

pub async fn invite(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
    Json(f): Json<Invite>,
) -> super::ApiResult {
    let access = actor(&s, &h, Some(id)).await?;
    svc::invite(
        &s,
        svc::Actor::Delegated(&access, &s.config.sso),
        id,
        f.user_id,
        &f.role,
    )
    .await?;
    Ok(pero_api_axum::json_ok())
}
#[derive(Deserialize)]
pub struct Rename {
    name: String,
}
pub async fn rename(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
    Json(f): Json<Rename>,
) -> super::ApiResult {
    let access = actor(&s, &h, None).await?;
    svc::rename(
        &s.db,
        svc::Actor::Delegated(&access, &s.config.sso),
        id,
        &f.name,
    )
    .await?;
    Ok(pero_api_axum::json_ok())
}
pub async fn leave(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
) -> super::ApiResult {
    let access = actor(&s, &h, None).await?;
    svc::leave(&s.db, svc::Actor::Delegated(&access, &s.config.sso), id).await?;
    Ok(pero_api_axum::json_ok())
}
#[derive(Deserialize)]
pub struct StatusChange {
    status: String,
}
pub async fn set_status(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
    Json(f): Json<StatusChange>,
) -> super::ApiResult {
    let access = actor(&s, &h, None).await?;
    svc::set_status(
        &s.db,
        svc::Actor::Delegated(&access, &s.config.sso),
        id,
        &f.status,
    )
    .await?;
    Ok(pero_api_axum::json_ok())
}
