//! Audit metadata for authenticated dashboard writes; request/response bodies are never stored.
use crate::web::navigation::UserLayout;
use axum::{
    body::Body,
    extract::{MatchedPath, Path, Query, State},
    http::Request,
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, Iterable, QueryFilter, QueryOrder, QuerySelect, Set,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::guard::AdminContext;
use crate::{db::entity::audit_events, state::app::AppState, web::util};

#[derive(Clone, Copy)]
pub struct AuditId(pub Uuid);

#[derive(Clone)]
pub(super) struct ResolvedTarget(pub String);

fn pending_event(
    req: &Request<Body>,
    ip: Option<ipnetwork::IpNetwork>,
) -> audit_events::ActiveModel {
    let actor = &req
        .extensions()
        .get::<AdminContext>()
        .expect("admin middleware")
        .user;
    let header = |name| {
        req.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.chars().take(512).collect::<String>())
    };
    let id = Uuid::now_v7();
    audit_events::ActiveModel {
        id: Set(id),
        actor_id: Set(actor.id),
        actor_username: Set(actor.username.clone()),
        action: Set(req
            .extensions()
            .get::<MatchedPath>()
            .map(|p| p.as_str())
            .unwrap_or(req.uri().path())
            .to_owned()),
        target: Set(req.uri().path().to_owned()),
        ip: Set(ip),
        user_agent: Set(header("user-agent")),
        request_id: Set(header("x-request-id")),
        outcome: Set("pending".into()),
        http_status: Set(None),
        details: Set(serde_json::json!({})),
        created_at: Set(time::OffsetDateTime::now_utc()),
    }
}

pub async fn run(
    state: &AppState,
    mut req: Request<Body>,
    next: axum::middleware::Next,
) -> Response {
    if req.method() != axum::http::Method::POST {
        return next.run(req).await;
    }
    let ip = req
        .extensions()
        .get::<pero_api_axum::middleware::ResolvedClientIp>()
        .and_then(|ip| ip.0);
    let target = req.uri().path().to_owned();
    let before = match snapshot(&state.db, &target).await {
        Ok(v) => v,
        Err(e) => return util::dependency_error(e),
    };
    let event = match pending_event(&req, ip).insert(&state.db).await {
        Ok(event) => event,
        Err(error) => return util::dependency_error(error),
    };
    req.extensions_mut().insert(AuditId(event.id));
    let mut response = next.run(req).await;
    let status = response.status();
    let resolved_target = response.extensions_mut().remove::<ResolvedTarget>();
    let after = match snapshot(&state.db, &target).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(%e,audit_id=%event.id,"Audit snapshot unavailable; pending retained");
            return response;
        }
    };
    let transactional_details = (target.starts_with("/dashboard/admins/")
        && target.ends_with("/permissions"))
        || target == "/dashboard/portal/categories"
        || target.ends_with("/portal");
    let result = audit_events::ActiveModel {
        id: Set(event.id),
        target: resolved_target.map_or(sea_orm::ActiveValue::NotSet, |target| Set(target.0)),
        outcome: Set(if status.is_success() {
            "success"
        } else {
            "failure"
        }
        .into()),
        http_status: Set(Some(status.as_u16() as i32)),
        details: if transactional_details {
            sea_orm::ActiveValue::NotSet
        } else {
            Set(changes(before, after))
        },
        ..Default::default()
    }
    .update(&state.db)
    .await;
    if let Err(error) = result {
        // Keep both the durable pending record and any one-time secret in the response.
        tracing::error!(%error, audit_id = %event.id, "Audit outcome unavailable; pending record retained");
    }
    response
}

#[derive(Default, Deserialize)]
pub struct ListQuery {
    pub page: Option<u64>,
    #[serde(default)]
    pub outcome: String,
    pub actor_id: Option<Uuid>,
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub request_id: String,
    pub ip: Option<ipnetwork::IpNetwork>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub from: Option<time::OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub to: Option<time::OffsetDateTime>,
}
#[derive(Serialize, sea_orm::FromQueryResult)]
struct AuditRow {
    id: Uuid,
    actor_id: Uuid,
    actor_username: String,
    action: String,
    target: String,
    ip: Option<ipnetwork::IpNetwork>,
    outcome: String,
    http_status: Option<i32>,
    request_id: Option<String>,
    user_agent: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: time::OffsetDateTime,
}
// Only redact the URL fields in the audit diff. Keep registered callbacks
// unchanged, including static query parameters that OAuth must match exactly.
fn redact_urls(mut details: Value) -> Value {
    fn redact(value: &mut Value) {
        match value {
            Value::Array(items) => items.iter_mut().for_each(redact),
            Value::String(raw) => {
                if url::Url::parse(raw)
                    .is_ok_and(|url| url.username().is_empty() && url.password().is_none())
                {
                    if let Some(end) = raw.find(['?', '#']) {
                        raw.truncate(end);
                    }
                } else {
                    *raw = "***".into();
                }
            }
            _ => {}
        }
    }
    for field in [
        "homepage_url",
        "redirect_uris",
        "post_logout_redirect_uris",
        "account_sync_uri",
        "backchannel_logout_uri",
        "login_uri",
    ] {
        if let Some(Value::Object(change)) = details.get_mut(field) {
            change.values_mut().for_each(redact);
        }
    }
    details
}

#[derive(Serialize, sea_orm::FromQueryResult)]
struct AuditDetail {
    #[serde(flatten)]
    #[sea_orm(nested)]
    row: AuditRow,
    details: Value,
}

#[derive(Serialize)]
struct AuditListView {
    layout: UserLayout,
    csrf_token: String,
    rows: Vec<AuditRow>,
    page: u64,
    total_pages: u64,
}
fn visible_events(super_admin: bool) -> sea_orm::Select<audit_events::Entity> {
    let rows = audit_events::Entity::find();
    if super_admin {
        rows
    } else {
        rows.filter(sea_orm::sea_query::Expr::cust(
            "action NOT LIKE 'group.%' AND action NOT LIKE '/dashboard/groups%'
             AND action NOT LIKE '/dashboard/account-sync-deliveries/%'
             AND action NOT LIKE '/dashboard/logout-deliveries/%'
             AND action NOT LIKE '/dashboard/apps/%/deliveries/%'
             AND action NOT LIKE 'tenant.email_invitation.%'
             AND action NOT IN ('user.offboard','user.transfer','/dashboard/users/{id}/lifecycle','/dashboard/clients/{id}/credentials')
             AND action <> '/dashboard/clients/{id}/resync'",
        ))
    }
}

pub async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Query(query): Query<ListQuery>,
) -> util::PageResult {
    let mut select = visible_events(admin.access.super_admin);
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    let page = crate::config::page_number(query.page);
    if query.from.zip(query.to).is_some_and(|(from, to)| from > to) {
        return Err(crate::service::ManagementError::Invalid("invalid_request"));
    }

    if !query.q.is_empty() {
        select = select.filter(audit_events::Column::ActorUsername.contains(&query.q));
    }
    if !query.action.is_empty() {
        select = select.filter(audit_events::Column::Action.eq(&query.action));
    }
    if !query.target.is_empty() {
        select = select.filter(audit_events::Column::Target.contains(&query.target));
    }
    if !query.request_id.is_empty() {
        select = select.filter(audit_events::Column::RequestId.eq(&query.request_id));
    }
    if let Some(ip) = query.ip {
        select = select.filter(audit_events::Column::Ip.eq(ip));
    }
    if let Some(from) = query.from {
        select = select.filter(audit_events::Column::CreatedAt.gte(from));
    }
    if let Some(to) = query.to {
        select = select.filter(audit_events::Column::CreatedAt.lte(to));
    }
    if !query.outcome.is_empty() {
        if !matches!(query.outcome.as_str(), "pending" | "success" | "failure") {
            return Err(crate::service::ManagementError::Invalid("invalid_request"));
        }
        select = select.filter(audit_events::Column::Outcome.eq(&query.outcome));
    }
    if let Some(actor) = query.actor_id {
        select = select.filter(audit_events::Column::ActorId.eq(actor));
    }
    // Keep potentially large and sensitive JSON out of every list query.
    use audit_events::Column as C;
    let select = select
        .select_only()
        .columns(C::iter().filter(|column| !matches!(column, C::Details)))
        .order_by_desc(C::CreatedAt)
        .order_by_desc(C::Id)
        .into_model::<AuditRow>();
    let (rows, total_pages) = crate::db::page(&state.db, select, page).await?;
    Ok(util::view_response(
        "AuditListView",
        AuditListView {
            layout,
            csrf_token,
            rows,
            page,
            total_pages,
        },
        jar,
    ))
}

/// Explicitly select safe configuration fields; never serialize persistence models.
async fn snapshot(
    db: &sea_orm::DatabaseConnection,
    target: &str,
) -> Result<serde_json::Value, sea_orm::DbErr> {
    use sea_orm::FromQueryResult;
    let parts = target.split('/').collect::<Vec<_>>();
    let Some(id) = parts.get(3).and_then(|v| Uuid::parse_str(v).ok()) else {
        return Ok(serde_json::json!({}));
    };
    let projection = match parts.get(2).copied() {
        Some("apps") if !matches!(parts.get(4), Some(&"members" | &"portal")) => {
            "SELECT name,code,status,homepage_url,enforce_mfa,s.category_id
             FROM apps a LEFT JOIN app_portal_settings s ON s.app_id=a.id WHERE a.id=$1"
        }
        Some("users") => {
            "SELECT username,nickname,status,email_verified_at IS NOT NULL AS email_verified,
                    phone_verified_at IS NOT NULL AS phone_verified FROM users WHERE id=$1"
        }
        Some("clients") if parts.get(4) != Some(&"resync") => {
            "SELECT identifier,status,type,purpose,service_introspection_enabled,
                    redirect_uris,post_logout_redirect_uris,backchannel_logout_uri,
                    account_sync_enabled,account_sync_uri,scopes,grant_types,require_pkce,
                    access_token_ttl_seconds,refresh_token_ttl_seconds,id_token_ttl_seconds,
                    previous_secret_expires_at,secret_expires_at,secret_ttl_days,credential_owner
             FROM oauth_clients WHERE id=$1"
        }
        Some("enrollments") => {
            "SELECT status,reason,approved_by,approved_at,last_sent_at,manual_delivery
             FROM enrollments WHERE id=$1"
        }
        _ => return Ok(serde_json::json!({})),
    };
    let sql = format!("SELECT to_jsonb(fields) AS value FROM ({projection}) fields");
    #[derive(FromQueryResult)]
    struct Snapshot {
        value: serde_json::Value,
    }
    Ok(Snapshot::find_by_statement(crate::db::pg(sql, [id.into()]))
        .one(db)
        .await?
        .map(|v| v.value)
        .unwrap_or(serde_json::json!({})))
}
fn changes(before: serde_json::Value, after: serde_json::Value) -> serde_json::Value {
    let mut result = serde_json::Map::new();
    if let Some(fields) = before.as_object() {
        for (key, value) in fields {
            if after.get(key) != Some(value) {
                result.insert(
                    key.clone(),
                    serde_json::json!({"before":value,"after":after.get(key)}),
                );
            }
        }
    }
    redact_urls(Value::Object(result))
}
pub async fn detail(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
) -> Response {
    let mut event = match visible_events(admin.access.super_admin)
        .filter(audit_events::Column::Id.eq(id))
        .into_model::<AuditDetail>()
        .one(&state.db)
        .await
    {
        Ok(Some(e)) => e,
        Ok(None) => return axum::http::StatusCode::NOT_FOUND.into_response(),
        Err(e) => return util::dependency_error(e),
    };
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    event.details = redact_urls(event.details);
    util::view_response(
        "AuditDetailView",
        serde_json::json!({"layout":layout,"csrf_token":csrf_token,"event":event}),
        jar,
    )
}
