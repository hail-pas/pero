//! Platform super-administrator organization listing and recovery operations.
use crate::{
    config::DASHBOARD_PAGE_SIZE,
    service::organizations::{tenant, tenant_admin as svc},
    state::app::AppState,
    web::{dashboard::guard::AdminContext, util},
};
use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use axum_extra::extract::CookieJar;
use serde::Deserialize;
use uuid::Uuid;
pub async fn list(
    State(s): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Query(filter): Query<svc::Filter>,
) -> util::PageResult {
    let (rows, pending_count) = tokio::try_join!(
        svc::list(&s.db, &filter),
        svc::pending_app_request_count(&s.db),
    )?;
    let pending_total_pages = (pending_count as u64).div_ceil(DASHBOARD_PAGE_SIZE);
    let pending_page = filter
        .pending_page
        .unwrap_or(1)
        .clamp(1, pending_total_pages.max(1));
    let pending = svc::pending_app_requests(&s.db, pending_page).await?;
    let (layout, csrf_token, jar) = admin.page(&s, jar);
    Ok(util::view_response(
        "TenantAdminView",
        serde_json::json!({"layout":layout,"csrf_token":csrf_token,"tenants":rows,
            "pending_requests":pending,"pending_page":pending_page,"pending_total_pages":pending_total_pages}),
        jar,
    ))
}
pub async fn detail(
    State(s): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Query(filter): Query<tenant::MemberFilter>,
) -> util::PageResult {
    let tenant = svc::get(&s.db, id).await?;
    let (members, apps) = tokio::try_join!(
        tenant::list_members(&s.db, id, &filter),
        svc::admin_apps(&s.db, id)
    )?;
    let (layout, csrf_token, jar) = admin.page(&s, jar);
    Ok(util::view_response(
        "TenantAdminDetailView",
        serde_json::json!({"layout":layout,"csrf_token":csrf_token,"tenant":tenant,
            "members":members,"apps":apps}),
        jar,
    ))
}
#[derive(Deserialize)]
pub struct Limit {
    csrf_token: String,
    max_members: i32,
}
pub async fn member_limit(
    State(s): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Form(f): Form<Limit>,
) -> Response {
    util::require_csrf!(s, jar, f);
    util::management_response(svc::set_limit(&s.db, &admin.actor(&s), id, f.max_members).await)
}
pub async fn promote_owner(
    State(s): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path((id, user)): Path<(Uuid, Uuid)>,
    Form(f): Form<util::CsrfOnly>,
) -> Response {
    util::require_csrf!(s, jar, f);
    util::management_response(svc::promote_owner(&s.db, &admin.actor(&s), id, user).await)
}
#[derive(Deserialize)]
pub struct StatusChange {
    csrf_token: String,
    status: String,
}
pub async fn set_status(
    State(s): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Form(f): Form<StatusChange>,
) -> Response {
    util::require_csrf!(s, jar, f);
    util::management_response(
        tenant::set_status_admin(&s.db, &admin.actor(&s), id, &f.status).await,
    )
}

#[derive(Deserialize)]
pub struct Grant {
    csrf_token: String,
    action: String,
}
pub async fn app_grant(
    State(s): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path((id, app)): Path<(Uuid, Uuid)>,
    Form(f): Form<Grant>,
) -> Response {
    util::require_csrf!(s, jar, f);
    let allow = match f.action.as_str() {
        "grant" => true,
        "revoke" => false,
        _ => return pero_api_axum::json_error("invalid_request"),
    };
    util::management_response(svc::set_app_grant(&s.db, &admin.actor(&s), id, app, allow).await)
}

#[derive(Deserialize)]
pub struct Review {
    #[serde(default)]
    reason: String,
    request_id: Uuid,
    csrf_token: String,
    action: String,
}
pub async fn review_application(
    State(s): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path((id, app)): Path<(Uuid, Uuid)>,
    Form(f): Form<Review>,
) -> Response {
    util::require_csrf!(s, jar, f);
    let approve = match f.action.as_str() {
        "approve" => true,
        "reject" => false,
        _ => return pero_api_axum::json_error("invalid_request"),
    };
    util::management_response(
        svc::review_app_request(
            &s.db,
            &admin.actor(&s),
            id,
            app,
            f.request_id,
            approve,
            &f.reason,
        )
        .await,
    )
}
