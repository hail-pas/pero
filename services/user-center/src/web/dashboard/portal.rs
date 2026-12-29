use super::{
    audit::AuditId,
    guard::{AdminContext, AdminPage},
};
use crate::{service::portal::management, state::app::AppState, web::util};
use axum::{
    Extension, Form,
    extract::{Path, State},
    response::Response,
};
use axum_extra::extract::CookieJar;
use uuid::Uuid;

pub async fn categories(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
) -> Response {
    let rows = match management::categories(&state.db, true).await {
        Ok(rows) => rows,
        Err(e) => return util::management_response(Err(e)),
    };
    let page = AdminPage::new(&state, jar, admin);
    util::view_response(
        "PortalCategoriesView",
        serde_json::json!({"layout":page.layout,"csrf_token":page.csrf_token,"categories":rows}),
        page.jar,
    )
}
pub async fn category(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Extension(audit): Extension<AuditId>,
    Form(input): Form<management::CategoryInput>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &input.csrf_token, &state) {
        return e;
    }
    util::management_response(
        management::category(&state.db, &admin.actor(&state), input, audit.0).await,
    )
}
pub async fn settings(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
) -> Response {
    let settings = match management::settings(&state.db, id, admin.access.super_admin).await {
        Ok(data) => data,
        Err(e) => return util::management_response(Err(e)),
    };
    let page = AdminPage::new(&state, jar, admin);
    util::view_response(
        "PortalSettingsView",
        serde_json::json!({"layout":page.layout,"csrf_token":page.csrf_token,"settings":settings}),
        page.jar,
    )
}
pub async fn save(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Extension(audit): Extension<AuditId>,
    Form(input): Form<management::Input>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &input.csrf_token, &state) {
        return e;
    }
    util::management_response(
        management::save(&state.db, &admin.actor(&state), id, input, audit.0).await,
    )
}
