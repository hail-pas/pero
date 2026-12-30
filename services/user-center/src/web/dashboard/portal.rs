use super::{audit::AuditId, guard::AdminContext};
use crate::{service::applications::portal::management, state::app::AppState, web::util};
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
) -> util::PageResult {
    let rows = management::categories(&state.db, true).await?;
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    Ok(util::view_response(
        "PortalCategoriesView",
        serde_json::json!({"layout":layout,"csrf_token":csrf_token,"categories":rows}),
        jar,
    ))
}
pub async fn category(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Extension(audit): Extension<AuditId>,
    Form(input): Form<management::CategoryInput>,
) -> Response {
    util::require_csrf!(state, jar, input);
    util::management_response(
        management::category(&state.db, &admin.actor(&state), input, audit.0).await,
    )
}
pub async fn settings(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
) -> util::PageResult {
    let settings = management::settings(&state.db, id, admin.access.super_admin).await?;
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    Ok(util::view_response(
        "PortalSettingsView",
        serde_json::json!({"layout":layout,"csrf_token":csrf_token,"settings":settings}),
        jar,
    ))
}
pub(super) async fn save(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Extension(audit): Extension<AuditId>,
    util::ManagementForm(input): util::ManagementForm<management::Input>,
) -> Response {
    util::require_csrf!(state, jar, input);
    util::management_response(
        management::save(&state.db, &admin.actor(&state), id, input, audit.0).await,
    )
}
