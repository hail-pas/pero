use super::guard::{AdminContext, AdminPage};
use crate::{
    service::access_diagnostics::{self, Query as Selection},
    state::app::AppState,
    web::util,
};
use axum::{
    extract::{Query, State},
    response::Response,
};
use axum_extra::extract::CookieJar;

#[derive(serde::Serialize)]
struct AccessDiagnosticsView {
    layout: super::dto::DashboardLayout,
    csrf_token: String,
    #[serde(flatten)]
    page: access_diagnostics::Page,
}

pub(super) async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    mut admin: AdminContext,
    Query(q): Query<Selection>,
) -> Response {
    match access_diagnostics::inspect(&state, &admin.session, q).await {
        Ok((access, page)) => {
            admin.access = access;
            let p = AdminPage::new(&state, jar, admin);
            util::view_response(
                "AccessDiagnosticsView",
                AccessDiagnosticsView {
                    layout: p.layout,
                    csrf_token: p.csrf_token,
                    page,
                },
                p.jar,
            )
        }
        Err(error) => util::management_response(Err(error)),
    }
}
