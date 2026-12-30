use super::guard::AdminContext;
use crate::web::navigation::UserLayout;
use crate::{
    service::admission::access_diagnostics::{self, Query as Selection},
    state::app::AppState,
    web::util,
};
use axum::extract::{Query, State};
use axum_extra::extract::CookieJar;

#[derive(serde::Serialize)]
struct AccessDiagnosticsView {
    layout: UserLayout,
    csrf_token: String,
    #[serde(flatten)]
    page: access_diagnostics::Page,
}

pub(super) async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    mut admin: AdminContext,
    Query(q): Query<Selection>,
) -> util::PageResult {
    let (access, page) = access_diagnostics::inspect(&state, &admin.session, q).await?;
    admin.access = access;
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    Ok(util::view_response(
        "AccessDiagnosticsView",
        AccessDiagnosticsView {
            layout,
            csrf_token,
            page,
        },
        jar,
    ))
}
