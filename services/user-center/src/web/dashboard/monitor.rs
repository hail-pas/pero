use super::guard::AdminContext;
use crate::web::navigation::UserLayout;
use crate::{state::app::AppState, web::util};
use axum::{extract::State, response::Response};
use axum_extra::extract::CookieJar;

#[derive(serde::Serialize)]
struct MonitorView {
    layout: UserLayout,
    csrf_token: String,
    #[serde(flatten)]
    report: crate::service::monitor::Data,
}

pub async fn get(State(state): State<AppState>, jar: CookieJar, admin: AdminContext) -> Response {
    let report = state.monitor.report(&state, &admin.access).await;
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    util::view_response(
        "MonitorView",
        MonitorView {
            layout,
            csrf_token,
            report,
        },
        jar,
    )
}
