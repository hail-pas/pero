use super::guard::{AdminContext, AdminPage};
use crate::{state::app::AppState, web::util};
use axum::{extract::State, response::Response};
use axum_extra::extract::CookieJar;

#[derive(serde::Serialize)]
struct MonitorView {
    layout: super::dto::DashboardLayout,
    csrf_token: String,
    #[serde(flatten)]
    report: crate::service::monitor::Data,
}

pub async fn get(State(state): State<AppState>, jar: CookieJar, admin: AdminContext) -> Response {
    let report = state.monitor.report(&state, &admin.access).await;
    let AdminPage {
        layout,
        csrf_token,
        jar,
    } = AdminPage::new(&state, jar, admin);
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
