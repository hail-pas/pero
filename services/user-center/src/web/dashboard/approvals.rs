use crate::{
    service::{ManagementError, admission::approvals},
    state::app::AppState,
    web::{navigation::UserLayout, util},
};

use axum::{extract::State, response::Response};
use axum_extra::extract::cookie::CookieJar;

use super::guard::AdminContext;

pub(super) const SUMMARY_PATH: &str = "/dashboard/pending-approvals";

pub async fn summary(State(state): State<AppState>, admin: AdminContext) -> Response {
    match approvals::queue(&state.db, &admin.access, admin.user.id).await {
        Ok(queue) => {
            let scope = format!(
                "{}:{}:{}",
                UserLayout::inbox_scope(admin.user.id),
                admin.access.super_admin,
                admin.access.grants.revision
            );
            pero_api_axum::json_ok_with_data(serde_json::json!({
                "approvals": queue.approvals, "approval_apps":queue.approval_apps,
                "approval_scope":scope
            }))
        }
        Err(error) => util::management_response(Err(error)),
    }
}

pub(crate) async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    axum::extract::Query(query): axum::extract::Query<approvals::Filter>,
) -> util::PageResult {
    use crate::service::administration::permissions::Permission;
    if !admin
        .access
        .has_app_permission(Permission::AppsMembersManage)
    {
        return Err(ManagementError::Invalid("forbidden"));
    }
    let (queue, review) = tokio::try_join!(
        approvals::queue(&state.db, &admin.access, admin.user.id),
        approvals::list(&state.db, admin.user.id, Some(&admin.access), query),
    )?;
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    Ok(util::view_response(
        "ApprovalQueueView",
        serde_json::json!({
            "layout": layout,
            "csrf_token": csrf_token,
            "approvals": queue.approvals,
            "review":review,
            "approval_apps": queue.approval_apps,
        }),
        jar,
    ))
}
