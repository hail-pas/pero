use std::collections::BTreeMap;

use axum::{extract::State, response::Response};
use axum_extra::extract::cookie::CookieJar;
use sea_orm::ConnectionTrait;
use serde::Serialize;
use uuid::Uuid;

use super::guard::{AdminContext, AdminPage};
use crate::{
    service::{ManagementError, application_request, enrollment, tenant_admin},
    state::app::AppState,
    web::util,
};

pub(super) const SUMMARY_PATH: &str = "/dashboard/pending-approvals";

#[derive(Serialize)]
struct ApprovalSummary {
    registrations: i64,
    tenants: i64,
    apps: BTreeMap<Uuid, i64>,
}

#[derive(Serialize)]
pub(super) struct ApprovalQueue {
    approvals: ApprovalSummary,
    approval_apps: Vec<ApprovalApp>,
}

#[derive(Serialize)]
struct ApprovalApp {
    id: Uuid,
    name: String,
}

pub(super) async fn queue<C: ConnectionTrait>(
    db: &C,
    admin: &AdminContext,
) -> Result<ApprovalQueue, ManagementError> {
    let platform = async {
        if admin.access.super_admin {
            tokio::try_join!(
                enrollment::pending_approval_count(db),
                tenant_admin::pending_app_request_count(db),
            )
        } else {
            Ok((0, 0))
        }
    };
    let ((registrations, tenants), apps) = tokio::try_join!(
        platform,
        application_request::pending_apps(db, &admin.access, admin.user.id),
    )?;
    let mut approvals = ApprovalSummary {
        registrations,
        tenants,
        apps: BTreeMap::new(),
    };
    let approval_apps = apps
        .into_iter()
        .map(|app| {
            approvals.apps.insert(app.app_id, app.count);
            ApprovalApp {
                id: app.app_id,
                name: app.name,
            }
        })
        .collect();
    Ok(ApprovalQueue {
        approvals,
        approval_apps,
    })
}

pub async fn summary(State(state): State<AppState>, admin: AdminContext) -> Response {
    match queue(&state.db, &admin).await {
        Ok(queue) => pero_api_axum::json_ok_with_data(serde_json::json!(queue)),
        Err(error) => util::management_response(Err(error)),
    }
}

pub async fn list(State(state): State<AppState>, jar: CookieJar, admin: AdminContext) -> Response {
    use crate::service::permissions::Permission;
    if !admin
        .access
        .has_app_permission(Permission::AppsMembersManage)
    {
        return util::management_response(Err(ManagementError::Invalid("forbidden")));
    }
    let queue = match queue(&state.db, &admin).await {
        Ok(queue) => queue,
        Err(error) => return util::management_response(Err(error)),
    };
    let page = AdminPage::new(&state, jar, admin);
    util::view_response(
        "ApprovalQueueView",
        serde_json::json!({
            "layout": page.layout,
            "csrf_token": page.csrf_token,
            "approvals": queue.approvals,
            "approval_apps": queue.approval_apps,
        }),
        page.jar,
    )
}
