use super::{
    audit::ResolvedTarget,
    guard::{AdminContext, AdminPage},
};
use crate::{
    config::DASHBOARD_PAGE_SIZE,
    db::entity::{apps, user_app_access, users},
    service::{ManagementError, access, application_request, permissions::Permission},
    state::app::AppState,
    web::util,
};
use axum::{
    Form,
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use sea_orm::{
    ColumnTrait, EntityTrait, FromQueryResult, PaginatorTrait, QueryFilter, QueryOrder,
    QuerySelect, sea_query::Expr,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Default, Deserialize)]
pub struct Search {
    page: Option<u64>,
    requests_page: Option<u64>,
    #[serde(default)]
    q: String,
    #[serde(default)]
    status: String,
}
#[derive(Serialize, FromQueryResult)]
struct Member {
    user_id: Uuid,
    username: String,
    nickname: Option<String>,
    status: String,
    access: serde_json::Value,
}
pub async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Query(query): Query<Search>,
) -> Response {
    let app = match apps::Entity::find_by_id(id).one(&state.db).await {
        Ok(Some(app)) => app,
        Ok(None) => return axum::http::StatusCode::NOT_FOUND.into_response(),
        Err(e) => return util::dependency_error(e),
    };
    let page = crate::config::page_number(query.page);
    let requests_page = crate::config::page_number(query.requests_page);
    let (requests, more_requests) =
        if !app.system && admin.access.can_app(id, Permission::AppsMembersManage) {
            match application_request::pending(
                &state.db,
                id,
                requests_page,
                admin.access.super_admin,
                admin.user.id,
            )
            .await
            {
                Ok(requests) => requests,
                Err(error) => return util::dependency_error(error),
            }
        } else {
            (Vec::new(), false)
        };
    let mut members = crate::db::helper::user::effective_app_access()
        .inner_join(users::Entity)
        .filter(user_app_access::Column::AppId.eq(id))
        .filter(users::Column::DeletedAt.is_null());
    if !admin.access.super_admin {
        members = members.filter(Expr::cust(
            "NOT EXISTS (SELECT 1 FROM admin_roles r WHERE r.user_id = users.id)",
        ));
    }
    let search = query.q.trim();
    if !search.is_empty() {
        members = members.filter(Expr::cust_with_values(
            "(strpos(lower(users.username::text), lower($1)) > 0
              OR strpos(lower(users.nickname), lower($1)) > 0)",
            [search],
        ));
    }
    members = match query.status.as_str() {
        "" => members,
        "active" => members.filter(Expr::cust("user_app_access.status='active'")),
        "disabled" => members.filter(Expr::cust("user_app_access.status='disabled' AND admission_origin='explicit'")),
        "none" => members.filter(user_app_access::Column::AdmissionOrigin.eq("none")),
        "expiring" => members.filter(Expr::cust(
            "explicit_until>now() AND explicit_until<=now()+interval '7 days'",
        )),
        "group" => members.filter(Expr::cust(
            "EXISTS (SELECT 1 FROM access_group_sources s WHERE s.user_id=user_app_access.user_id AND s.app_id=user_app_access.app_id)",
        )),
        _ => return pero_api_axum::json_error("invalid_request"),
    };
    let paginator = members
        .select_only()
        .column(user_app_access::Column::UserId)
        .column_as(users::Column::Username, "username")
        .column(users::Column::Nickname)
        .column_as(Expr::cust("user_app_access.status::text"), "status")
        .column_as(
            Expr::cust_with_values(
                "pero_access_summary(user_app_access,$1)",
                [admin.access.super_admin],
            ),
            "access",
        )
        .order_by_desc(user_app_access::Column::CreatedAt)
        .order_by_desc(user_app_access::Column::UserId)
        .into_model::<Member>()
        .paginate(&state.db, DASHBOARD_PAGE_SIZE);
    let result = async {
        let total_pages = paginator.num_pages().await?;
        let rows = paginator.fetch_page(page - 1).await?;
        Ok::<_, sea_orm::DbErr>((rows, total_pages))
    }
    .await;
    let p = AdminPage::new(&state, jar, admin);
    match result {
        Ok((rows, total_pages)) => util::view_response(
            "AppMembersView",
            serde_json::json!({"layout":p.layout,"csrf_token":p.csrf_token,"app_id":id,"app_name":app.name,
                "app_status":app.status.to_string(),"system":app.system,"rows":rows,"page":page,"total_pages":total_pages,
                "requests":requests,"requests_page":requests_page,"more_requests":more_requests}),
            p.jar,
        ),
        Err(e) => util::dependency_error(e),
    }
}
#[derive(Deserialize)]
pub struct Change {
    #[serde(default)]
    expires_at: String,
    access_revision: Option<i64>,
    csrf_token: String,
    action: String,
    #[serde(default)]
    username: String,
    user_id: Option<Uuid>,
    request_id: Option<Uuid>,
    #[serde(default)]
    reason: String,
}
pub async fn change(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Form(f): Form<Change>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &f.csrf_token, &state) {
        return e;
    }
    if f.action == "grant"
        && let Some(e) = limit(&state, admin.session.user_id).await
    {
        return e;
    }
    let result = async {
        let actor = admin.actor(&state);
        let end = access::deadline(&f.expires_at)?;
        let change = access::Change {
            expires_at: end,
            revision: f.access_revision,
            reason: &f.reason,
        };
        if matches!(f.action.as_str(), "approve" | "reject") {
            let request_id = f
                .request_id
                .ok_or(ManagementError::Invalid("invalid_request"))?;
            return application_request::review(
                &state.db,
                &actor,
                id,
                request_id,
                f.action == "approve",
                end,
                &f.reason,
            )
            .await;
        }
        let app = apps::Entity::find_by_id(id)
            .one(&state.db)
            .await?
            .ok_or(ManagementError::Invalid("not_found"))?;
        if app.system {
            return Err(ManagementError::Invalid("forbidden"));
        }
        let user_id = match f.action.as_str() {
            "grant" if f.user_id.is_none() => {
                let user = crate::db::helper::user::find_by_identifier(
                    &state.db,
                    "username",
                    f.username.trim(),
                )
                .await?
                .ok_or(ManagementError::Invalid("not_found"))?;
                access::manage_grant(&state.db, &actor, user.id, id, "grant", change).await?;
                user.id
            }
            "grant" | "restore" | "revoke" | "set_expiry" | "remove_direct" | "unblock" => {
                let user_id = f
                    .user_id
                    .ok_or(ManagementError::Invalid("invalid_request"))?;
                access::manage_grant(&state.db, &actor, user_id, id, &f.action, change).await?;
                user_id
            }
            _ => return Err(ManagementError::Invalid("invalid_request")),
        };
        Ok(user_id)
    }
    .await;
    match result {
        Ok(user_id) => (
            axum::Extension(ResolvedTarget(format!(
                "/dashboard/apps/{id}/members/{user_id}"
            ))),
            pero_api_axum::json_ok(),
        )
            .into_response(),
        Err(error) => util::management_response(Err(error)),
    }
}

pub(super) async fn limit(state: &AppState, actor: Uuid) -> Option<Response> {
    let key = match pero_cache_redis::rate_limit_key::rl_admin_members.key(&actor.to_string()) {
        Ok(k) => k,
        Err(e) => return Some(util::dependency_error(e)),
    };
    match pero_cache_redis::enforce_rate_limit(&state.cache, &key, 30).await {
        Ok(()) => {}
        Err(pero_cache_redis::RateLimitError::Denied { .. }) => {
            return Some(util::management_response(Err(ManagementError::Invalid(
                "rate_limited",
            ))));
        }
        Err(e) => return Some(util::dependency_error(e)),
    }
    None
}
