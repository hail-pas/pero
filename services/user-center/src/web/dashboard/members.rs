use super::{
    audit::ResolvedTarget,
    guard::{AdminContext, AdminPage},
};
use crate::{
    config::DASHBOARD_PAGE_SIZE,
    db::{
        entity::{apps, user_app_access, users},
        enums::{CommonStatus, UserStatus},
    },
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
}
pub async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Query(query): Query<Search>,
) -> Response {
    let status = if query.status.is_empty() {
        None
    } else {
        match CommonStatus::try_from_str(&query.status) {
            Ok(status) => Some(status),
            Err(_) => return pero_api_axum::json_error("invalid_request"),
        }
    };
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
    let mut members = user_app_access::Entity::find()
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
    if let Some(status) = status {
        members = members.filter(user_app_access::Column::Status.eq(status));
    }
    let paginator = members
        .select_only()
        .column(user_app_access::Column::UserId)
        .column_as(users::Column::Username, "username")
        .column(users::Column::Nickname)
        .column_as(user_app_access::Column::Status, "status")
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
                "system":app.system,"rows":rows,"page":page,"total_pages":total_pages,
                "requests":requests,"requests_page":requests_page,"more_requests":more_requests}),
            p.jar,
        ),
        Err(e) => util::dependency_error(e),
    }
}
#[derive(Deserialize)]
pub struct Change {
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
    if f.action == "grant" {
        let key = match pero_cache_redis::rate_limit_key::rl_admin_members
            .key(&admin.session.user_id.to_string())
        {
            Ok(k) => k,
            Err(e) => return util::dependency_error(e),
        };
        match pero_cache_redis::enforce_rate_limit(&state.cache, &key, 30).await {
            Ok(()) => {}
            Err(pero_cache_redis::RateLimitError::Denied { .. }) => {
                return util::management_response(Err(ManagementError::Invalid("rate_limited")));
            }
            Err(e) => return util::dependency_error(e),
        }
    }
    let result = async {
        let actor = admin.actor(&state);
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
            "grant" => {
                let user = users::Entity::find()
                    .filter(users::Column::Username.eq(f.username.trim()))
                    .filter(users::Column::DeletedAt.is_null())
                    .filter(users::Column::Status.eq(UserStatus::Active))
                    .one(&state.db)
                    .await?
                    .ok_or(ManagementError::Invalid("not_found"))?;
                access::grant_app(&state.db, &actor, user.id, id).await?;
                user.id
            }
            "restore" | "revoke" => {
                let user_id = f
                    .user_id
                    .ok_or(ManagementError::Invalid("invalid_request"))?;
                if f.action == "restore" {
                    access::restore_app(&state.db, &actor, user_id, id).await?;
                } else {
                    access::revoke_app(&state.db, &actor, user_id, id).await?;
                }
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
