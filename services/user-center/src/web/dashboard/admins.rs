use crate::{
    service::administration::permissions::{self, GRANTS_SQL, Grants},
    state::app::AppState,
    web::util,
};
use axum::response::IntoResponse;
use axum::{
    Form,
    extract::{Query, State},
    response::Response,
};
use axum_extra::extract::CookieJar;
use sea_orm::FromQueryResult;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
#[derive(Serialize, FromQueryResult)]
struct Row {
    user_id: Uuid,
    username: String,
    role: String,
    grants: Option<Grants>,
}
#[derive(Deserialize)]
pub struct Input {
    csrf_token: String,
    user_id: Uuid,
    role: String,
}
#[derive(Default, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    role: String,
    page: Option<u64>,
}

pub async fn search_users(
    State(state): State<AppState>,
    admin: super::guard::AdminContext,
    Query(query): Query<ListQuery>,
) -> Response {
    #[derive(Serialize, FromQueryResult)]
    struct User {
        id: Uuid,
        username: String,
    }
    let q = query.q.trim();
    if q.is_empty() {
        return axum::Json(serde_json::json!({"users":[]})).into_response();
    }
    match User::find_by_statement(crate::db::pg(
        "SELECT id,username::text FROM users
         WHERE id<>$2 AND deleted_at IS NULL AND status='active'
           AND strpos(lower(username::text),lower($1))>0
         ORDER BY (lower(username::text)=lower($1)) DESC,username LIMIT 20",
        [q.into(), admin.user.id.into()],
    ))
    .all(&state.db)
    .await
    {
        Ok(users) => axum::Json(serde_json::json!({"users":users})).into_response(),
        Err(e) => util::dependency_error(e),
    }
}

pub async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    Query(query): Query<ListQuery>,
) -> Response {
    let page = crate::config::page_number(query.page);
    let page_size = crate::config::DASHBOARD_PAGE_SIZE;
    let filter = "FROM admin_roles r JOIN users u ON u.id=r.user_id WHERE ($1='' OR strpos(lower(u.username::text),lower($1))>0) AND ($2='' OR r.role=$2)";
    #[derive(FromQueryResult)]
    struct Count {
        total: i64,
    }
    let values: Vec<sea_orm::Value> = vec![query.q.trim().into(), query.role.into()];
    let total = match Count::find_by_statement(crate::db::pg(
        format!("SELECT count(*) AS total {filter}"),
        values.clone(),
    ))
    .one(&state.db)
    .await
    {
        Ok(Some(c)) => c.total as u64,
        Ok(None) => 0,
        Err(e) => return util::dependency_error(e),
    };
    let mut values = values;
    values.extend([page_size.into(), ((page - 1) * page_size).into()]);
    let rows = Row::find_by_statement(crate::db::pg(
        format!(
            "SELECT r.user_id,u.username::text,r.role,{GRANTS_SQL} AS grants {filter}
                 ORDER BY u.username,r.user_id LIMIT $3 OFFSET $4"
        ),
        values,
    ))
    .all(&state.db)
    .await;
    match rows {
        Ok(rows) => {
            let apps = match crate::db::helper::admin::list_all_apps_brief(&state.db, None).await {
                Ok(a) => a,
                Err(e) => return util::dependency_error(e),
            };

            let current_user_id = admin.user.id;
            let (layout, csrf_token, jar) = admin.page(&state, jar);
            util::view_response(
                "AdminRolesView",
                serde_json::json!({"rows":rows,"current_user_id":current_user_id,"page":page,"total_pages":total.div_ceil(page_size),"catalog":permissions::catalog(),"apps":apps,"csrf_token":csrf_token,"layout":layout}),
                jar,
            )
        }
        Err(e) => util::dependency_error(e),
    }
}
pub async fn update(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    Form(input): Form<Input>,
) -> Response {
    util::require_csrf!(state, jar, input);
    let result = crate::service::administration::admin::update_role(
        &state.db,
        &admin.actor(&state),
        input.user_id,
        &input.role,
    )
    .await;
    (
        axum::Extension(super::audit::ResolvedTarget(format!(
            "/dashboard/admins/{}",
            input.user_id
        ))),
        util::management_response(result),
    )
        .into_response()
}

pub async fn catalog() -> Response {
    axum::Json(permissions::catalog()).into_response()
}
pub async fn permissions(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    axum::Extension(audit): axum::Extension<super::audit::AuditId>,
    axum::Json(input): axum::Json<permissions::Replace>,
) -> Response {
    util::require_csrf!(state, jar, input);
    util::management_response(
        permissions::replace(&state.db, &admin.actor(&state), id, input, audit.0).await,
    )
}
