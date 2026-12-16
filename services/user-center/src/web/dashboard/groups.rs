use super::guard::{AdminContext, AdminPage};
use crate::{
    config::{DASHBOARD_PAGE_SIZE, page_number},
    service::{ManagementError, access_group, enrollment},
    state::app::AppState,
    web::util,
};
use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use axum_extra::extract::CookieJar;
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Search {
    q: String,
    kind: String,
    page: Option<u64>,
    status: String,
}

// Group codes and usernames can contain underscores. Match them literally.
const SEARCH: &str = "($2='' OR strpos(lower(name),lower($2))>0
                             OR strpos(lower(code::text),lower($2))>0)";

pub async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Query(search): Query<Search>,
) -> Response {
    let page = page_number(search.page);
    let size = DASHBOARD_PAGE_SIZE as i64;
    let result = state.db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        format!("WITH filtered AS (SELECT * FROM access_groups WHERE {SEARCH} AND ($1='' OR status::text=$1)),
        results AS (SELECT id,code,name,status,description,revision,
           (SELECT count(*) FROM access_group_members WHERE group_id=g.id AND (expires_at IS NULL OR expires_at>now())) AS members,
           (SELECT count(*) FROM access_group_apps WHERE group_id=g.id AND (expires_at IS NULL OR expires_at>now())) AS apps
          FROM filtered g ORDER BY created_at DESC,id DESC LIMIT $3 OFFSET $4)
        SELECT jsonb_build_object('rows',coalesce((SELECT jsonb_agg(results) FROM results),'[]'),
               'total_pages',((SELECT count(*) FROM filtered)+$3-1)/$3) AS result"),
        [search.status.into(), search.q.trim().into(), size.into(), ((page as i64-1)*size).into()])).await;
    let rows: Value = match result.and_then(|r| r.unwrap().try_get("", "result")) {
        Ok(v) => v,
        Err(e) => return util::dependency_error(e),
    };
    let p = AdminPage::new(&state, jar, admin);
    util::view_response(
        "AccessGroupsView",
        json!({"layout":p.layout,"csrf_token":p.csrf_token,"page":page,"total_pages":rows["total_pages"],"rows":rows["rows"]}),
        p.jar,
    )
}

pub async fn detail(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Query(search): Query<Search>,
) -> Response {
    let page = page_number(search.page);
    let size = DASHBOARD_PAGE_SIZE as i64;
    let relation = if search.kind == "app" {
        "SELECT a.id,a.name,a.code::text AS code,r.granted_at,r.expires_at FROM access_group_apps r JOIN apps a ON a.id=r.app_id WHERE r.group_id=$1"
    } else {
        "SELECT u.id,u.username::text AS name,u.nickname AS code,r.granted_at,r.expires_at FROM access_group_members r JOIN users u ON u.id=r.user_id WHERE r.group_id=$1"
    };
    let result = state.db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        format!("WITH filtered AS (SELECT * FROM ({relation}) x WHERE {SEARCH}),
          results AS (SELECT * FROM filtered ORDER BY granted_at DESC,id DESC LIMIT $3 OFFSET $4)
          SELECT jsonb_build_object('id',id,'name',name,'description',description,'code',code,'status',status,'revision',revision,
            'rows',coalesce((SELECT jsonb_agg(results) FROM results),'[]'),'total_pages',((SELECT count(*) FROM filtered)+$3-1)/$3) AS result
          FROM access_groups WHERE id=$1"),
        [id.into(),search.q.trim().into(),size.into(),((page as i64-1)*size).into()])).await;
    let mut data: Value = match result.and_then(|r| r.map(|v| v.try_get("", "result")).transpose())
    {
        Ok(Some(v)) => v,
        Ok(None) => return util::management_response(Err(ManagementError::Invalid("not_found"))),
        Err(e) => return util::dependency_error(e),
    };
    if data["status"] == "active" {
        match enrollment::policy(&state.db, None).await {
            Ok(policy) => {
                data["invitation_domains"] =
                    json!(policy.invitations_open().then_some(policy.domains))
            }
            Err(e) => return util::management_response(Err(e)),
        }
    }
    let p = AdminPage::new(&state, jar, admin);
    data["layout"] = json!(p.layout);
    data["csrf_token"] = json!(p.csrf_token);
    data["page"] = json!(page);
    util::view_response("AccessGroupDetailView", data, p.jar)
}

pub async fn candidates(
    State(state): State<AppState>,
    Path(group): Path<Uuid>,
    Query(search): Query<Search>,
) -> Response {
    let (sql, identifier) = if search.kind == "app" {
        ("SELECT id,name,code::text AS code FROM apps a WHERE NOT system AND status='active'
           AND NOT EXISTS(SELECT 1 FROM access_group_apps WHERE group_id=$1 AND app_id=a.id AND (expires_at IS NULL OR expires_at>now()))",
         "code")
    } else {
        ("SELECT id,username::text AS name,nickname AS code FROM users u WHERE status='active' AND deleted_at IS NULL
           AND NOT EXISTS(SELECT 1 FROM access_group_members WHERE group_id=$1 AND user_id=u.id AND (expires_at IS NULL OR expires_at>now()))",
         "name")
    };
    let query = format!(
        "SELECT coalesce(jsonb_agg(o),'[]') AS options FROM
        (SELECT * FROM ({sql}) v WHERE {SEARCH}
         ORDER BY (lower({identifier})=lower($2)) DESC,name,id LIMIT 30) o"
    );
    match state
        .db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            query,
            [group.into(), search.q.trim().into()],
        ))
        .await
        .and_then(|r| r.unwrap().try_get::<Value>("", "options"))
    {
        Ok(options) => pero_api_axum::json_ok_with_data(json!({"options":options})),
        Err(e) => util::dependency_error(e),
    }
}
#[derive(Deserialize)]
pub struct Input {
    csrf_token: String,
    change: String,
}
pub async fn save(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    id: Option<Path<Uuid>>,
    Form(form): Form<Input>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return e;
    }
    if let Some(e) = super::members::limit(&state, admin.user.id).await {
        return e;
    }
    let Ok(change) = serde_json::from_str(&form.change) else {
        return pero_api_axum::json_error("invalid_request");
    };
    match access_group::change(&state.db, &admin.actor(&state), id.map(|v| v.0), change).await {
        Ok(data) => pero_api_axum::json_ok_with_data(data),
        Err(e) => util::management_response(Err(e)),
    }
}
