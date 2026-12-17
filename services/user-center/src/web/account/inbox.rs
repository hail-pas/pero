use super::{dto::AccountLayout, security::AccountContext};
use crate::{service::ManagementError, state::app::AppState, web::util};
use axum::{
    Form,
    extract::{Query, State},
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use sea_orm::{ConnectionTrait, DbBackend, FromQueryResult, Statement};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

#[derive(Serialize, FromQueryResult)]
struct Message {
    id: Uuid,
    kind: String,
    app_name: Option<String>,
    tenant_name: Option<String>,
    current: bool,
    unread: bool,
    #[serde(with = "time::serde::rfc3339")]
    created_at: time::OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    deadline: Option<time::OffsetDateTime>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Filter {
    archived: bool,
    unread: bool,
    before: Option<Uuid>,
}

pub async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Query(filter): Query<Filter>,
) -> Response {
    // IS TRUE/FALSE keeps the folder expression indexable in both plan modes.
    let folder = if filter.archived {
        "archived IS TRUE"
    } else {
        "archived IS FALSE"
    };
    // IS TRUE/FALSE alone does not tell the planner to skip the folder sort
    // key in ix_inbox_user. Unread pages use ix_inbox_unread instead.
    let (unread, order) = if filter.unread {
        ("AND read_at IS NULL AND current", "id DESC")
    } else {
        ("", "archived,id DESC")
    };
    let mut values = vec![account.user.id.into()];
    let cursor = if let Some(before) = filter.before {
        values.push(before.into());
        "AND id<$2"
    } else {
        ""
    };
    let sql = format!(
        "SELECT id,kind,app_name,tenant_name,current,created_at,deadline,read_at IS NULL AS unread
         FROM account_messages WHERE user_id=$1 AND {folder} {unread} {cursor}
         ORDER BY {order} LIMIT 21"
    );
    let mut rows = match Message::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        sql,
        values,
    ))
    .all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return util::dependency_error(e),
    };
    let more = rows.len() > 20;
    rows.truncate(20);
    // Reusing the result avoids expanding the view's event lookups twice.
    for row in &mut rows {
        row.unread &= row.current;
    }
    let layout = match AccountLayout::from_user(&state.db, &account.user).await {
        Ok(layout) => layout,
        Err(e) => return util::dependency_error(e),
    };
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
    util::view_response(
        "AccountMessagesView",
        json!({ "layout":layout,"csrf_token":csrf_token,"rows":rows,"more":more,"archived":filter.archived,"unread":filter.unread }),
        jar,
    )
}

pub async fn summary(State(state): State<AppState>, jar: CookieJar) -> Response {
    // Polling must never extend the browser session's idle lifetime.
    let user = match crate::web::session::extract_account(&state, &jar, false).await {
        Ok(Some((session, _))) => session.user_id,
        Ok(None) => return axum::http::StatusCode::UNAUTHORIZED.into_response(),
        Err(status) => return status.into_response(),
    };
    let sql = "SELECT count(*) AS total FROM account_messages WHERE user_id=$1 AND read_at IS NULL AND current";
    let result = state
        .db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            [user.into()],
        ))
        .await;
    match result.and_then(|row| {
        row.ok_or(sea_orm::DbErr::RecordNotFound("message count".into()))?
            .try_get::<i64>("", "total")
    }) {
        Ok(total) => pero_api_axum::json_ok_with_data(json!({"unread_count":total})),
        Err(e) => util::dependency_error(e),
    }
}

#[derive(Deserialize)]
pub struct Update {
    csrf_token: String,
    action: String,
    id: Uuid,
}

pub async fn update(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Form(f): Form<Update>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &f.csrf_token, &state) {
        return e;
    }
    let mut values = vec![account.user.id.into(), f.id.into()];
    let sql = match f.action.as_str() {
        "read_all" => {
            "UPDATE inbox_messages m SET read_at=now() FROM account_messages visible
             WHERE m.id=visible.id AND m.user_id=$1 AND visible.user_id=$1
               AND m.id<=$2 AND m.read_at IS NULL AND visible.read_at IS NULL AND visible.current"
        }
        "read" | "archive" | "restore" => {
            values.push(f.action.clone().into());
            "UPDATE inbox_messages SET read_at=COALESCE(read_at,now()),
             archived_at=CASE $3 WHEN 'archive' THEN COALESCE(archived_at,now()) WHEN 'restore' THEN NULL ELSE archived_at END
             WHERE user_id=$1 AND id=$2 AND EXISTS (SELECT 1 FROM account_messages WHERE user_id=$1 AND id=$2)"
        }
        _ => return util::management_response(Err(ManagementError::Invalid("invalid_request"))),
    };
    match state
        .db
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            values,
        ))
        .await
    {
        Ok(r) if r.rows_affected() == 0 && f.action != "read_all" => {
            util::management_response(Err(ManagementError::Invalid("not_found")))
        }
        Ok(_) => pero_api_axum::json_ok(),
        Err(e) => util::dependency_error(e),
    }
}
