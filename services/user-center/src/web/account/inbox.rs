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

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Target {
    Invitation,
    Request,
    Application,
    Sessions,
    Identities,
    Profile,
    Password,
    Security,
}

// Domain separation also binds the confirmation to the account session and cursor.
fn snapshot_key(state: &AppState, session: Uuid, id: Uuid) -> String {
    pero_utils::crypto::hmac_sha256(
        // Older confirmations cannot prove visibility during the upgrade window.
        format!("inbox/read/v2/{session}/{id}").as_bytes(),
        state
            .config
            .sso
            .cookie_signing_secret
            .expose_secret()
            .as_bytes(),
    )
}

#[derive(Deserialize, Serialize)]
struct Snapshot {
    visible: String,
    expires: i64,
}

#[derive(Serialize, FromQueryResult)]
struct Message {
    id: Uuid,
    kind: String,
    #[sea_orm(skip)]
    target: Option<Target>,
    target_id: Option<Uuid>,
    #[serde(skip)]
    snapshot: Option<String>,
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
    let snapshot = if !filter.archived && filter.before.is_none() {
        format!(
            "CASE WHEN row_number() OVER (ORDER BY {order})=1 THEN pg_current_snapshot()::text END"
        )
    } else {
        "NULL::text".to_owned()
    };
    let sql = format!(
        "SELECT id,kind,app_name,tenant_name,current,created_at,deadline,read_at IS NULL AS unread,
                COALESCE(event_id,app_id) AS target_id, {snapshot} AS snapshot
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
    let mut snapshot = None;
    if let Some(first) = rows.first_mut()
        && let Some(visible) = first.snapshot.take()
    {
        let confirmation = Snapshot {
            visible,
            expires: time::OffsetDateTime::now_utc().unix_timestamp() + 3600,
        };
        snapshot = match pero_utils::crypto::encode_signed_json(
            &confirmation,
            snapshot_key(&state, account.session.id, first.id).as_bytes(),
        ) {
            Ok(value) => Some(value),
            Err(e) => return util::dependency_error(e),
        };
    }
    // Reuse the view's decision; stale events are history, not resource handles.
    for row in &mut rows {
        row.target = match row.kind.as_str() {
            "tenant_invitation" => Some(Target::Invitation),
            "app_request_approved"
            | "app_request_rejected"
            | "tenant_app_approved"
            | "tenant_app_rejected" => Some(Target::Request),
            "app_access_expiring" => Some(Target::Application),
            "sessions_revoked" => Some(Target::Sessions),
            "identity_linked" | "identity_unlinked" => Some(Target::Identities),
            "contact_changed" => Some(Target::Profile),
            "password_changed" | "password_reset_completed" | "admin_password_reset" => {
                Some(Target::Password)
            }
            "mfa_enabled" | "mfa_changed" | "mfa_recovery" | "passkey_added"
            | "passkey_removed" => Some(Target::Security),
            _ => None,
        };
        if !row.current || row.target.is_none() {
            row.target = None;
            row.target_id = None;
            row.app_name = None;
            row.tenant_name = None;
            row.deadline = None;
        }
        row.unread &= row.current;
    }
    let layout = match AccountLayout::from_user(&state.db, &account.user).await {
        Ok(layout) => layout,
        Err(e) => return util::dependency_error(e),
    };
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
    util::view_response(
        "AccountMessagesView",
        json!({ "layout":layout,"csrf_token":csrf_token,"rows":rows,"more":more,"archived":filter.archived,"unread":filter.unread,"snapshot":snapshot }),
        jar,
    )
}

pub async fn summary(state: State<AppState>, jar: CookieJar) -> Response {
    match crate::web::session::extract_browser_account(&state, &jar).await {
        Ok(account) => unread_count(state, crate::web::session::BrowserAccount(account)).await,
        Err(status) => status.into_response(),
    }
}

pub(super) async fn unread_count(
    State(state): State<AppState>,
    account: crate::web::session::BrowserAccount,
) -> Response {
    // Polling must never extend the browser session's idle lifetime.
    let user = match account.primary(&state, false).await {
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
        Ok(total) => pero_api_axum::json_ok_with_data(
            json!({"unread_count":total,"inbox_scope": AccountLayout::inbox_scope(user)}),
        ),
        Err(e) => util::dependency_error(e),
    }
}

#[derive(Deserialize)]
pub struct Update {
    csrf_token: String,
    action: String,
    id: Uuid,
    snapshot: Option<String>,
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
    let bulk = matches!(f.action.as_str(), "read_all" | "read_snapshot");
    let sql = match f.action.as_str() {
        "read_all" | "read_snapshot" => {
            let snapshot = if let Some(encoded) = f.snapshot {
                let key = snapshot_key(&state, account.session.id, f.id);
                match pero_utils::crypto::decode_signed_json::<Snapshot>(&encoded, key.as_bytes()) {
                    Ok(s) if s.expires > time::OffsetDateTime::now_utc().unix_timestamp() => {
                        Some(s.visible)
                    }
                    _ => {
                        return util::management_response(Err(ManagementError::Invalid(
                            "invalid_request",
                        )));
                    }
                }
            } else if f.action == "read_all" {
                None
            } else {
                return util::management_response(Err(ManagementError::Invalid("invalid_request")));
            };
            values.push(snapshot.into());
            // Parse the transaction list once, even for generic prepared plans.
            "WITH confirmation AS MATERIALIZED (SELECT $3::text::pg_snapshot AS snap)
             UPDATE inbox_messages m SET read_at=now() FROM account_messages visible, confirmation c
             WHERE m.id=visible.id AND m.user_id=$1 AND visible.user_id=$1
               AND m.id<=$2 AND m.read_at IS NULL AND visible.read_at IS NULL AND visible.current
               AND (c.snap IS NULL OR m.published_xid IS NULL OR pg_visible_in_snapshot(m.published_xid,c.snap))
               AND CASE
                   WHEN c.snap IS NULL THEN true
                   WHEN m.kind IN ('tenant_app_approved','tenant_app_rejected') THEN EXISTS (
                       SELECT 1 FROM tenant_members tm WHERE tm.tenant_id=m.tenant_id AND tm.user_id=$1
                       AND (tm.active_since_xid IS NULL OR pg_visible_in_snapshot(tm.active_since_xid,c.snap))
                   )
                   WHEN m.kind='tenant_invitation' THEN EXISTS (
                       SELECT 1 FROM tenants t WHERE t.id=m.tenant_id
                       AND (t.inbox_visible_xid IS NULL OR pg_visible_in_snapshot(t.inbox_visible_xid,c.snap))
                   )
                   WHEN m.kind='app_access_expiring' THEN EXISTS (
                       SELECT 1 FROM user_app_access u JOIN apps a ON a.id=u.app_id
                       WHERE u.user_id=$1 AND u.app_id=m.app_id
                       AND (a.inbox_visible_xid IS NULL OR pg_visible_in_snapshot(a.inbox_visible_xid,c.snap))
                       AND (u.inbox_visible_xid IS NULL OR pg_visible_in_snapshot(u.inbox_visible_xid,c.snap))
                   )
                   ELSE true END"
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
        Ok(r) if r.rows_affected() == 0 && !bulk => {
            util::management_response(Err(ManagementError::Invalid("not_found")))
        }
        Ok(_) => pero_api_axum::json_ok(),
        Err(e) => util::dependency_error(e),
    }
}
