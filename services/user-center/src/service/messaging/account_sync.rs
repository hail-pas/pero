//! Transactional account change notifications and application-scoped account queries.
use crate::state::app::AppState;
use sea_orm::{ConnectionTrait, DbErr, FromQueryResult, Statement};
use uuid::Uuid;

#[derive(FromQueryResult)]
struct Delivery {
    id: Uuid,
    user_id: Uuid,
    tenant_id: Option<Uuid>,
    kind: String,
    endpoint: String,
    identifier: String,
    created_at: time::OffsetDateTime,
}

pub(crate) async fn deliver_one(state: &AppState) -> Result<bool, DbErr> {
    let lease = Uuid::now_v7();
    deliver(state, lease, super::delivery::Queue::Sync.claim(lease)).await
}

pub(in crate::service) async fn deliver_increment(state: &AppState) -> Result<bool, DbErr> {
    let lease = Uuid::now_v7();
    deliver(state, lease, super::delivery::Queue::claim_increment(lease)).await
}

async fn deliver(state: &AppState, lease: Uuid, claim: Statement) -> Result<bool, DbErr> {
    let job = Delivery::find_by_statement(claim).one(&state.db).await?;
    let Some(job) = job else {
        return Ok(false);
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = serde_json::json!({
        "iss": state.config.oidc.issuer, "aud": job.identifier,
        "sub": job.user_id, "iat": now, "exp": now+super::backchannel::EVENT_TOKEN_TTL_SECONDS, "jti": job.id,
        "event": job.kind, "tenant_id":job.tenant_id, "occurred_at": job.created_at.unix_timestamp(),
    });
    super::delivery::Queue::Sync
        .deliver(state, job.id, lease, &job.endpoint, &claims)
        .await
}

pub fn start(state: AppState) -> tokio::task::JoinHandle<()> {
    // A stalled resync batch must not delay the next incremental poll.
    tokio::spawn(async move {
        tokio::join!(
            super::delivery::poll_queue(state.clone(), "account_sync", 1, async |state| {
                deliver_increment(&state).await
            }),
            super::delivery::poll_queue(state, "account_sync", 3, async |state| {
                deliver_one(&state).await
            }),
        );
    })
}

// Both point lookups and paginated reconciliation use the same account projection.
fn account_select(access: &str) -> String {
    format!(
        r#"
SELECT a.user_id AS id, u.username::text, u.email::text, u.email_verified_at, u.phone::text,
       u.phone_verified_at, u.nickname, u.avatar_url, u.status, u.created_at, u.updated_at,
       u.deleted_at, a.status::text AS membership_status, c.scopes,
       (u.deleted_at IS NULL AND u.status='active' AND a.status='active' AND app.status='active') AS active
FROM users u
JOIN {access} a ON a.user_id=u.id
JOIN apps app ON app.id=a.app_id
JOIN oauth_clients c ON c.app_id=a.app_id
WHERE c.id=$1 AND c.status='active' AND c.type='confidential' AND c.account_sync_enabled AND NOT app.system
"#
    )
}

fn account_projection(row: &sea_orm::QueryResult) -> Result<serde_json::Value, DbErr> {
    let user = crate::db::entity::users::Model::from_query_result(row, "")?;
    let membership: String = row.try_get("", "membership_status")?;
    let active: bool = row.try_get("", "active")?;
    let profile = if active {
        serde_json::to_value(crate::service::oauth2::scope::user_claims(
            &user,
            &row.try_get::<Vec<String>>("", "scopes")?,
        ))
        .expect("user claims contain only JSON primitives")
    } else {
        serde_json::json!({})
    };
    Ok(serde_json::json!({
        "sub": user.id, "active": active,
        "account_status": if user.deleted_at.is_some() { "deleted".to_owned() } else { user.status.to_string() },
        "membership_status": membership, "profile": profile,
    }))
}

/// Read an individual account using the same projection as batch reconciliation.
pub async fn snapshot<C: ConnectionTrait>(
    db: &C,
    client: Uuid,
    user: Uuid,
) -> Result<Option<serde_json::Value>, DbErr> {
    db.query_one_raw(crate::db::pg(
        format!(
            "{} AND u.id=$2",
            account_select("effective_user_app_access")
        ),
        [client.into(), user.into()],
    ))
    .await?
    .as_ref()
    .map(account_projection)
    .transpose()
}

/// Resolve a username only when the same projection is allowed to disclose it.
pub(crate) async fn snapshot_by_username<C: ConnectionTrait>(
    db: &C,
    client: Uuid,
    username: &str,
) -> Result<Option<serde_json::Value>, DbErr> {
    db.query_one_raw(crate::db::pg(
        format!(
            "SELECT * FROM ({} AND u.username=$2::citext) account
             WHERE active AND 'profile'=ANY(scopes)",
            account_select("effective_user_app_access"),
        ),
        [client.into(), username.into()],
    ))
    .await?
    .as_ref()
    .map(account_projection)
    .transpose()
}

pub(crate) const MAX_PAGE_SIZE: u32 = 100;

// A membership hint is useful only if the receiver can retrieve its projection.
// Disabled and removed rows still carry the revocation state.
pub(crate) const MEMBERSHIP_SOURCE: &str =
    "SELECT true FROM tenant_members m JOIN user_app_access a USING (user_id)
     WHERE a.app_id=h.app_id AND m.tenant_id=h.tenant_id AND m.user_id=h.user_id";

/// Keyset-paginated account reconciliation in one query rather than one per user.
pub(crate) async fn page<C: ConnectionTrait>(
    db: &C,
    client: &crate::db::entity::oauth_clients::Model,
    after: Option<Uuid>,
    active: Option<bool>,
    search: Option<&str>,
    limit: u32,
) -> Result<(Vec<serde_json::Value>, Option<Uuid>), DbErr> {
    let limit = limit as usize;
    let mut values = vec![
        client.id.into(),
        client.app_id.into(),
        ((limit + 1) as i64).into(),
    ];
    let (access_cursor, user_cursor) = if let Some(after) = after {
        values.push(after.into());
        ("AND user_id>$4", "AND u.id>$4")
    } else {
        ("", "")
    };
    // User and app foreign keys make it safe to take unfiltered pages before joining.
    let access_limit = if active.is_none() && search.is_none() {
        "ORDER BY user_id LIMIT $3"
    } else {
        ""
    };
    let select = account_select("account_access");
    let mut sql = format!(
        "WITH account_access AS (SELECT user_id, app_id, status
            FROM effective_user_app_access WHERE app_id=$2 {access_cursor} {access_limit})
         SELECT * FROM ({select} {user_cursor}) account WHERE true"
    );
    if let Some(active) = active {
        values.push(active.into());
        sql.push_str(&format!(" AND active=${}", values.len()));
    }
    if let Some(search) = search {
        values.push(search.into());
        let param = values.len();
        sql.push_str(&format!(
            " AND active AND 'profile'=ANY(scopes)
              AND (starts_with(lower(username), lower(${param}))
                   OR starts_with(lower(nickname), lower(${param})))"
        ));
    }
    sql.push_str(" ORDER BY id LIMIT $3");
    let mut rows = db.query_all_raw(crate::db::pg(sql, values)).await?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let next = rows
        .last()
        .filter(|_| more)
        .map(|row| row.try_get::<Uuid>("", "id"))
        .transpose()?;
    let accounts = rows
        .iter()
        .map(account_projection)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((accounts, next))
}
