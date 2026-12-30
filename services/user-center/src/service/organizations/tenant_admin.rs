//! Platform-only organization governance; never administer business resources here.
use crate::{
    config::DASHBOARD_PAGE_SIZE,
    service::{
        ManagementError as Error,
        administration::permissions,
        organizations::{tenant::audit, tenant_application::lock_restricted_app},
    },
};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, FromQueryResult,
    Statement, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
type Result<T> = std::result::Result<T, Error>;

#[derive(Default, Deserialize)]
pub struct Filter {
    pub page: Option<u64>,
    pub pending_page: Option<u64>,
    pub q: Option<String>,
    pub status: Option<String>,
}
#[derive(FromQueryResult, Serialize)]
pub struct Summary {
    pub id: Uuid,
    pub name: String,
    pub slug: Option<String>,
    pub status: String,
    pub platform_suspended: bool,
    pub created_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: time::OffsetDateTime,
    pub max_members: i32,
    pub members: i64,
    pub owner_name: Option<String>,
}
#[derive(Serialize)]
pub struct Listing {
    pub rows: Vec<Summary>,
    pub page: u64,
    pub total_pages: u64,
    pub q: String,
    pub status: String,
}
const SELECT: &str = "SELECT t.id,t.name,t.slug::text,t.status,t.platform_suspended,t.created_by,t.created_at,t.max_members,(SELECT count(*)::bigint FROM tenant_members m WHERE m.tenant_id=t.id AND m.status='active') AS members,(SELECT u.username::text FROM tenant_members m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=t.id AND m.role='owner' AND m.status='active' AND u.deleted_at IS NULL ORDER BY m.joined_at LIMIT 1) AS owner_name FROM tenants t WHERE t.kind='organization'";
pub async fn list<C: ConnectionTrait>(db: &C, input: &Filter) -> Result<Listing> {
    let page = crate::config::page_number(input.page);
    let q = input
        .q
        .as_deref()
        .unwrap_or("")
        .trim()
        .chars()
        .take(100)
        .collect::<String>();
    let status = input
        .status
        .as_deref()
        .filter(|s| matches!(*s, "active" | "disabled" | "deleted"))
        .unwrap_or("")
        .to_owned();
    let clause = " AND ($1='' OR t.name ILIKE '%'||$1||'%' OR t.slug::text ILIKE '%'||$1||'%') AND ($2='' OR t.status=$2)";
    let total:i64=db.query_one_raw(crate::db::pg(format!("SELECT count(*)::bigint AS total FROM tenants t WHERE t.kind='organization'{clause}"),
        [q.clone().into(),status.clone().into()])).await?.ok_or(Error::Invalid("not_found"))?.try_get("","total")?;
    let rows = Summary::find_by_statement(crate::db::pg(
        format!("{SELECT}{clause} ORDER BY t.created_at DESC,t.id DESC LIMIT 20 OFFSET $3"),
        [
            q.clone().into(),
            status.clone().into(),
            (((page - 1) * 20) as i64).into(),
        ],
    ))
    .all(db)
    .await?;
    Ok(Listing {
        rows,
        page,
        total_pages: (total.max(0) as u64).div_ceil(20),
        q,
        status,
    })
}
pub async fn get<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Summary> {
    Summary::find_by_statement(crate::db::pg(format!("{SELECT} AND t.id=$1"), [id.into()]))
        .one(db)
        .await?
        .ok_or(Error::Invalid("not_found"))
}
pub async fn set_limit(
    db: &DatabaseConnection,
    actor: &permissions::Actor,
    tenant: Uuid,
    max_members: i32,
) -> Result<()> {
    if !(1..=100_000).contains(&max_members) {
        return Err(Error::Invalid("invalid_member_limit"));
    }
    let txn = db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    let changed = txn
        .execute_raw(crate::db::pg(
            "UPDATE tenants SET max_members=$2,updated_at=now()
             WHERE id=$1 AND kind='organization' AND status<>'deleted' AND max_members<>$2",
            [tenant.into(), max_members.into()],
        ))
        .await?
        .rows_affected();
    if changed == 0 && get(&txn, tenant).await?.status == "deleted" {
        return Err(Error::Invalid("not_found"));
    }
    audit(
        &txn,
        actor.session.user_id,
        "tenant.member_limit.updated",
        &tenant.to_string(),
    )
    .await?;
    txn.commit().await?;
    Ok(())
}
pub async fn promote_owner(
    db: &DatabaseConnection,
    actor: &permissions::Actor,
    tenant: Uuid,
    user: Uuid,
) -> Result<()> {
    let txn = db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    txn.query_one_raw(crate::db::pg(
        "SELECT id FROM tenants
         WHERE id=$1 AND kind='organization' AND status<>'deleted' FOR UPDATE",
        [tenant.into()],
    ))
    .await?
    .ok_or(Error::Invalid("not_found"))?;
    let changed = txn
        .execute_raw(crate::db::pg(
            "UPDATE tenant_members m SET role='owner',auth_version=auth_version+1,updated_at=now()
             FROM users u
             WHERE m.tenant_id=$1 AND m.user_id=$2
               AND u.id=m.user_id AND u.status='active' AND u.deleted_at IS NULL AND m.status='active'
               AND m.role<>'owner'",
            [tenant.into(), user.into()],
        ))
        .await?
        .rows_affected();
    if changed == 0
        && txn
            .query_one_raw(crate::db::pg(
                "SELECT 1 FROM tenant_members m JOIN users u ON u.id=m.user_id
                 WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.status='active' AND m.role='owner'
                   AND u.status='active' AND u.deleted_at IS NULL",
                [tenant.into(), user.into()],
            ))
            .await?
            .is_none()
    {
        return Err(Error::Invalid("not_found"));
    }
    audit(
        &txn,
        actor.session.user_id,
        "tenant.owner.recovered",
        &format!("{tenant}/{user}"),
    )
    .await?;
    txn.commit().await?;
    Ok(())
}
#[derive(FromQueryResult, Serialize)]
pub struct AppAccess {
    pub id: Uuid,
    pub name: String,
    pub code: String,
    pub status: String,
    pub organization_access: String,
    pub granted: bool,
    pub request_status: Option<String>,
    pub request_id: Option<Uuid>,
    pub request_note: Option<String>,
    pub reason: Option<String>,
}
const ORGANIZATION_APPS: &str =
    "SELECT a.id, a.name, a.code::text, a.status::text, a.organization_access,
            EXISTS (SELECT 1 FROM tenant_app_grants g WHERE g.tenant_id=$1 AND g.app_id=a.id) AS granted,
            r.status AS request_status, r.request_id, r.request_note, r.reason
     FROM apps a LEFT JOIN tenant_app_requests r ON r.tenant_id=$1 AND r.app_id=a.id
     WHERE NOT a.system AND a.tenant_mode IN ('organization','both')";

pub async fn apps<C: ConnectionTrait>(db: &C, tenant: Uuid) -> Result<Vec<AppAccess>> {
    Ok(AppAccess::find_by_statement(crate::db::pg(
        format!("{ORGANIZATION_APPS} ORDER BY a.name,a.id"),
        [tenant.into()],
    ))
    .all(db)
    .await?)
}

#[derive(FromQueryResult, Serialize)]
pub(crate) struct AdminApp {
    #[serde(flatten)]
    #[sea_orm(nested)]
    app: AppAccess,
    clients: i64,
    sessions: i64,
}

// Read grant state and its impact in the same snapshot. Counts are only
// available to platform administrators, never the organization owner view.
pub(crate) async fn admin_apps<C: ConnectionTrait>(db: &C, tenant: Uuid) -> Result<Vec<AdminApp>> {
    Ok(AdminApp::find_by_statement(crate::db::pg(
        format!(
            "WITH active_sessions AS (
            SELECT client_id, count(*) AS n FROM client_sessions
            WHERE tenant_id=$1 AND revoked_at IS NULL GROUP BY client_id
        ), impact AS (
            SELECT c.app_id, count(*) AS clients, sum(s.n)::bigint AS sessions
            FROM oauth_clients c LEFT JOIN active_sessions s ON s.client_id=c.id
            WHERE c.purpose='user' GROUP BY c.app_id
        )
        SELECT a.*, COALESCE(i.clients,0) AS clients, COALESCE(i.sessions,0) AS sessions
        FROM ({ORGANIZATION_APPS}) a LEFT JOIN impact i ON i.app_id=a.id
        ORDER BY a.name,a.id"
        ),
        [tenant.into()],
    ))
    .all(db)
    .await?)
}

async fn lock_organization_for_app(
    txn: &DatabaseTransaction,
    tenant: Uuid,
    require_active: bool,
) -> Result<()> {
    txn.query_one_raw(crate::db::pg(
        "SELECT id FROM tenants WHERE id=$1 AND kind='organization' AND status<>'deleted'
         AND (NOT $2 OR status='active') FOR UPDATE",
        [tenant.into(), require_active.into()],
    ))
    .await?
    .ok_or(Error::Invalid("not_found"))?;
    Ok(())
}

/// Organizational admission is independent of the user's application grant.
pub async fn set_app_grant(
    db: &DatabaseConnection,
    actor: &permissions::Actor,
    tenant: Uuid,
    app: Uuid,
    allow: bool,
) -> Result<()> {
    let txn = db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    lock_restricted_app(&txn, app, allow).await?;
    lock_organization_for_app(&txn, tenant, allow).await?;
    set_app_grant_locked(&txn, tenant, app, allow).await?;
    if allow {
        txn.execute_raw(crate::db::pg(
            "UPDATE tenant_app_requests
             SET status='approved',reviewed_by=$3,reviewed_at=now(),updated_at=now()
             WHERE tenant_id=$1 AND app_id=$2 AND status='pending'",
            [tenant.into(), app.into(), actor.session.user_id.into()],
        ))
        .await?;
    }
    audit(
        &txn,
        actor.session.user_id,
        if allow {
            "tenant.app.granted"
        } else {
            "tenant.app.revoked"
        },
        &format!("{tenant}/{app}"),
    )
    .await?;
    txn.commit().await?;
    Ok(())
}

/// Called only after the caller locks app (shared) then organization (exclusive).
async fn set_app_grant_locked(
    txn: &DatabaseTransaction,
    tenant: Uuid,
    app: Uuid,
    allow: bool,
) -> Result<()> {
    txn.execute_raw(crate::db::pg(
        "SELECT pero_change_tenant_app_grant($1,$2,$3)",
        [tenant.into(), app.into(), allow.into()],
    ))
    .await?;
    // A later revocation must not revive an earlier suggestion.
    if allow {
        crate::service::authentication::security::execute(
            txn,
            "DELETE FROM inbox_messages WHERE kind='tenant_app_suggested' AND tenant_id=$1 AND app_id=$2",
            vec![tenant.into(), app.into()],
        ).await?;
    }
    Ok(())
}

pub async fn review_app_request(
    db: &DatabaseConnection,
    actor: &permissions::Actor,
    tenant: Uuid,
    app: Uuid,
    request_id: Uuid,
    approve: bool,
    reason: &str,
) -> Result<()> {
    if reason.chars().count() > 500 {
        return Err(Error::Invalid("invalid_request"));
    }
    let txn = db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    lock_restricted_app(&txn, app, approve).await?;
    lock_organization_for_app(&txn, tenant, approve).await?;
    let status = if approve { "approved" } else { "rejected" };
    let updated = txn
        .execute_raw(crate::db::pg(
            "UPDATE tenant_app_requests
             SET status=$4, reviewed_by=$5, reviewed_at=now(), updated_at=now(), reason=$6
             WHERE tenant_id=$1 AND app_id=$2 AND request_id=$3 AND status='pending'",
            [
                tenant.into(),
                app.into(),
                request_id.into(),
                status.into(),
                actor.session.user_id.into(),
                reason.trim().into(),
            ],
        ))
        .await?;
    if updated.rows_affected() == 0 {
        return Err(Error::Invalid("request_not_pending"));
    }
    if approve {
        set_app_grant_locked(&txn, tenant, app, true).await?;
    }
    audit(
        &txn,
        actor.session.user_id,
        if approve {
            "tenant.app.approved"
        } else {
            "tenant.app.rejected"
        },
        &format!("{tenant}/{app}"),
    )
    .await?;
    txn.commit().await?;
    Ok(())
}

#[derive(FromQueryResult, Serialize)]
pub struct PendingAppRequest {
    pub tenant_id: Uuid,
    pub tenant_name: String,
    pub tenant_status: String,
    pub app_id: Uuid,
    pub app_name: String,
    pub app_status: String,
    pub requested_by: String,
}

pub(in crate::service) const PENDING_APP_REQUESTS: &str = "r.status='pending'";

pub async fn pending_app_request_count<C: ConnectionTrait>(db: &C) -> Result<i64> {
    let row = db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            format!(
                "SELECT count(*) AS total FROM tenant_app_requests r WHERE {PENDING_APP_REQUESTS}"
            ),
        ))
        .await?
        .ok_or(Error::Invalid("not_found"))?;
    Ok(row.try_get("", "total")?)
}

pub async fn pending_app_requests<C: ConnectionTrait>(
    db: &C,
    page: u64,
) -> Result<Vec<PendingAppRequest>> {
    Ok(PendingAppRequest::find_by_statement(crate::db::pg(
        format!(
            "SELECT r.tenant_id, t.name AS tenant_name, t.status AS tenant_status,
                    r.app_id, a.name AS app_name, a.status::text AS app_status,
                    u.username::text AS requested_by
             FROM tenant_app_requests r JOIN tenants t ON t.id=r.tenant_id
             JOIN apps a ON a.id=r.app_id JOIN users u ON u.id=r.requested_by
             WHERE {PENDING_APP_REQUESTS}
             ORDER BY r.updated_at, r.tenant_id, r.app_id LIMIT $1 OFFSET $2"
        ),
        [
            (DASHBOARD_PAGE_SIZE as i64).into(),
            (((page - 1) * DASHBOARD_PAGE_SIZE) as i64).into(),
        ],
    ))
    .all(db)
    .await?)
}
