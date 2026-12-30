//! Organization creation quotas govern creation only, never an existing organization's membership.
use crate::service::{ManagementError as Error, administration::permissions};
use sea_orm::{ConnectionTrait, DatabaseConnection, FromQueryResult, TransactionTrait};
use serde::Serialize;
use uuid::Uuid;

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, FromQueryResult, Serialize)]
pub struct TenantPolicy {
    pub enabled: bool,
    pub max_tenants: i32,
    pub tenant_count: i64,
}

#[derive(FromQueryResult)]
struct PolicyRow {
    enabled: bool,
    max_tenants: i32,
}

#[derive(FromQueryResult)]
struct CountRow {
    n: i64,
}

pub async fn read<C: ConnectionTrait>(db: &C, user: Uuid) -> Result<TenantPolicy> {
    TenantPolicy::find_by_statement(crate::db::pg(
        "SELECT COALESCE(p.enabled,false) AS enabled,COALESCE(p.max_tenants,0) AS max_tenants,
                (SELECT count(*)::bigint FROM tenants t
                 WHERE t.created_by=u.id AND t.kind='organization'
                   AND t.status<>'deleted') AS tenant_count
         FROM users u LEFT JOIN tenant_creation_policies p ON p.user_id=u.id
         WHERE u.id=$1 AND u.deleted_at IS NULL",
        [user.into()],
    ))
    .one(db)
    .await?
    .ok_or(Error::Invalid("not_found"))
}

/// Serialize account closure or deactivation with organization creation without
/// treating the creation quota as an organization governance permission.
pub async fn lock_creator_creation<C: ConnectionTrait>(db: &C, user: Uuid) -> Result<()> {
    db.query_one_raw(crate::db::pg(
        "SELECT user_id FROM tenant_creation_policies WHERE user_id=$1 FOR UPDATE",
        [user.into()],
    ))
    .await?;
    Ok(())
}

/// Lock the creator's policy before counting to serialize concurrent creations and quota updates.
pub async fn authorize_create<C: ConnectionTrait>(db: &C, user: Uuid) -> Result<()> {
    let policy = PolicyRow::find_by_statement(crate::db::pg(
        "SELECT enabled,max_tenants FROM tenant_creation_policies WHERE user_id=$1 FOR UPDATE",
        [user.into()],
    ))
    .one(db)
    .await?
    .filter(|p| p.enabled)
    .ok_or(Error::Invalid("tenant_creation_disabled"))?;
    let count = CountRow::find_by_statement(crate::db::pg(
        "SELECT count(*)::bigint AS n FROM tenants
         WHERE created_by=$1 AND kind='organization' AND status<>'deleted'",
        [user.into()],
    ))
    .one(db)
    .await?
    .ok_or(Error::Invalid("not_found"))?;
    if count.n >= i64::from(policy.max_tenants) {
        return Err(Error::Invalid("tenant_creation_limit"));
    }
    Ok(())
}

/// Lowering a quota never deletes, disables or changes any existing organization.
pub async fn update(
    db: &DatabaseConnection,
    actor: &permissions::Actor,
    user: Uuid,
    enabled: bool,
    max_tenants: i32,
) -> Result<()> {
    if max_tenants < 0 {
        return Err(Error::Invalid("invalid_request"));
    }
    let txn = db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    // The policy lock serializes account closure. Audit only a successful upsert.
    let changed = txn
        .execute_raw(crate::db::pg(
            "WITH changed AS (
                 INSERT INTO tenant_creation_policies(user_id,enabled,max_tenants,updated_by)
                 SELECT id,$2,$3,$4 FROM users WHERE id=$1 AND deleted_at IS NULL
                 ON CONFLICT (user_id) DO UPDATE SET
                     enabled=excluded.enabled,max_tenants=excluded.max_tenants,
                     updated_by=excluded.updated_by,updated_at=now()
                 RETURNING user_id,enabled,max_tenants,updated_by
             )
             INSERT INTO audit_events(
                 actor_id,actor_username,action,target,outcome,http_status,details
             )
             SELECT u.id,u.username,'tenant.creation.policy.updated',p.user_id::text,'success',200,
                    jsonb_build_object('enabled',p.enabled,'max_tenants',p.max_tenants)
             FROM changed p JOIN users u ON u.id=p.updated_by",
            [
                user.into(),
                enabled.into(),
                max_tenants.into(),
                actor.session.user_id.into(),
            ],
        ))
        .await?;
    if changed.rows_affected() == 0 {
        return Err(Error::Invalid("not_found"));
    }
    txn.commit().await?;
    Ok(())
}
