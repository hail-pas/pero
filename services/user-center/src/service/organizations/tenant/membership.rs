//! Rosters, role changes, capacity and owner continuity.
use super::{Actor, Error, Result, audit, exec, get, governance};
use crate::service::administration::admin;
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, FromQueryResult, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(FromQueryResult, Serialize)]
pub struct Member {
    pub user_id: Uuid,
    pub username: String,
    pub name: String,
    pub role: String,
    pub status: String,
}

/// Membership is checked before exposing the organization roster.
pub async fn members<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    id: Uuid,
    input: &MemberFilter,
) -> Result<Members> {
    if get(db, user, id).await?.kind != "organization" {
        return Err(Error::Invalid("forbidden"));
    }
    list_members(db, id, input).await
}

#[derive(Default, Deserialize)]
pub struct MemberFilter {
    pub member_page: Option<u64>,
    pub email_page: Option<u64>,
    pub member_q: Option<String>,
}
#[derive(Default, Serialize)]
pub struct Members {
    pub rows: Vec<Member>,
    pub total: i64,
    pub page: u64,
    pub total_pages: u64,
    pub q: String,
}

const MEMBER_PAGE_SIZE: i64 = 20;
const FILTERED_MEMBERS: &str = "FROM tenant_members m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=$1 AND m.status='active' AND ($2='' OR u.username::text ILIKE '%'||$2||'%' OR u.nickname ILIKE '%'||$2||'%')";

/// Shared roster query; callers must authorize access to the organization first.
pub async fn list_members<C: ConnectionTrait>(
    db: &C,
    tenant: Uuid,
    input: &MemberFilter,
) -> Result<Members> {
    let page = crate::config::page_number(input.member_page);
    let q = input
        .member_q
        .as_deref()
        .unwrap_or("")
        .trim()
        .chars()
        .take(100)
        .collect::<String>();
    let count_query = if q.is_empty() {
        crate::db::pg(
            "SELECT count(*)::bigint AS n FROM tenant_members WHERE tenant_id=$1 AND status='active'",
            [tenant.into()],
        )
    } else {
        crate::db::pg(
            format!("SELECT count(*)::bigint AS n {FILTERED_MEMBERS}"),
            [tenant.into(), q.as_str().into()],
        )
    };
    let total: i64 = db
        .query_one_raw(count_query)
        .await?
        .ok_or(Error::Invalid("not_found"))?
        .try_get("", "n")?;
    let total_pages = (total.max(0) as u64).div_ceil(MEMBER_PAGE_SIZE as u64);
    let page = page.min(total_pages.max(1));
    let offset = (page as i64 - 1) * MEMBER_PAGE_SIZE;
    let sql = format!(
        "SELECT m.user_id,u.username::text,COALESCE(u.nickname,u.username::text) AS name,
                m.role,m.status {FILTERED_MEMBERS}
         ORDER BY (m.role='owner') DESC,m.joined_at,m.user_id LIMIT $3 OFFSET $4"
    );
    let rows = Member::find_by_statement(crate::db::pg(
        sql,
        [
            tenant.into(),
            q.as_str().into(),
            MEMBER_PAGE_SIZE.into(),
            offset.into(),
        ],
    ))
    .all(db)
    .await?;
    Ok(Members {
        rows,
        total,
        page,
        total_pages,
        q,
    })
}

/// Serialize account deactivation with owner changes so no organization loses
/// its last active owner. The caller locks the user's creation policy first.
pub(in crate::service) async fn ensure_other_active_owner(
    db: &sea_orm::DatabaseTransaction,
    user: Uuid,
) -> Result<()> {
    db.query_all_raw(crate::db::pg(
        "SELECT t.id FROM tenants t JOIN tenant_members m ON m.tenant_id=t.id
         WHERE m.user_id=$1 AND m.role='owner' AND m.status='active'
           AND t.kind='organization' AND t.status<>'deleted' ORDER BY t.id FOR UPDATE OF t",
        [user.into()],
    ))
    .await?;
    ensure_successors(db, user, None).await
}

/// Caller has locked the affected organizations in ID order.
pub(in crate::service) async fn ensure_successors(
    db: &DatabaseTransaction,
    user: Uuid,
    tenants: Option<&[Uuid]>,
) -> Result<()> {
    let orphaned = db
        .query_one_raw(crate::db::pg("SELECT 1 FROM tenant_members m JOIN tenants t ON t.id=m.tenant_id
             WHERE m.user_id=$1 AND m.role='owner' AND m.status='active'
               AND t.kind='organization' AND t.status<>'deleted' AND ($2::uuid[] IS NULL OR t.id=ANY($2))
               AND NOT EXISTS (SELECT 1 FROM tenant_members o JOIN users u ON u.id=o.user_id
                 WHERE o.tenant_id=m.tenant_id AND o.user_id<>$1 AND o.role='owner'
                   AND o.status='active' AND u.status='active' AND u.deleted_at IS NULL) LIMIT 1",
            [user.into(), tenants.map(<[Uuid]>::to_vec).into()],
        ))
        .await?;
    if orphaned.is_some() {
        return Err(Error::Invalid("last_tenant_owner"));
    }
    Ok(())
}

pub async fn update_member(
    db: &DatabaseConnection,
    actor: Actor<'_>,
    tenant: Uuid,
    target: Uuid,
    action: &str,
) -> Result<()> {
    if !matches!(action, "owner" | "admin" | "member" | "remove") {
        return Err(Error::Invalid("invalid_request"));
    }
    let txn = db.begin().await?;
    if action == "owner" {
        // Serialize new owners with account deactivation/closure, which only
        // locks organizations the target already owns.
        admin::lock_policy(&txn).await?;
    } else {
        // Demotions revoke organization enrollments. Serialize that transition
        // with verification, review and credential delivery.
        admin::read_lock_policy(&txn).await?;
    }
    let actor = actor.authorize(&txn, Some(tenant)).await?.id;
    let actor_role = if action == "remove" && actor == target {
        let space = get(&txn, actor, tenant).await?;
        if space.kind != "organization" {
            return Err(Error::Invalid("forbidden"));
        }
        space.role
    } else {
        governance(&txn, actor, tenant).await?.role
    };
    let current = txn
        .query_one_raw(crate::db::pg(
            "SELECT role,status FROM tenant_members WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE",
            [tenant.into(), target.into()],
        ))
        .await?
        .ok_or(Error::Invalid("not_found"))?;
    let role: String = current.try_get("", "role")?;
    let status: String = current.try_get("", "status")?;
    if status != "active"
        || (role == "owner" && actor_role != "owner")
        || (action == "owner" && actor_role != "owner")
        || (actor != target && actor_role == "admin" && (role != "member" || action != "remove"))
        || (actor == target && action != "remove" && actor_role != "owner")
    {
        return Err(Error::Invalid("forbidden"));
    }
    if action == "owner" {
        let active = txn
            .query_one_raw(crate::db::pg(
                "SELECT 1 FROM users WHERE id=$1 AND status='active' AND deleted_at IS NULL",
                [target.into()],
            ))
            .await?
            .is_some();
        if !active {
            return Err(Error::Invalid("not_found"));
        }
    }
    if role == "owner" && action != "owner" {
        ensure_successors(&txn, target, Some(&[tenant])).await?;
    }
    if action == "remove" {
        remove_memberships(&txn, &[tenant], target).await?;
    } else {
        exec(
            &txn,
            "UPDATE tenant_members SET role=$3,auth_version=auth_version+1,updated_at=now() WHERE tenant_id=$1 AND user_id=$2 AND role<>$3",
            vec![tenant.into(), target.into(), action.into()],
        )
        .await?;
    }
    // An invitation loses its authority when its issuer loses the corresponding role.
    if matches!(role.as_str(), "owner" | "admin")
        && role != action
        && !matches!(action, "owner" | "remove")
    {
        exec(
            &txn,
            "UPDATE tenant_invitations SET status='revoked'
             WHERE tenant_id=$1 AND invited_by=$2 AND status='pending' AND (role='admin' OR $3)",
            vec![tenant.into(), target.into(), (action != "admin").into()],
        )
        .await?;
    }
    audit(
        &txn,
        actor,
        &format!("tenant.member.{action}"),
        &format!("{tenant}/{target}"),
    )
    .await?;
    txn.commit().await?;
    Ok(())
}

/// Caller has verified authority and owner continuity and locked the tenants.
pub(in crate::service) async fn remove_memberships(
    txn: &DatabaseTransaction,
    tenants: &[Uuid],
    target: Uuid,
) -> Result<()> {
    let changed = txn.execute_raw(crate::db::pg("UPDATE tenant_members m SET status='removed',auth_version=m.auth_version+1,updated_at=now()
         FROM tenants t WHERE m.tenant_id=t.id AND t.kind='organization' AND t.status<>'deleted'
           AND m.tenant_id=ANY($1) AND m.user_id=$2 AND m.status='active'",
        [tenants.to_vec().into(), target.into()],
    )).await?;
    if changed.rows_affected() != tenants.len() as u64 {
        return Err(Error::Invalid("forbidden"));
    }
    for sql in [
        "UPDATE tenant_invitations SET status='revoked'
         WHERE tenant_id=ANY($1) AND (invitee_id=$2 OR invited_by=$2) AND status='pending'",
        "UPDATE refresh_tokens SET revoked_at=now(),revoke_reason='tenant_member_removed'
         WHERE tenant_id=ANY($1) AND user_id=$2 AND revoked_at IS NULL",
        "DELETE FROM authorization_codes WHERE tenant_id=ANY($1) AND user_id=$2 AND consumed_at IS NULL",
    ] {
        exec(txn, sql, vec![tenants.to_vec().into(), target.into()]).await?;
    }
    Ok(())
}

pub async fn leave(db: &DatabaseConnection, actor: Actor<'_>, tenant: Uuid) -> Result<()> {
    update_member(db, actor, tenant, actor.user_id(), "remove").await
}

pub(in crate::service) async fn join_member(
    txn: &DatabaseTransaction,
    tenant: Uuid,
    user: Uuid,
    role: &str,
) -> Result<()> {
    let joined = txn.query_one_raw(crate::db::pg("SELECT user_id FROM tenant_members WHERE tenant_id=$1 AND user_id=$2 AND status='active'",
        [tenant.into(), user.into()],
    )).await?.is_some();
    if !joined {
        if !can_invite(txn, tenant).await? {
            return Err(Error::Invalid("tenant_member_limit"));
        }
        exec(txn,"INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,$3) ON CONFLICT(tenant_id,user_id) DO UPDATE SET role=EXCLUDED.role,status='active',auth_version=tenant_members.auth_version+1,updated_at=now()",vec![tenant.into(),user.into(),role.into()]).await?;
    }
    Ok(())
}

/// Checks organization membership capacity; callers performing admission hold the tenant row lock.
pub async fn can_invite<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<bool> {
    Ok(membership_capacity(db, id).await?.1)
}

pub async fn membership_capacity<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<(i64, bool)> {
    let row = db
        .query_one_raw(crate::db::pg(
            "SELECT t.status,t.max_members,
                    (SELECT count(*)::bigint FROM tenant_members m
                     WHERE m.tenant_id=t.id AND m.status='active') AS member_count
             FROM tenants t WHERE t.id=$1 AND t.kind='organization'",
            [id.into()],
        ))
        .await?
        .ok_or(Error::Invalid("not_found"))?;
    let status: String = row.try_get("", "status")?;
    let max_members: i32 = row.try_get("", "max_members")?;
    let member_count: i64 = row.try_get("", "member_count")?;
    Ok((
        member_count,
        status == "active" && member_count < i64::from(max_members),
    ))
}
