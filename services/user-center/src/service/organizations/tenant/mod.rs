//! Organization lifecycle and shared policy locks.
use crate::service::{
    ManagementError as Error,
    administration::{admin, permissions},
};
mod actor;
mod invitation;
mod membership;

pub use actor::Actor;
pub(crate) use invitation::limit_suggestions;
pub use invitation::{
    Invitation, InviteDetail, Invitee, ReceivedInvitation, accept_invitation, finalize_invitation,
    invitation_progress, invitations, invite, received_invitations, revoke_invite, search_invitees,
};
pub(in crate::service) use invitation::{invitation_authority, limit_invitation};
pub use membership::{
    Member, MemberFilter, Members, can_invite, leave, list_members, members, membership_capacity,
    update_member,
};
pub(in crate::service) use membership::{
    ensure_other_active_owner, ensure_successors, join_member, remove_memberships,
};

use actor::authorize_delegation;
use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr, FromQueryResult, TransactionTrait};
use serde::Serialize;
use uuid::Uuid;

type Result<T> = std::result::Result<T, Error>;

#[derive(FromQueryResult, Serialize)]
pub struct Tenant {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub slug: Option<String>,
    pub status: String,
    pub platform_suspended: bool,
    pub role: String,
    pub max_members: i32,
}

async fn exec<C: ConnectionTrait>(
    db: &C,
    sql: &str,
    args: Vec<sea_orm::Value>,
) -> std::result::Result<u64, DbErr> {
    Ok(db
        .execute_raw(crate::db::pg(sql, args))
        .await?
        .rows_affected())
}
pub(in crate::service) async fn audit<C: ConnectionTrait>(
    db: &C,
    actor: Uuid,
    action: &str,
    target: &str,
) -> std::result::Result<(), DbErr> {
    exec(
        db,
        "INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status) SELECT id,username,$2,$3,'success',200 FROM users WHERE id=$1",
        vec![actor.into(), action.into(), target.into()],
    )
    .await?;
    Ok(())
}

const USER_TENANTS: &str =
    "SELECT t.id,t.kind,t.name,t.slug::text,t.status,t.platform_suspended,m.role,t.max_members
     FROM tenants t JOIN tenant_members m ON m.tenant_id=t.id
     WHERE m.user_id=$1 AND m.status='active' AND t.status<>'deleted'";

pub async fn list<C: ConnectionTrait>(db: &C, user: Uuid) -> Result<Vec<Tenant>> {
    let sql = format!("{USER_TENANTS} ORDER BY (t.kind='personal') DESC,t.name,t.id");
    Ok(Tenant::find_by_statement(crate::db::pg(sql, [user.into()]))
        .all(db)
        .await?)
}

pub async fn get<C: ConnectionTrait>(db: &C, user: Uuid, id: Uuid) -> Result<Tenant> {
    Tenant::find_by_statement(crate::db::pg(
        format!("{USER_TENANTS} AND t.id=$2"),
        [user.into(), id.into()],
    ))
    .one(db)
    .await?
    .ok_or(Error::Invalid("not_found"))
}

pub(in crate::service) async fn governance<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    id: Uuid,
) -> Result<Tenant> {
    let t = get(db, user, id).await?;
    if t.kind != "organization" || !matches!(t.role.as_str(), "owner" | "admin") {
        return Err(Error::Invalid("forbidden"));
    }
    Ok(t)
}

/// Governance mutations lock the organization before checking roles. This prevents
/// a concurrent removal or demotion from authorizing a later privileged write.
pub(in crate::service) async fn lock_organization<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
) -> Result<()> {
    db.query_one_raw(crate::db::pg("SELECT id FROM tenants WHERE id=$1 AND kind='organization' AND status<>'deleted' FOR UPDATE",
        [id.into()],
    ))
    .await?
    .ok_or(Error::Invalid("not_found"))?;
    Ok(())
}

pub async fn create(
    db: &DatabaseConnection,
    actor: Actor<'_>,
    name: &str,
    slug: &str,
) -> Result<Uuid> {
    let name = name.trim();
    let slug = slug.trim().to_lowercase();
    if name.is_empty()
        || name.chars().count() > 100
        || slug.len() < 3
        || slug.len() > 64
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Error::Invalid("invalid_request"));
    }
    let txn = db.begin().await?;
    // Membership and application admission both populate tenant application history.
    admin::lock_policy(&txn).await?;
    super::tenant_policy::authorize_create(&txn, actor.user_id()).await?;
    let user = actor.authorize(&txn, None).await?;
    if user.email_verified_at.is_none() && user.phone_verified_at.is_none() {
        return Err(Error::Invalid("tenant_verified_contact_required"));
    }
    let user = user.id;
    let row = txn
        .query_one_raw(crate::db::pg("INSERT INTO tenants(kind,name,slug,created_by) VALUES('organization',$1,$2,$3) RETURNING id",
            [name.into(), slug.into(), user.into()],
        ))
        .await
        .map_err(|error| {
            if crate::db::error::is_unique_violation(&error) {
                Error::Invalid("tenant_slug_exists")
            } else {
                error.into()
            }
        })?
        .ok_or(Error::Invalid("update_failed"))?;
    let id: Uuid = row.try_get("", "id")?;
    exec(
        &txn,
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'owner')",
        vec![id.into(), user.into()],
    )
    .await?;
    audit(&txn, user, "tenant.created", &id.to_string()).await?;
    txn.commit().await?;
    Ok(id)
}
pub async fn rename(db: &DatabaseConnection, actor: Actor<'_>, id: Uuid, name: &str) -> Result<()> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(Error::Invalid("invalid_request"));
    }
    let txn = db.begin().await?;
    let user = actor.authorize(&txn, Some(id)).await?.id;
    if governance(&txn, user, id).await?.role != "owner" {
        return Err(Error::Invalid("forbidden"));
    }
    exec(
        &txn,
        "UPDATE tenants SET name=$2,updated_at=now() WHERE id=$1 AND kind='organization'",
        vec![id.into(), name.into()],
    )
    .await?;
    audit(&txn, user, "tenant.renamed", &id.to_string()).await?;
    txn.commit().await?;
    Ok(())
}

pub async fn set_status(
    db: &DatabaseConnection,
    actor: Actor<'_>,
    tenant: Uuid,
    status: &str,
) -> Result<()> {
    validate_status(status)?;
    let txn = db.begin().await?;
    // Serialize activation and its history trigger with application admission.
    admin::lock_policy(&txn).await?;
    let user = match actor {
        Actor::Delegated(access, config) => {
            // A disabled organization can only be recovered with a personal-workspace token.
            let (user, _) =
                authorize_delegation(&txn, access, config, Some(tenant), status == "active")
                    .await?;
            user
        }
        Actor::Account(..) => actor.authorize(&txn, Some(tenant)).await?,
    }
    .id;
    let space = get(&txn, user, tenant).await?;
    if space.role != "owner"
        || matches!(actor, Actor::Delegated(access, _)
            if access.tenant.as_ref().map(|space| space.tenant_id) != Some(tenant)
                && space.status != "disabled")
    {
        return Err(Error::Invalid("forbidden"));
    }
    if status == "active" && space.platform_suspended {
        return Err(Error::Invalid("tenant_platform_suspended"));
    }
    apply_status(&txn, user, tenant, status, false).await?;
    txn.commit().await?;
    Ok(())
}

/// The platform super administrator can suspend or recover an organization.
pub async fn set_status_admin(
    db: &DatabaseConnection,
    actor: &permissions::Actor,
    tenant: Uuid,
    status: &str,
) -> Result<()> {
    validate_status(status)?;
    let txn = db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    lock_organization(&txn, tenant).await?;
    apply_status(&txn, actor.session.user_id, tenant, status, true).await?;
    txn.commit().await?;
    Ok(())
}

fn validate_status(status: &str) -> Result<()> {
    if !matches!(status, "active" | "disabled") {
        return Err(Error::Invalid("invalid_tenant_status"));
    }
    Ok(())
}

async fn apply_status<C: ConnectionTrait>(
    db: &C,
    actor: Uuid,
    tenant: Uuid,
    status: &str,
    platform_action: bool,
) -> Result<()> {
    let changed = exec(
        db,
        "UPDATE tenants SET status=$2,platform_suspended=CASE WHEN $3 THEN $2='disabled' ELSE platform_suspended END,auth_version=auth_version+1,updated_at=now() WHERE id=$1 AND kind='organization' AND status IN ('active','disabled') AND (status<>$2 OR ($3 AND platform_suspended<>($2='disabled')))",
        vec![tenant.into(), status.into(), platform_action.into()],
    )
    .await?;
    if changed == 0 {
        return Ok(());
    }
    exec(
        db,
        "UPDATE refresh_tokens SET revoked_at=now(),revoke_reason='tenant_status_changed' WHERE tenant_id=$1 AND revoked_at IS NULL",
        vec![tenant.into()],
    )
    .await?;
    exec(
        db,
        "DELETE FROM authorization_codes WHERE tenant_id=$1 AND consumed_at IS NULL",
        vec![tenant.into()],
    )
    .await?;
    if status == "disabled" {
        exec(
            db,
            "UPDATE authorization_requests SET completed_at=now() WHERE tenant_id=$1 AND completed_at IS NULL",
            vec![tenant.into()],
        )
        .await?;
    }
    audit(db, actor, "tenant.status.updated", &tenant.to_string()).await?;
    Ok(())
}

/// Explicit, irreversible organization closure. Retain the ID and membership history so
/// downstream applications can reconcile, and never infer emptiness from membership count.
pub async fn delete(
    state: &crate::state::app::AppState,
    session: &crate::state::session::SsoSession,
    id: Uuid,
    confirmation: &str,
) -> Result<()> {
    let txn = state.db.begin().await?;
    admin::read_lock_policy(&txn).await?;
    let actor = Actor::Account(session, &state.config.sso)
        .authorize(&txn, Some(id))
        .await?
        .id;
    let space = get(&txn, actor, id).await?;
    if space.kind != "organization" || space.role != "owner" {
        return Err(Error::Invalid("forbidden"));
    }
    // Platform suspension takes precedence over owner-controlled closure.
    if space.platform_suspended {
        return Err(Error::Invalid("tenant_platform_suspended"));
    }
    if space.slug.as_deref() != Some(confirmation.trim()) {
        return Err(Error::Invalid("tenant_confirmation_mismatch"));
    }
    if txn
        .query_one_raw(crate::db::pg(
            "SELECT 1 FROM tenant_members
             WHERE tenant_id=$1 AND status='active' AND user_id<>$2 LIMIT 1",
            [id.into(), actor.into()],
        ))
        .await?
        .is_some()
    {
        return Err(Error::Invalid("tenant_has_members"));
    }
    // Keep the tenant row and ID as a tombstone; 'deleted' cannot be toggled back.
    exec(&txn, "UPDATE tenants SET status='deleted',slug=NULL,auth_version=auth_version+1,updated_at=now() WHERE id=$1",vec![id.into()]).await?;
    // Record the terminal decision through the same trigger as a withdrawal.
    // Completed decisions already have a history entry.
    exec(
        &txn,
        "UPDATE tenant_app_requests SET status='withdrawn',updated_at=statement_timestamp()
         WHERE tenant_id=$1 AND status='pending'",
        vec![id.into()],
    )
    .await?;
    exec(
        &txn,
        "DELETE FROM tenant_app_requests WHERE tenant_id=$1",
        vec![id.into()],
    )
    .await?;
    exec(
        &txn,
        "UPDATE tenant_invitations SET status='revoked' WHERE tenant_id=$1 AND status='pending'",
        vec![id.into()],
    )
    .await?;
    exec(&txn, "UPDATE refresh_tokens SET revoked_at=COALESCE(revoked_at,now()),revoke_reason=COALESCE(revoke_reason,'tenant_deleted') WHERE tenant_id=$1",vec![id.into()]).await?;
    exec(
        &txn,
        "DELETE FROM authorization_codes WHERE tenant_id=$1 AND consumed_at IS NULL",
        vec![id.into()],
    )
    .await?;
    exec(&txn, "UPDATE authorization_requests SET completed_at=now() WHERE tenant_id=$1 AND completed_at IS NULL",vec![id.into()]).await?;
    audit(&txn, actor, "tenant.deleted", &id.to_string()).await?;
    txn.commit().await?;
    Ok(())
}
