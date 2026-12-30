//! Fixed administrator identities and serialized policy changes.
use crate::{
    db::{entity::users, enums::UserStatus},
    service::{ManagementError, authentication::security as sec},
    state::session::SsoSession,
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter, QuerySelect,
    TransactionTrait,
};
use uuid::Uuid;

pub async fn lock_policy<C: ConnectionTrait>(db: &C) -> Result<(), sea_orm::DbErr> {
    sec::execute(db, "SELECT pg_advisory_xact_lock(71234019)", vec![]).await
}

pub(crate) async fn read_lock_policy<C: ConnectionTrait>(db: &C) -> Result<(), sea_orm::DbErr> {
    sec::execute(db, "SELECT pg_advisory_xact_lock_shared(71234019)", vec![]).await
}
pub(crate) async fn other_super_admin<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
) -> Result<bool, sea_orm::DbErr> {
    Ok(db
        .query_one_raw(crate::db::pg(
            "SELECT 1 FROM admin_roles r JOIN users u ON u.id=r.user_id
             WHERE role='super_admin' AND u.status='active' AND u.deleted_at IS NULL
               AND r.user_id<>$1 LIMIT 1",
            [user.into()],
        ))
        .await?
        .is_some())
}

/// Call under the policy lock when removing a role or disabling its account.
pub async fn protect_last_super_admin<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
) -> Result<(), ManagementError> {
    if sec::role(db, user).await?.as_deref() != Some("super_admin") {
        return Ok(());
    }
    if !other_super_admin(db, user).await? {
        return Err(ManagementError::Invalid("last_super_admin"));
    }
    Ok(())
}
pub async fn update_role(
    db: &DatabaseConnection,
    actor: &super::permissions::Actor,
    user_id: Uuid,
    role: &str,
) -> Result<(), ManagementError> {
    if !matches!(role, "super_admin" | "admin" | "remove") {
        return Err(ManagementError::Invalid("invalid_request"));
    }
    let txn = db.begin().await?;
    super::permissions::require_super(&txn, actor).await?;
    let mut query = users::Entity::find_by_id(user_id).filter(users::Column::DeletedAt.is_null());
    if role != "remove" {
        query = query.filter(users::Column::Status.eq(UserStatus::Active));
    }
    let user = query
        .lock_exclusive()
        .one(&txn)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?;
    if user.id == actor.session.user_id {
        return Err(ManagementError::Invalid("cannot_change_own_admin_role"));
    }
    let desired_role = (role != "remove").then_some(role);
    let current_role = sec::role(&txn, user.id).await?;
    if current_role.as_deref() == desired_role {
        return Ok(());
    }
    if current_role.as_deref() == Some("super_admin") {
        protect_last_super_admin(&txn, user.id).await?;
    }
    // Replacing the row clears delegated grants and starts a new permission revision.
    sec::execute(
        &txn,
        "DELETE FROM admin_roles WHERE user_id=$1",
        vec![user.id.into()],
    )
    .await?;
    if let Some(role) = desired_role {
        sec::execute(
            &txn,
            "INSERT INTO admin_roles (user_id, role) VALUES ($1, $2)",
            vec![user.id.into(), role.into()],
        )
        .await?;
    }
    if role != "super_admin" {
        crate::service::admission::enrollment::invalidate_sponsor(&txn, user.id).await?;
    }
    crate::service::authentication::session::SessionService::revoke_all_login_state_for_user_in_db(
        &txn,
        user.id,
        "admin_role_changed",
    )
    .await?;
    txn.commit().await?;
    Ok(())
}

/// Authorize administrative security interventions under the same policy as other writes.
pub async fn require_recent_super_admin(
    db: &sea_orm::DatabaseTransaction,
    actor: &SsoSession,
    config: &crate::config::SsoConfig,
) -> Result<(), ManagementError> {
    super::permissions::require_super(
        db,
        &super::permissions::Actor {
            session: actor.clone(),
            recent_auth: config.into(),
        },
    )
    .await
}
