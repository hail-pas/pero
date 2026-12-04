//! Fixed administrator identities and serialized policy changes.
use super::{ManagementError, security as sec};
use crate::{
    db::{entity::users, enums::UserStatus},
    state::session::SsoSession,
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait, FromQueryResult,
    QueryFilter, QuerySelect, Statement, TransactionTrait,
};
use uuid::Uuid;

pub async fn lock_policy<C: ConnectionTrait>(db: &C) -> Result<(), sea_orm::DbErr> {
    sec::execute(db, "SELECT pg_advisory_xact_lock(71234019)", vec![]).await
}

pub(super) async fn read_lock_policy<C: ConnectionTrait>(db: &C) -> Result<(), sea_orm::DbErr> {
    sec::execute(db, "SELECT pg_advisory_xact_lock_shared(71234019)", vec![]).await
}
/// Call under the policy lock when removing a role or disabling its account.
pub async fn protect_last_super_admin<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
) -> Result<(), ManagementError> {
    if sec::role(db, user).await?.as_deref() != Some("super_admin") {
        return Ok(());
    }
    #[derive(FromQueryResult)]
    struct Count {
        count: i64,
    }
    let count=Count::find_by_statement(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT count(*) AS count FROM admin_roles r JOIN users u ON u.id=r.user_id WHERE role='super_admin' AND u.status='active' AND u.deleted_at IS NULL AND r.user_id<>$1",[user.into()]))
        .one(db).await?.ok_or(ManagementError::Invalid("not_found"))?.count;
    if count == 0 {
        return Err(ManagementError::Invalid("last_super_admin"));
    }
    Ok(())
}
pub async fn update_role(
    db: &DatabaseConnection,
    actor: &super::permissions::Actor,
    username: &str,
    role: &str,
) -> Result<(), ManagementError> {
    if !matches!(role, "super_admin" | "admin" | "remove") {
        return Err(ManagementError::Invalid("invalid_request"));
    }
    let txn = db.begin().await?;
    super::permissions::require_super(&txn, actor).await?;
    let mut query = users::Entity::find()
        .filter(users::Column::Username.eq(username.trim()))
        .filter(users::Column::DeletedAt.is_null());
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
        super::enrollment::invalidate_sponsor(&txn, user.id).await?;
    }
    super::session::SessionService::revoke_all_login_state_for_user_in_db(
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
