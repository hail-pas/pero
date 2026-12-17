use ipnetwork::IpNetwork;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
    sea_query::Expr,
};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::db::entity::sso_sessions;

pub struct CreateParams {
    pub token_hash: String,
    pub user_id: Uuid,
    pub identity_id: Option<Uuid>,
    pub provider_id: Option<Uuid>,
    pub ip: Option<IpNetwork>,
    pub user_agent: Option<String>,
    pub expires_at: OffsetDateTime,
    pub reauthenticated_at: Option<OffsetDateTime>,
}

pub async fn create<C>(db: &C, params: CreateParams) -> Result<sso_sessions::Model, sea_orm::DbErr>
where
    C: ConnectionTrait,
{
    let now = OffsetDateTime::now_utc();
    let model = sso_sessions::ActiveModel {
        id: Set(Uuid::now_v7()),
        token_hash: Set(params.token_hash),
        user_id: Set(params.user_id),
        identity_id: Set(params.identity_id),
        provider_id: Set(params.provider_id),
        ip: Set(params.ip),
        user_agent: Set(params.user_agent),
        created_at: Set(now),
        reauthenticated_at: Set(params.reauthenticated_at),
        last_seen_at: Set(now),
        expires_at: Set(params.expires_at),
        revoked_at: Set(None),
        revoke_reason: Set(None),
        ..Default::default()
    };
    model.insert(db).await
}

pub async fn revoke<C>(db: &C, id: Uuid, reason: Option<String>) -> Result<bool, sea_orm::DbErr>
where
    C: ConnectionTrait,
{
    sso_sessions::Entity::update_many()
        .col_expr(
            sso_sessions::Column::RevokedAt,
            Expr::value(Some(OffsetDateTime::now_utc())),
        )
        .col_expr(sso_sessions::Column::RevokeReason, Expr::value(reason))
        .filter(sso_sessions::Column::Id.eq(id))
        .filter(sso_sessions::Column::RevokedAt.is_null())
        .exec(db)
        .await
        .map(|result| result.rows_affected == 1)
}

pub async fn revoke_all_for_user<C>(
    db: &C,
    user_id: Uuid,
    reason: Option<String>,
) -> Result<(), sea_orm::DbErr>
where
    C: ConnectionTrait,
{
    let now = OffsetDateTime::now_utc();

    sso_sessions::Entity::update_many()
        .col_expr(sso_sessions::Column::RevokedAt, Expr::value(Some(now)))
        .col_expr(sso_sessions::Column::RevokeReason, Expr::value(reason))
        .filter(sso_sessions::Column::UserId.eq(user_id))
        .filter(sso_sessions::Column::RevokedAt.is_null())
        .exec(db)
        .await?;

    Ok(())
}

pub async fn touch_last_seen_after<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    interval_seconds: u64,
) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    // Never extend revoked sessions or move activity time backwards.
    sso_sessions::Entity::update_many()
        .col_expr(sso_sessions::Column::LastSeenAt, Expr::value(now))
        .filter(sso_sessions::Column::Id.eq(id))
        .filter(sso_sessions::Column::ExpiresAt.gt(now))
        .filter(sso_sessions::Column::RevokedAt.is_null())
        .filter(
            sso_sessions::Column::LastSeenAt
                .lt(now - time::Duration::seconds(interval_seconds as i64)),
        )
        .exec(db)
        .await?;
    Ok(())
}
/// Account assurance for sensitive operations, including the enrolled factor.
pub fn active_query(
    now: OffsetDateTime,
    idle_ttl_seconds: u64,
) -> sea_orm::Select<sso_sessions::Entity> {
    valid_query(now, idle_ttl_seconds)
        .filter(
            sea_orm::Condition::any()
                .add(sso_sessions::Column::MfaRequired.eq(false))
                .add(sso_sessions::Column::MfaVerifiedAt.is_not_null()),
        )
        .filter(sso_sessions::Column::RecoveryPending.eq(false))
}

/// Primary authentication permits ordinary applications; recovery remains restricted.
pub fn primary_query(
    now: OffsetDateTime,
    idle_ttl_seconds: u64,
) -> sea_orm::Select<sso_sessions::Entity> {
    valid_query(now, idle_ttl_seconds).filter(sso_sessions::Column::RecoveryPending.eq(false))
}

/// Apply the target application's MFA policy to grants and online token use.
pub fn app_query(
    now: OffsetDateTime,
    idle_ttl_seconds: u64,
    app_id: Uuid,
) -> sea_orm::Select<sso_sessions::Entity> {
    primary_query(now, idle_ttl_seconds).filter(
        sea_orm::Condition::any()
            .add(sso_sessions::Column::MfaVerifiedAt.is_not_null())
            .add(Expr::cust_with_values(
                "EXISTS (SELECT 1 FROM apps a JOIN effective_user_app_access u ON u.app_id=a.id
                         WHERE a.id=$1 AND u.user_id=sso_sessions.user_id AND NOT a.system
                           AND u.status='active' AND NOT u.require_mfa)",
                [app_id],
            )),
    )
}

/// Session lifetime checks also apply to incomplete MFA and recovery sessions.
pub fn valid_query(
    now: OffsetDateTime,
    idle_ttl_seconds: u64,
) -> sea_orm::Select<sso_sessions::Entity> {
    sso_sessions::Entity::find()
        .filter(sso_sessions::Column::RevokedAt.is_null())
        .filter(sso_sessions::Column::ExpiresAt.gt(now))
        .filter(
            sso_sessions::Column::LastSeenAt
                .gt(now - time::Duration::seconds(idle_ttl_seconds as i64)),
        )
}

/// Device sessions have no browser credential and end with their only app session.
pub fn listed_for_user(user: Uuid, idle_ttl_seconds: u64) -> sea_orm::Select<sso_sessions::Entity> {
    valid_query(OffsetDateTime::now_utc(), idle_ttl_seconds)
        .filter(sso_sessions::Column::UserId.eq(user))
        .filter(sea_orm::Condition::any()
            .add(sso_sessions::Column::SessionKind.eq("browser"))
            .add(Expr::cust("EXISTS (SELECT 1 FROM app_sessions a WHERE a.sso_session_id=sso_sessions.id AND a.revoked_at IS NULL)")))
        .order_by_desc(sso_sessions::Column::CreatedAt)
        .order_by_desc(sso_sessions::Column::Id)
}

/// Called after the user policy lock; keep revocation from racing a credential write.
pub async fn lock_active<C: ConnectionTrait>(
    db: &C,
    session_id: Uuid,
    user_id: Uuid,
    idle_ttl_seconds: u64,
) -> Result<Option<sso_sessions::Model>, sea_orm::DbErr> {
    use sea_orm::QuerySelect;
    active_query(OffsetDateTime::now_utc(), idle_ttl_seconds)
        .filter(sso_sessions::Column::Id.eq(session_id))
        .filter(sso_sessions::Column::UserId.eq(user_id))
        .lock_shared()
        .one(db)
        .await
}

/// Rotate the browser credential without extending the original absolute TTL.
/// Caller holds the user and session locks; factor changes are already applied.
pub async fn rotate<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    token_hash: String,
    oidc_proof: Option<OffsetDateTime>,
) -> Result<Uuid, sea_orm::DbErr> {
    let row = sso_sessions::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or_else(|| sea_orm::DbErr::RecordNotFound("session not found".into()))?;
    let next_id = Uuid::now_v7();
    let mut next: sso_sessions::ActiveModel = row.into();
    next.id = Set(next_id);
    next.token_hash = Set(token_hash);
    next.last_seen_at = Set(OffsetDateTime::now_utc());
    next.oidc_reauthenticated_at = Set(oidc_proof);
    next.insert(db).await?;
    Ok(next_id)
}
