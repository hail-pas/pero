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

/// The caller holds the account lock. Save the MFA requirement at creation
/// and project the same session metadata into the login event without a reread.
pub async fn create<C: ConnectionTrait>(
    db: &C,
    params: CreateParams,
    passkey: bool,
) -> Result<Uuid, sea_orm::DbErr> {
    let id = Uuid::now_v7();
    let now = OffsetDateTime::now_utc();
    db.execute_raw(crate::db::pg(
        "WITH created AS (
            INSERT INTO sso_sessions(
                id,user_id,identity_id,provider_id,ip,user_agent,created_at,last_seen_at,
                expires_at,reauthenticated_at,token_hash,mfa_required
            )
            VALUES ($1,$2,$3,$4,$5,$6,$7,$7,$8,$9,$10,
                    EXISTS (SELECT FROM user_mfa WHERE user_id=$2 AND enabled)
                    OR EXISTS (SELECT FROM admin_roles WHERE user_id=$2))
            RETURNING user_id,identity_id,provider_id,ip,user_agent,created_at
         )
         INSERT INTO login_events(
             user_id,identity_id,provider_id,ip,user_agent,created_at,event_type,detail
         )
         SELECT user_id,identity_id,provider_id,ip,user_agent,created_at,'login_success',
                CASE WHEN $11 THEN jsonb_build_object('method','passkey') ELSE '{}'::jsonb END
         FROM created",
        [
            id.into(),
            params.user_id.into(),
            params.identity_id.into(),
            params.provider_id.into(),
            params.ip.into(),
            params.user_agent.into(),
            now.into(),
            params.expires_at.into(),
            params.reauthenticated_at.into(),
            params.token_hash.into(),
            passkey.into(),
        ],
    ))
    .await?;
    Ok(id)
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

/// Skip the write on recent reads. The SQL conditions also cover concurrent
/// activity, revocation and a session that timed out since the lookup.
pub(crate) async fn touch_if_due<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    last_seen: OffsetDateTime,
    config: &crate::config::SsoConfig,
) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    let due = now - time::Duration::seconds(config.session_touch_interval_seconds as i64);
    if last_seen >= due {
        return Ok(());
    }
    sso_sessions::Entity::update_many()
        .col_expr(sso_sessions::Column::LastSeenAt, Expr::value(now))
        .filter(sso_sessions::Column::Id.eq(id))
        .filter(sso_sessions::Column::ExpiresAt.gt(now))
        .filter(sso_sessions::Column::RevokedAt.is_null())
        .filter(sso_sessions::Column::LastSeenAt.lt(due))
        .filter(
            sso_sessions::Column::LastSeenAt
                .gt(now - time::Duration::seconds(config.session_idle_ttl_seconds as i64)),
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
                         WHERE a.id=$1 AND u.user_id=sso_sessions.user_id AND NOT a.system AND NOT a.enforce_mfa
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
