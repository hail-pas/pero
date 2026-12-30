use crate::{
    db::{
        entity::{apps as apps_entity, sso_sessions, user_app_access as uaa, users},
        enums::{CommonStatus, UserStatus},
    },
    service::{
        ManagementError,
        administration::permissions::{self, Actor, Permission as P},
        authentication::security,
        organizations::tenant_context,
    },
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    QueryFilter, QuerySelect, TransactionTrait,
};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone, Copy)]
pub(in crate::service) enum GrantSource {
    Admin,
    Restore,
    Approval(Uuid),
    Invitation,
    SelfService,
    SuperAdmin,
}

impl GrantSource {
    fn key(self) -> &'static str {
        match self {
            Self::Admin | Self::Restore => "admin",
            Self::Approval(_) => "approval",
            Self::Invitation => "invitation",
            Self::SelfService => "self_service",
            Self::SuperAdmin => "super_admin",
        }
    }

    fn audit_action(self) -> &'static str {
        match self {
            Self::Admin | Self::SuperAdmin => "app_access_granted",
            Self::Restore => "app_access_restored",
            Self::Approval(_) => "app_access_approved",
            Self::Invitation => "app_access_invited",
            Self::SelfService => "app_access_self_service",
        }
    }
}

pub fn deadline(raw: &str) -> Result<Option<OffsetDateTime>, ManagementError> {
    if raw.is_empty() {
        return Ok(None);
    }
    crate::db::helper::parse_timestamp(raw)
        .filter(|t| *t > OffsetDateTime::now_utc())
        .map(Some)
        .ok_or(ManagementError::Invalid("invalid_expiry"))
}

pub fn blocked(row: &uaa::Model) -> bool {
    row.status == CommonStatus::Disabled && row.admission_origin != "none"
}

pub fn explicit(row: &uaa::Model) -> bool {
    row.status == CommonStatus::Active
        && row.admission_origin == "explicit"
        && row
            .explicit_until
            .is_none_or(|end| end > OffsetDateTime::now_utc())
}

pub fn direct(row: &uaa::Model) -> bool {
    row.direct_source.is_some()
        && explicit(row)
        && row
            .direct_expires_at
            .is_none_or(|end| end > OffsetDateTime::now_utc())
}

async fn reconcile(db: &DatabaseTransaction, user: Uuid, app: Uuid) -> Result<(), sea_orm::DbErr> {
    security::execute(
        db,
        "SELECT pero_reconcile_access($1,$2)",
        vec![user.into(), app.into()],
    )
    .await
}

pub async fn grant_app(
    db: &DatabaseConnection,
    actor: &Actor,
    user_id: Uuid,
    app_id: Uuid,
) -> Result<(), ManagementError> {
    manage_grant(db, actor, user_id, app_id, "grant", Default::default()).await
}

#[derive(Default)]
pub struct Change<'a> {
    pub expires_at: Option<OffsetDateTime>,
    pub revision: Option<i64>,
    pub reason: &'a str,
}

pub async fn manage_grant(
    db: &DatabaseConnection,
    actor: &Actor,
    user: Uuid,
    app_id: Uuid,
    action: &str,
    change: Change<'_>,
) -> Result<(), ManagementError> {
    let txn = db.begin().await?;
    let access = permissions::authorize(&txn, actor).await?;
    permissions::app(&txn, &access, app_id, P::AppsMembersManage).await?;
    permissions::protect_user(&txn, &access, user).await?;
    let app = apps_entity::Entity::find_by_id(app_id)
        .lock_shared()
        .one(&txn)
        .await?
        .ok_or(ManagementError::Invalid("invalid_app_id"))?;
    let old = lock_user_app_access(&txn, user, app_id).await?;
    let end = change.expires_at;
    let current = old.as_ref();
    // A grant by username has no prior snapshot. All changes to an existing
    // grant, including a denial, must match the version the operator saw.
    if (action != "grant" || change.revision.is_some())
        && current.map(|a| a.access_revision) != change.revision
    {
        return Err(ManagementError::Invalid("access_revision_conflict"));
    }
    let edit = matches!(action, "set_expiry" | "remove_direct" | "unblock");
    if change.reason.chars().count() > 500
        || (edit && change.revision.is_none())
        || app.system && (edit || end.is_some())
    {
        return Err(ManagementError::Invalid("invalid_request"));
    }
    let expands = !matches!(action, "remove_direct" | "revoke")
        && !(action == "set_expiry"
            && end.is_some_and(|e| {
                current.is_some_and(|c| c.direct_expires_at.is_none_or(|t| e <= t))
            }));
    if !app.system
        && expands
        && (app.status != CommonStatus::Active
            || super::application_request::policy(&txn, app_id)
                .await?
                .paused)
    {
        return Err(ManagementError::Invalid("registration_closed"));
    }
    let by = actor.session.user_id;
    match action {
        "revoke" => {
            require_user(&txn, user, false).await?;
            let event = "app_access_revoked";
            revoke_explicit(&txn, user, app_id, event).await?;
            audit(&txn, by, user, app_id, event, serde_json::json!({})).await?;
        }
        "grant" | "restore" => {
            // Retrying a grant must preserve its original source and any pending renewal.
            if action == "grant"
                && let Some(existing) = current.filter(|a| direct(a))
            {
                if existing.direct_expires_at == end {
                    return Ok(());
                }
                return Err(ManagementError::Invalid("access_revision_conflict"));
            }
            let source = if action == "restore" {
                GrantSource::Restore
            } else {
                GrantSource::Admin
            };
            grant_explicit(&txn, user, app_id, by, source, end).await?;
        }
        "unblock" | "remove_direct" | "set_expiry" => {
            let old = current.ok_or(ManagementError::Invalid("not_found"))?;
            let unblock = action == "unblock";
            if (unblock && !blocked(old)) || (!unblock && !direct(old)) {
                return Err(ManagementError::Invalid("access_revision_conflict"));
            }
            if unblock {
                require_user(&txn, user, true).await?;
            }
            security::execute(
                &txn,
                "UPDATE user_app_access SET
                admission_origin=CASE WHEN $3 THEN 'none' ELSE admission_origin END,
                direct_source=CASE WHEN $4 THEN direct_source END,
                direct_granted_at=CASE WHEN $4 THEN direct_granted_at END,
                direct_expires_at=CASE WHEN $4 THEN $5::timestamptz END
                WHERE user_id=$1 AND app_id=$2",
                vec![
                    user.into(),
                    app_id.into(),
                    unblock.into(),
                    (action == "set_expiry").into(),
                    end.into(),
                ],
            )
            .await?;
            reconcile(&txn, user, app_id).await?;
            let details = serde_json::json!({
                "reason":change.reason.trim(),
                "previous":old.direct_expires_at.map(|t|t.unix_timestamp()),
                "until":end.map(|t|t.unix_timestamp())
            });
            audit(
                &txn,
                by,
                user,
                app_id,
                &format!("app_access_{action}"),
                details,
            )
            .await?;
        }
        _ => return Err(ManagementError::Invalid("invalid_request")),
    }
    txn.commit().await?;
    Ok(())
}

pub(in crate::service) async fn ordinary_app<C: ConnectionTrait>(
    db: &C,
    app_id: Uuid,
) -> Result<apps_entity::Model, ManagementError> {
    apps_entity::Entity::find_by_id(app_id)
        .lock_shared()
        .one(db)
        .await?
        .filter(|app| !app.system && app.status == CommonStatus::Active)
        .ok_or(ManagementError::Invalid("enrollment_unavailable"))
}

pub(in crate::service) async fn lock_user_app_access<C: ConnectionTrait>(
    db: &C,
    user_id: Uuid,
    app_id: Uuid,
) -> Result<Option<uaa::Model>, sea_orm::DbErr> {
    uaa::Entity::find_by_id((user_id, app_id))
        .lock_exclusive()
        .one(db)
        .await
}

async fn require_user(
    db: &DatabaseTransaction,
    user: Uuid,
    active: bool,
) -> Result<(), ManagementError> {
    let mut query = users::Entity::find_by_id(user).filter(users::Column::DeletedAt.is_null());
    if active {
        query = query.filter(users::Column::Status.eq(UserStatus::Active));
    }
    query
        .select_only()
        .column(users::Column::Id)
        .into_tuple::<Uuid>()
        .one(db)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?;
    Ok(())
}

/// The caller holds the policy lock and has authorized this source of access.
pub(in crate::service) async fn grant_explicit(
    db: &DatabaseTransaction,
    user: Uuid,
    app: Uuid,
    actor: Uuid,
    source: GrantSource,
    end: Option<OffsetDateTime>,
) -> Result<(), ManagementError> {
    require_user(db, user, true).await?;
    if end.is_some_and(|e| e <= OffsetDateTime::now_utc()) {
        return Err(ManagementError::Invalid("invalid_expiry"));
    }
    let restore = matches!(source, GrantSource::Restore);
    let sql = if restore {
        "UPDATE user_app_access SET admission_origin='none',direct_source=$3,direct_granted_at=clock_timestamp(),direct_expires_at=$4
         WHERE user_id=$1 AND app_id=$2 AND status='disabled' AND admission_origin<>'none'"
    } else {
        "INSERT INTO user_app_access(user_id,app_id,direct_source,direct_expires_at,explicit_until)
         VALUES($1,$2,$3,$4,$4)
         ON CONFLICT(user_id,app_id) DO UPDATE SET direct_source=$3,direct_granted_at=clock_timestamp(),direct_expires_at=$4
         WHERE user_app_access.status='active' OR user_app_access.admission_origin='none'"
    };
    let written = db
        .execute_raw(crate::db::pg(
            sql,
            [user.into(), app.into(), source.key().into(), end.into()],
        ))
        .await?
        .rows_affected();
    if written == 0 {
        return Err(ManagementError::Invalid(if restore {
            "app_access_not_disabled"
        } else {
            "app_access_disabled"
        }));
    }
    reconcile(db, user, app).await?;
    record_grant(db, user, app, actor, source, end).await?;
    Ok(())
}

pub(in crate::service) async fn record_grant(
    db: &DatabaseTransaction,
    user: Uuid,
    app: Uuid,
    actor: Uuid,
    source: GrantSource,
    end: Option<OffsetDateTime>,
) -> Result<(), sea_orm::DbErr> {
    let mut details = serde_json::json!({"until":end.map(|t|t.unix_timestamp())});
    if let GrantSource::Approval(request) = source {
        details["request_id"] = serde_json::json!(request);
    } else {
        // A separate grant ends any outstanding request without recording a review.
        super::application_request::close(db, Some(user), Some(app)).await?;
        if matches!(source, GrantSource::SuperAdmin) {
            details["source"] = "super_admin_oauth".into();
        }
    }
    audit(db, actor, user, app, source.audit_action(), details).await
}

pub(in crate::service) async fn audit<C: ConnectionTrait>(
    db: &C,
    actor: Uuid,
    user: Uuid,
    app: Uuid,
    action: &str,
    details: serde_json::Value,
) -> Result<(), sea_orm::DbErr> {
    security::execute(
        db,
        "INSERT INTO audit_events (actor_id, actor_username, action, target, outcome, http_status, details)
         SELECT id, username, $2, $3, 'success', 200, $4 FROM users WHERE id = $1",
        vec![actor.into(), action.into(), format!("{app}/{user}").into(), details.into()],
    )
    .await
}

pub(in crate::service) async fn revoke_explicit(
    db: &DatabaseTransaction,
    user: Uuid,
    app: Uuid,
    reason: &str,
) -> Result<(), sea_orm::DbErr> {
    // Keep a denial even if no access has been granted yet.
    security::execute(
        db,
        "INSERT INTO user_app_access (user_id, app_id, status,direct_source) VALUES ($1, $2, 'disabled',NULL)
         ON CONFLICT (user_id, app_id) DO UPDATE SET status = 'disabled',
             admission_origin = 'explicit', direct_source=NULL,direct_expires_at=NULL,direct_granted_at=NULL,explicit_until=NULL,organization_activated=false,access_revision=user_app_access.access_revision+1, updated_at = now()",
        vec![user.into(), app.into()],
    )
    .await?;
    super::application_request::close(db, Some(user), Some(app)).await?;
    crate::service::authentication::session::SessionService::revoke_app_grants(
        db,
        app,
        Some(user),
        reason,
    )
    .await
}

pub(crate) async fn has_oauth_app_access(
    db: &DatabaseConnection,
    user: Uuid,
    app: Uuid,
) -> Result<bool, sea_orm::DbErr> {
    Ok(active_app_access(db, user, app).await?.is_some())
}

/// Interactive OAuth can activate organization-derived access.
pub async fn ensure_oauth_app_access(
    db: &DatabaseConnection,
    session: &crate::state::session::SsoSession,
    app_id: Uuid,
    tenant: Uuid,
    idle_ttl_seconds: u64,
) -> Result<bool, sea_orm::DbErr> {
    let txn = db.begin().await?;
    crate::service::administration::admin::read_lock_policy(&txn).await?;
    if !activate_organization(&txn, session, app_id, idle_ttl_seconds).await?
        || !tenant_context::lock_context(&txn, session.user_id, Some(tenant)).await?
        || tenant_context::active(&txn, session.user_id, app_id, tenant)
            .await?
            .is_none()
    {
        return Ok(false);
    }
    txn.commit().await?;
    Ok(true)
}

pub(crate) async fn activate_organization(
    txn: &DatabaseTransaction,
    session: &crate::state::session::SsoSession,
    app_id: Uuid,
    idle_ttl_seconds: u64,
) -> Result<bool, sea_orm::DbErr> {
    let app = apps_entity::Entity::find_by_id(app_id)
        .lock_shared()
        .one(txn)
        .await?;
    let Some(app) = app.filter(|app| !app.system && app.status == CommonStatus::Active) else {
        return Ok(false);
    };
    // Recheck admission under the app/access locks: a concurrent grant may have
    // completed since the initial read. Existing denials remain authoritative.
    let access = lock_user_app_access(txn, session.user_id, app_id).await?;
    if access.as_ref().is_some_and(blocked) {
        return Ok(false);
    }
    if access.as_ref().is_some_and(explicit) {
        return Ok(true);
    }
    // A finite explicit grant that is no longer live needs settlement before reactivation.
    if access.as_ref().is_some_and(|a| a.explicit_until.is_some()) {
        reconcile(txn, session.user_id, app_id).await?;
    }
    let eligible = app.organization_auto_access
        && tenant_context::auto_eligible(txn, session.user_id, app_id).await?;
    if !eligible || access.as_ref().is_some_and(|a| a.organization_activated) {
        return Ok(eligible);
    }
    let user = users::Entity::find_by_id(session.user_id)
        .lock_shared()
        .one(txn)
        .await?;
    if !user.is_some_and(|u| u.deleted_at.is_none() && u.status == UserStatus::Active) {
        return Ok(false);
    }
    let live_session = crate::db::helper::session::primary_query(
        time::OffsetDateTime::now_utc(),
        idle_ttl_seconds,
    )
    .filter(crate::db::entity::sso_sessions::Column::Id.eq(session.id))
    .filter(crate::db::entity::sso_sessions::Column::UserId.eq(session.user_id))
    .lock_shared()
    .one(txn)
    .await?;
    let require_mfa = app.enforce_mfa || access.is_some_and(|a| a.require_mfa);
    if live_session.is_none_or(|s| require_mfa && s.mfa_verified_at.is_none()) {
        return Ok(false);
    }
    txn.execute_raw(crate::db::pg("INSERT INTO user_app_access (user_id, app_id, admission_origin,direct_source,organization_activated)
         SELECT $1, $2, 'organization',NULL,true FROM registration_policies
         WHERE app_id IS NULL AND NOT emergency_stop
         ON CONFLICT(user_id,app_id) DO UPDATE SET status='active',admission_origin='organization',organization_activated=true,
             access_revision=user_app_access.access_revision+1 WHERE user_app_access.admission_origin='none'",
        [session.user_id.into(), app_id.into()],
    ))
    .await?;

    Ok(active_app_access(txn, session.user_id, app_id)
        .await?
        .is_some())
}

pub(in crate::service) const SUPER_ADMIN_ACCESS_SQL: &str =
    "SELECT 1 FROM admin_roles r JOIN apps a ON a.id = $2
     WHERE r.user_id = $1 AND r.role = 'super_admin' AND NOT a.system AND a.status = 'active'
       AND EXISTS (SELECT 1 FROM registration_policies WHERE app_id IS NULL AND NOT emergency_stop)
       AND NOT EXISTS (SELECT 1 FROM effective_user_app_access
                       WHERE user_id=$1 AND app_id=$2 AND admission_origin<>'none')";

pub(crate) async fn can_open_super_admin_access<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
) -> Result<bool, sea_orm::DbErr> {
    db.query_one_raw(crate::db::pg(
        SUPER_ADMIN_ACCESS_SQL,
        [user.into(), app.into()],
    ))
    .await
    .map(|row| row.is_some())
}

/// The OAuth issuance transaction holds the policy lock and validates the session and tenant.
pub(in crate::service) async fn open_super_admin_access(
    db: &DatabaseTransaction,
    user: Uuid,
    app: Uuid,
) -> Result<bool, sea_orm::DbErr> {
    apps_entity::Entity::find_by_id(app)
        .lock_shared()
        .one(db)
        .await?;
    let old = lock_user_app_access(db, user, app).await?;
    if !can_open_super_admin_access(db, user, app).await? {
        return Ok(false);
    }
    if old.is_some_and(|a| a.explicit_until.is_some()) {
        reconcile(db, user, app).await?;
    }
    // A past organization activation survives settlement even when it is no longer eligible.
    // Keep both live explicit grants and explicit denials authoritative on a concurrent insert.
    db.execute_raw(crate::db::pg("INSERT INTO user_app_access(user_id,app_id,direct_source) VALUES ($1,$2,$3)
         ON CONFLICT(user_id,app_id) DO UPDATE SET status='active',admission_origin='explicit',
             direct_source=EXCLUDED.direct_source,direct_expires_at=NULL,direct_granted_at=clock_timestamp(),
             access_revision=user_app_access.access_revision+1,updated_at=clock_timestamp()
         WHERE user_app_access.admission_origin<>'explicit'",
        [user.into(), app.into(), GrantSource::SuperAdmin.key().into()],
    ))
    .await
    .map(|result| result.rows_affected() > 0)
}

fn active_grant(user_id: Uuid, app_id: Uuid) -> sea_orm::Select<uaa::Entity> {
    crate::db::helper::user::effective_app_access()
        .filter(uaa::Column::UserId.eq(user_id))
        .filter(uaa::Column::AppId.eq(app_id))
        .filter(uaa::Column::Status.eq(CommonStatus::Active))
}

/// The caller already holds the app lock. A past activation alone is not a live grant.
pub(in crate::service) async fn lock_active_grant<C: ConnectionTrait>(
    db: &C,
    user_id: Uuid,
    app_id: Uuid,
) -> Result<Option<uaa::Model>, sea_orm::DbErr> {
    active_grant(user_id, app_id).lock_exclusive().one(db).await
}

pub async fn active_app_access<C: ConnectionTrait>(
    db: &C,
    user_id: Uuid,
    app_id: Uuid,
) -> Result<Option<uaa::Model>, sea_orm::DbErr> {
    active_grant(user_id, app_id)
        .inner_join(apps_entity::Entity)
        .filter(apps_entity::Column::Status.eq(CommonStatus::Active))
        .one(db)
        .await
}

pub struct GrantAccess {
    pub(crate) user: users::Model,
    pub(crate) app: apps_entity::Model,
    pub(crate) token_version: i64,
    pub(crate) require_mfa: bool,
}

impl GrantAccess {
    /// The application and access rows are already locked. Use their MFA policy
    /// instead of recomputing effective membership in the session query.
    pub(in crate::service) async fn lock_session(
        &self,
        txn: &DatabaseTransaction,
        id: Uuid,
        idle_ttl: u64,
    ) -> Result<Option<sso_sessions::Model>, sea_orm::DbErr> {
        let session =
            crate::db::helper::session::primary_query(OffsetDateTime::now_utc(), idle_ttl)
                .filter(sso_sessions::Column::Id.eq(id))
                .filter(sso_sessions::Column::UserId.eq(self.user.id))
                .lock_shared()
                .one(txn)
                .await?;
        Ok(session.filter(|s| !self.require_mfa || s.mfa_verified_at.is_some()))
    }
}

/// Lock policy rows before a grant row so revocation cannot miss a concurrent issuance.
pub async fn lock_grant_access<C: ConnectionTrait>(
    db: &C,
    user_id: Uuid,
    app_id: Uuid,
) -> Result<Option<GrantAccess>, sea_orm::DbErr> {
    let app = apps_entity::Entity::find_by_id(app_id)
        .lock_shared()
        .one(db)
        .await?;
    let Some(app) = app.filter(|app| app.status == CommonStatus::Active) else {
        return Ok(None);
    };
    let Some(access) = lock_active_grant(db, user_id, app_id).await? else {
        return Ok(None);
    };
    let user = users::Entity::find_by_id(user_id)
        .lock_shared()
        .one(db)
        .await?;
    Ok(user
        .filter(|user| user.deleted_at.is_none() && user.status == UserStatus::Active)
        .map(|user| GrantAccess {
            user,
            require_mfa: app.system || app.enforce_mfa || access.require_mfa,
            app,
            token_version: access.token_version,
        }))
}

pub(in crate::service) const FIRST_LOGIN_POLICY_SQL: &str =
    "SELECT p.version,p.domains FROM registration_policies p JOIN apps a ON a.id=p.app_id
     WHERE a.id=$2 AND a.status='active' AND NOT a.system AND a.tenant_mode<>'organization'
       AND p.first_login_auto_access AND p.mode='self_service' AND NOT p.approval_required
       AND EXISTS(SELECT 1 FROM registration_policies WHERE app_id IS NULL AND NOT emergency_stop)
       AND NOT EXISTS(SELECT 1 FROM admin_roles WHERE user_id=$1 AND role='super_admin')
       AND NOT EXISTS(SELECT 1 FROM user_app_access WHERE user_id=$1 AND app_id=$2)
       AND NOT EXISTS(SELECT 1 FROM current_app_requests WHERE user_id=$1 AND app_id=$2 AND status IN ('pending','rejected'))";

/// A preview only. A historical grant (including a settled expiry) never qualifies.
pub(crate) async fn first_login_policy<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
) -> Result<Option<i64>, sea_orm::DbErr> {
    let Some(row) = db
        .query_one_raw(crate::db::pg(
            FIRST_LOGIN_POLICY_SQL,
            [user.into(), app.into()],
        ))
        .await?
    else {
        return Ok(None);
    };
    let Some(user) = users::Entity::find_by_id(user).one(db).await? else {
        return Ok(None);
    };
    let domains: Vec<String> = row.try_get("", "domains")?;
    if user.status != UserStatus::Active
        || user.deleted_at.is_some()
        || super::application_request::check_email_domain(&domains, &user).is_err()
    {
        return Ok(None);
    }
    Ok(Some(row.try_get("", "version")?))
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub(crate) struct FirstLogin {
    pub request: Uuid,
    pub client: Uuid,
    pub client_version: i64,
    pub session: Uuid,
    pub tenant: Uuid,
    pub policy: i64,
}

/// Call under the policy and client locks, inside the grant transaction.
/// Do not upsert: a competing invite or temporary grant owns its own terms.
pub(crate) async fn open_first(
    db: &DatabaseTransaction,
    user: Uuid,
    app: Uuid,
    proof: &FirstLogin,
) -> Result<bool, sea_orm::DbErr> {
    let Some(target) = apps_entity::Entity::find_by_id(app)
        .lock_shared()
        .one(db)
        .await?
    else {
        return Ok(false);
    };
    if target.system || target.status != CommonStatus::Active {
        return Ok(false);
    }
    if lock_user_app_access(db, user, app).await?.is_some() {
        return Ok(false);
    }
    users::Entity::find_by_id(user)
        .lock_shared()
        .one(db)
        .await?;
    if first_login_policy(db, user, app).await? != Some(proof.policy)
        || !tenant_context::eligible(db, user, app, proof.tenant)
            .await?
            .is_some_and(|t| t.tenant_kind == "personal")
    {
        return Ok(false);
    }
    let row = db
        .execute_raw(crate::db::pg(
            "INSERT INTO user_app_access(user_id,app_id,direct_source)
             VALUES($1,$2,'self_service') ON CONFLICT DO NOTHING",
            [user.into(), app.into()],
        ))
        .await?;
    if row.rows_affected() == 0 {
        return Ok(false);
    }
    audit(db,user,user,app,"app_access_first_login",serde_json::json!({"request":proof.request,"client":proof.client,"tenant":proof.tenant,"policy":proof.policy})).await?;
    Ok(true)
}
