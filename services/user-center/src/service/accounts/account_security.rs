use crate::{
    db::{
        entity::{
            apps, oauth_clients, refresh_tokens, sso_sessions, user_app_access, user_consents,
            users,
        },
        enums::{CommonStatus, UserStatus},
    },
    service::{
        ManagementError,
        accounts::{contact::ContactChannel, password::PasswordIdentityService},
        administration::admin,
        admission::access,
        authentication::{security, session::SessionService},
        oauth2::app_session,
    },
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, EntityTrait,
    QueryFilter, QuerySelect, QueryTrait, Set, TransactionTrait, sea_query::Expr,
};
use time::OffsetDateTime;
use uuid::Uuid;

/// The selection is always intersected with the authenticated user's sessions.
pub async fn revoke_sessions<C: ConnectionTrait>(
    db: &C,
    user_id: Uuid,
    selection: Condition,
    reason: &str,
) -> Result<u64, sea_orm::DbErr> {
    let filter = Condition::all()
        .add(sso_sessions::Column::UserId.eq(user_id))
        .add(selection);
    let ids = sso_sessions::Entity::find()
        .select_only()
        .column(sso_sessions::Column::Id)
        .filter(filter.clone())
        .into_query();
    let now = OffsetDateTime::now_utc();
    let changed = sso_sessions::Entity::update_many()
        .col_expr(sso_sessions::Column::RevokedAt, Expr::value(Some(now)))
        .col_expr(sso_sessions::Column::RevokeReason, Expr::value(reason))
        .filter(filter)
        .filter(sso_sessions::Column::RevokedAt.is_null())
        .exec(db)
        .await?;
    SessionService::revoke_refresh_tokens_where_on(db, reason, |query| {
        query
            .filter(refresh_tokens::Column::UserId.eq(user_id))
            .filter(refresh_tokens::Column::SessionId.in_subquery(ids))
    })
    .await?;
    Ok(changed.rows_affected)
}

/// Withdraw consent and existing grants without removing the user's app access eligibility.
pub async fn revoke_authorization(
    db: &DatabaseConnection,
    session: &crate::state::session::SsoSession,
    config: &crate::config::SsoConfig,
    app_id: Uuid,
) -> Result<(), ManagementError> {
    let user_id = session.user_id;
    let txn = db.begin().await?;
    apps::Entity::find_by_id(app_id)
        .lock_shared()
        .one(&txn)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?;
    // Match grant issuance's app -> access -> user -> grant lock order.
    access::lock_user_app_access(&txn, user_id, app_id).await?;
    lock_account_session(&txn, session, config).await?;
    SessionService::revoke_app_grants(&txn, app_id, Some(user_id), "consent_revoked").await?;
    delete_app_consents(&txn, user_id, app_id).await?;
    txn.commit().await?;
    Ok(())
}

async fn delete_app_consents(
    txn: &sea_orm::DatabaseTransaction,
    user_id: Uuid,
    app_id: Uuid,
) -> Result<(), sea_orm::DbErr> {
    let clients = oauth_clients::Entity::find()
        .select_only()
        .column(oauth_clients::Column::Id)
        .filter(oauth_clients::Column::AppId.eq(app_id))
        .into_query();
    user_consents::Entity::delete_many()
        .filter(user_consents::Column::UserId.eq(user_id))
        .filter(user_consents::Column::ClientId.in_subquery(clients))
        .exec(txn)
        .await?;
    Ok(())
}

pub async fn unlink_identity(
    db: &DatabaseConnection,
    session: &crate::state::session::SsoSession,
    config: &crate::config::SsoConfig,
    identity_id: Uuid,
) -> Result<(), ManagementError> {
    let user_id = session.user_id;
    let txn = db.begin().await?;
    // Provider disablement must not invalidate the remaining login method mid-unlink.
    admin::read_lock_policy(&txn).await?;
    let user = lock_recent_account_session(&txn, session, config).await?;
    let methods = txn
        .query_one_raw(crate::db::pg(
            "SELECT bool_or(i.kind='password' AND i.password_hash<>'') AS has_password,
                bool_or(i.id<>$2 AND i.kind='oauth' AND p.enabled) AS other_login,
                bool_or(i.id=$2 AND p.kind='oidc' AND p.enabled) AS removing_oidc,
                bool_or(i.id<>$2 AND i.kind='oauth' AND p.kind='oidc' AND p.enabled) AS other_oidc
         FROM identities i JOIN identity_providers p ON p.id=i.provider_id
         WHERE i.user_id=$1 AND i.unbound_at IS NULL
         HAVING bool_or(i.id=$2 AND i.kind='oauth')",
            [user_id.into(), identity_id.into()],
        ))
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?;
    if !methods.try_get::<bool>("", "has_password")? {
        if !methods.try_get::<bool>("", "other_login")? {
            return Err(ManagementError::Invalid("last_login_identity"));
        }
        if methods.try_get::<bool>("", "removing_oidc")?
            && !methods.try_get::<bool>("", "other_oidc")?
        {
            return Err(ManagementError::Invalid("last_reauthentication_identity"));
        }
    }
    // Clear upstream identifiers and any pending OIDC proof together.
    security::execute(
        &txn,
        "WITH retired AS (
             UPDATE identities SET subject=NULL,profile='{}',unbound_at=statement_timestamp(),updated_at=statement_timestamp()
             WHERE id=$2 AND user_id=$1
         )
         UPDATE sso_sessions SET oidc_reauthenticated_at=NULL
         WHERE user_id=$1 AND revoked_at IS NULL AND oidc_reauthenticated_at IS NOT NULL",
        vec![user_id.into(),identity_id.into()],
    )
    .await?;
    revoke_sessions(
        &txn,
        user_id,
        Condition::all().add(sso_sessions::Column::IdentityId.eq(identity_id)),
        "identity_unlinked",
    )
    .await?;
    security::notify(&txn, &user, "identity_unlinked").await?;
    txn.commit().await?;
    Ok(())
}

pub(crate) async fn lock_account_session<C: ConnectionTrait>(
    db: &C,
    session: &crate::state::session::SsoSession,
    config: &crate::config::SsoConfig,
) -> Result<users::Model, ManagementError> {
    Ok(lock_account(db, session, config).await?.0)
}

pub(in crate::service) async fn lock_account<C: ConnectionTrait>(
    db: &C,
    session: &crate::state::session::SsoSession,
    config: &crate::config::SsoConfig,
) -> Result<(users::Model, sso_sessions::Model), ManagementError> {
    let user = match PasswordIdentityService::lock_user(db, session.user_id).await {
        Err(sea_orm::DbErr::RecordNotFound(_)) => {
            return Err(ManagementError::Invalid("unauthorized"));
        }
        result => result?,
    };
    if user.status != UserStatus::Active {
        return Err(ManagementError::Invalid("unauthorized"));
    }
    let session = crate::db::helper::session::lock_active(
        db,
        session.id,
        session.user_id,
        config.session_idle_ttl_seconds,
    )
    .await?
    .ok_or(ManagementError::Invalid("unauthorized"))?;
    security::RecentAuthPolicy::from(config).require_live(&session, OffsetDateTime::now_utc())?;
    Ok((user, session))
}

pub(in crate::service) async fn lock_recent_account_session(
    txn: &sea_orm::DatabaseTransaction,
    session: &crate::state::session::SsoSession,
    config: &crate::config::SsoConfig,
) -> Result<users::Model, ManagementError> {
    let (user, current) = lock_account(txn, session, config).await?;
    security::RecentAuthPolicy::from(config)
        .require_sensitive(&current, OffsetDateTime::now_utc())?;
    Ok(user)
}

pub async fn revoke_account_sessions(
    db: &DatabaseConnection,
    session: &crate::state::session::SsoSession,
    config: &crate::config::SsoConfig,
    selection: Condition,
) -> Result<u64, ManagementError> {
    let txn = db.begin().await?;
    lock_account_session(&txn, session, config).await?;
    let changed = revoke_sessions(&txn, session.user_id, selection, "user_revoked").await?;
    txn.commit().await?;
    Ok(changed)
}

/// Withdraw only the selected application device(s), keeping browser SSO intact.
pub async fn revoke_account_app_sessions(
    db: &DatabaseConnection,
    session: &crate::state::session::SsoSession,
    config: &crate::config::SsoConfig,
    device: Option<Uuid>,
    app: Option<Uuid>,
) -> Result<(), ManagementError> {
    let txn = db.begin().await?;
    lock_account_session(&txn, session, config).await?;
    match (device, app) {
        (Some(id), None) => {
            app_session::revoke_device(&txn, session.user_id, id, "user_revoked").await?
        }
        (None, Some(id)) => {
            app_session::revoke_other_devices(&txn, session.user_id, id, session.id).await?
        }
        _ => return Err(ManagementError::Invalid("invalid_request")),
    }
    let target = device
        .or(app)
        .ok_or(ManagementError::Invalid("invalid_request"))?;
    security::execute(
        &txn,
        "INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status)
         SELECT id,username,$2,$3,'success',200 FROM users WHERE id=$1",
        vec![
            session.user_id.into(),
            if device.is_some() {
                "app_device_revoked"
            } else {
                "app_other_devices_revoked"
            }
            .into(),
            target.to_string().into(),
        ],
    )
    .await?;
    txn.commit().await?;
    Ok(())
}

/// Remove membership, consent and issued credentials together; keep the shared account.
pub async fn leave_app(
    state: &crate::state::app::AppState,
    session: &crate::state::session::SsoSession,
    app_id: Uuid,
) -> Result<(), ManagementError> {
    let txn = state.db.begin().await?;
    admin::lock_policy(&txn).await?;
    let app = apps::Entity::find_by_id(app_id)
        .lock_shared()
        .one(&txn)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?;
    if app.system {
        return Err(ManagementError::Invalid("system_app_protected"));
    }
    // An explicit withdrawal survives expiry or loss of the last group grant.
    let access = access::lock_user_app_access(&txn, session.user_id, app_id).await?;
    lock_account_session(&txn, session, &state.config.sso).await?;
    let Some(access) = access else {
        return Ok(());
    };
    if !access::blocked(&access) {
        access::revoke_explicit(&txn, session.user_id, app_id, "membership_withdrawn").await?;
    } else {
        // An already blocked grant is not updated, so the cleanup trigger will not run.
        security::execute(
            &txn,
            "WITH preferences AS (DELETE FROM user_portal_apps WHERE user_id=$1 AND app_id=$2)
             DELETE FROM user_portal_spaces WHERE user_id=$1 AND app_id=$2",
            vec![session.user_id.into(), app_id.into()],
        )
        .await?;
    }
    delete_app_consents(&txn, session.user_id, app_id).await?;
    security::execute(&txn,"INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status) SELECT id,username,'membership_withdrawn',$2,'success',200 FROM users WHERE id=$1",vec![session.user_id.into(),app_id.to_string().into()]).await?;
    txn.commit().await?;
    Ok(())
}

/// Lock before the account, in the same order as token issuance and organization creation.
pub(in crate::service) async fn lock_sources(
    txn: &sea_orm::DatabaseTransaction,
    user: Uuid,
) -> Result<(), ManagementError> {
    crate::service::organizations::tenant_policy::lock_creator_creation(txn, user).await?;
    security::execute(
        txn,
        "SELECT a.id FROM apps a JOIN user_app_access g ON g.app_id=a.id
         WHERE g.user_id=$1 ORDER BY a.id FOR SHARE OF a FOR UPDATE OF g",
        vec![user.into()],
    )
    .await?;
    Ok(())
}

/// Under the policy, application and account locks. A later reactivation must
/// not restore an old direct, group or organization-derived entitlement.
pub(in crate::service) async fn remove_all_sources(
    txn: &sea_orm::DatabaseTransaction,
    user: uuid::Uuid,
) -> Result<(), sea_orm::DbErr> {
    security::execute(
        txn,
        "WITH policies AS (DELETE FROM tenant_creation_policies WHERE user_id=$1),
              consents AS (DELETE FROM user_consents WHERE user_id=$1),
              codes AS (DELETE FROM authorization_codes WHERE user_id=$1),
              removed AS (DELETE FROM access_group_members WHERE user_id=$1 RETURNING group_id)
         UPDATE access_groups SET revision=revision+1 WHERE id IN(SELECT group_id FROM removed)",
        vec![user.into()],
    )
    .await?;
    security::execute(
        txn,
        "UPDATE user_app_access SET status='disabled',admission_origin='explicit',
             direct_source=NULL,direct_granted_at=NULL,direct_expires_at=NULL,explicit_until=NULL,
             organization_activated=false,token_version=token_version+1,access_revision=access_revision+1,updated_at=now()
         WHERE user_id=$1",
        vec![user.into()],
    )
    .await?;
    Ok(())
}

/// Require recent authentication and remove identifying data while retaining audit references.
pub async fn close_account(
    state: &crate::state::app::AppState,
    session: &crate::state::session::SsoSession,
    confirmation: &str,
) -> Result<(), ManagementError> {
    let txn = state.db.begin().await?;
    admin::lock_policy(&txn).await?;
    lock_sources(&txn, session.user_id).await?;
    let user = lock_recent_account_session(&txn, session, &state.config.sso).await?;
    if security::role(&txn, session.user_id).await?.is_some() {
        return Err(ManagementError::Invalid("remove_admin_role_first"));
    }
    if confirmation != user.username {
        return Err(ManagementError::Invalid("confirmation_mismatch"));
    }
    // Token issuance takes application, user and session locks before the organization lock.
    crate::service::organizations::tenant::ensure_other_active_owner(&txn, session.user_id).await?;
    SessionService::revoke_all_login_state_for_user_in_db(&txn, user.id, "account_closed").await?;
    let email = ContactChannel::Email.verified_value(&user);
    let phone = ContactChannel::Phone.verified_value(&user);
    security::execute(
        &txn,
        "UPDATE enrollments SET status='revoked'
         WHERE (email=$1::citext OR phone=$2::citext)
           AND status IN ('pending_verification','pending_approval','ready')",
        vec![email.into(), phone.into()],
    )
    .await?;
    security::execute(
        &txn,
        "DELETE FROM notification_outbox o USING enrollments e
         WHERE o.enrollment_id=e.id AND (e.email=$1::citext OR e.phone=$2::citext)",
        vec![email.into(), phone.into()],
    )
    .await?;
    // Closing the account retires the entire challenge, including old
    // destination addresses. Retain the separate masked delivery history.
    security::execute(
        &txn,
        "WITH contacts AS (DELETE FROM contact_change_requests WHERE user_id=$1),
              resets AS (DELETE FROM password_reset_tokens WHERE user_id=$1)
         DELETE FROM notification_outbox WHERE user_id=$1",
        vec![user.id.into()],
    )
    .await?;
    security::execute(
        &txn,
        "UPDATE tenant_invitations SET status='revoked'
         WHERE status='pending' AND (invited_by=$1 OR invitee_id=$1)",
        vec![user.id.into()],
    )
    .await?;
    remove_all_sources(&txn, user.id).await?;
    crate::service::admission::application_request::close(&txn, Some(user.id), None).await?;
    // Keep tenant IDs and membership tombstones for downstream reconciliation.
    for sql in [
        "DELETE FROM application_access_requests WHERE user_id=$1",
        "UPDATE tenant_members SET status='removed',auth_version=auth_version+1,updated_at=now()
         WHERE user_id=$1 AND status='active'",
        "DELETE FROM identities WHERE user_id=$1",
        "DELETE FROM user_mfa WHERE user_id=$1",
        "DELETE FROM device_authorizations WHERE user_id=$1",
        "DELETE FROM inbox_messages WHERE user_id=$1",
        "DELETE FROM passkey_users WHERE user_id=$1",
    ] {
        security::execute(&txn, sql, vec![user.id.into()]).await?;
    }
    security::execute(
        &txn,
        "INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status)
         VALUES($1,$2,'account_closed','/account/close','success',200)",
        vec![user.id.into(), user.username.into()],
    )
    .await?;
    security::execute(&txn,
        "UPDATE users SET status='disabled',deleted_at=now(),updated_at=now(),username=$2,
         email=NULL,email_verified_at=NULL,phone=NULL,phone_verified_at=NULL,nickname=NULL,avatar_url=NULL WHERE id=$1",
        vec![user.id.into(),format!("deleted_{}",user.id.simple()).into()]).await?;
    txn.commit().await?;
    Ok(())
}

/// Users manage only their own application's MFA preference under the grant locks.
pub async fn set_app_mfa(
    state: &crate::state::app::AppState,
    session: &crate::state::session::SsoSession,
    app_id: Uuid,
    required: bool,
) -> Result<(), ManagementError> {
    let txn = state.db.begin().await?;
    let app = apps::Entity::find_by_id(app_id)
        .lock_shared()
        .one(&txn)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?;
    if app.system || app.status != CommonStatus::Active {
        return Err(ManagementError::Invalid("forbidden"));
    }
    let access = access::lock_active_grant(&txn, session.user_id, app_id)
        .await?
        .ok_or(ManagementError::Invalid("forbidden"))?;
    lock_recent_account_session(&txn, session, &state.config.sso).await?;
    if required && !security::mfa_enabled(&txn, session.user_id).await? {
        return Err(ManagementError::Invalid("mfa_not_enabled"));
    }
    if !required && app.enforce_mfa {
        return Err(ManagementError::Invalid("app_mfa_enforced"));
    }
    if access.require_mfa != required {
        let mut active: user_app_access::ActiveModel = access.into();
        active.require_mfa = Set(required);
        active.updated_at = Set(OffsetDateTime::now_utc());
        active.update(&txn).await?;
        SessionService::revoke_app_grants(&txn, app_id, Some(session.user_id), "app_mfa_changed")
            .await?;
        security::execute(&txn,
            "INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status) SELECT id,username,$2,$3,'success',200 FROM users WHERE id=$1",
            vec![session.user_id.into(), format!("security:app_mfa:{}", required).into(), app_id.to_string().into()]).await?;
    }
    txn.commit().await?;
    Ok(())
}
