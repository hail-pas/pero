use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, EntityTrait,
    QueryFilter, QuerySelect, QueryTrait, Set, TransactionTrait, sea_query::Expr,
};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    ManagementError, contact::ContactChannel, password::PasswordIdentityService,
    session::SessionService,
};
use crate::db::entity::{
    apps, identities, identity_providers, oauth_clients, refresh_tokens, sso_sessions,
    user_app_access, user_consents, users,
};
use crate::db::enums::{CommonStatus, IdentityKind, IdentityProviderKind, UserStatus};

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
    super::access::lock_user_app_access(&txn, user_id, app_id).await?;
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
    let user = lock_recent_account_session(&txn, session, config).await?;
    let (identity, provider) = identities::Entity::find_by_id(identity_id)
        .filter(identities::Column::UserId.eq(user_id))
        .filter(identities::Column::Kind.eq(IdentityKind::Oauth))
        .filter(identities::Column::UnboundAt.is_null())
        .find_also_related(identity_providers::Entity)
        .one(&txn)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?;
    let remaining = identities::Entity::find()
        .filter(identities::Column::UserId.eq(user_id))
        .filter(identities::Column::Id.ne(identity_id))
        .filter(identities::Column::UnboundAt.is_null())
        .find_also_related(identity_providers::Entity)
        .all(&txn)
        .await?;
    let has_password = remaining.iter().any(|(identity, _)| {
        identity.kind == IdentityKind::Password
            && identity
                .password_hash
                .as_ref()
                .is_some_and(|hash| !hash.is_empty())
    });
    if !has_password
        && !remaining.iter().any(|(identity, provider)| {
            identity.kind == IdentityKind::Oauth
                && provider.as_ref().is_some_and(|provider| provider.enabled)
        })
    {
        return Err(ManagementError::Invalid("last_login_identity"));
    }
    let enabled_oidc = |provider: &identity_providers::Model| {
        provider.enabled && provider.kind == IdentityProviderKind::Oidc
    };
    if !has_password
        && provider.as_ref().is_some_and(enabled_oidc)
        && !remaining.iter().any(|(identity, provider)| {
            identity.kind == IdentityKind::Oauth && provider.as_ref().is_some_and(enabled_oidc)
        })
    {
        return Err(ManagementError::Invalid("last_reauthentication_identity"));
    }
    let now = OffsetDateTime::now_utc();
    let mut active: identities::ActiveModel = identity.into();
    active.unbound_at = Set(Some(now));
    active.updated_at = Set(now);
    active.update(&txn).await?;
    // A pending OIDC proof belongs to the pre-unlink set of identities.
    super::security::execute(
        &txn,
        "UPDATE sso_sessions SET oidc_reauthenticated_at=NULL WHERE user_id=$1 AND revoked_at IS NULL AND oidc_reauthenticated_at IS NOT NULL",
        vec![user_id.into()],
    )
    .await?;
    revoke_sessions(
        &txn,
        user_id,
        Condition::all().add(sso_sessions::Column::IdentityId.eq(identity_id)),
        "identity_unlinked",
    )
    .await?;
    super::security::notify(&txn, &user, "identity_unlinked").await?;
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

pub(super) async fn lock_account<C: ConnectionTrait>(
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
    super::security::RecentAuthPolicy::from(config)
        .require_live(&session, OffsetDateTime::now_utc())?;
    Ok((user, session))
}

pub(super) async fn lock_recent_account_session(
    txn: &sea_orm::DatabaseTransaction,
    session: &crate::state::session::SsoSession,
    config: &crate::config::SsoConfig,
) -> Result<users::Model, ManagementError> {
    let (user, current) = lock_account(txn, session, config).await?;
    super::security::RecentAuthPolicy::from(config)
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
            super::app_session::revoke_device(&txn, session.user_id, id, "user_revoked").await?
        }
        (None, Some(id)) => {
            super::app_session::revoke_other_devices(&txn, session.user_id, id, session.id).await?
        }
        _ => return Err(ManagementError::Invalid("invalid_request")),
    }
    let target = device
        .or(app)
        .ok_or(ManagementError::Invalid("invalid_request"))?;
    super::security::execute(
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
    super::admin::lock_policy(&txn).await?;
    let app = apps::Entity::find_by_id(app_id)
        .lock_shared()
        .one(&txn)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?;
    if app.system {
        return Err(ManagementError::Invalid("system_app_protected"));
    }
    // An explicit withdrawal survives expiry or loss of the last group grant.
    let access = super::access::lock_user_app_access(&txn, session.user_id, app_id).await?;
    lock_account_session(&txn, session, &state.config.sso).await?;
    let Some(access) = access else {
        return Ok(());
    };
    if !super::access::blocked(&access) {
        super::access::revoke_explicit(&txn, session.user_id, app_id, "membership_withdrawn")
            .await?;
    } else {
        // An already blocked grant is not updated, so the cleanup trigger will not run.
        super::security::execute(
            &txn,
            "DELETE FROM user_portal_spaces WHERE user_id=$1 AND app_id=$2",
            vec![session.user_id.into(), app_id.into()],
        )
        .await?;
    }
    delete_app_consents(&txn, session.user_id, app_id).await?;
    super::security::execute(&txn,"INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status) SELECT id,username,'membership_withdrawn',$2,'success',200 FROM users WHERE id=$1",vec![session.user_id.into(),app_id.to_string().into()]).await?;
    txn.commit().await?;
    Ok(())
}

/// Require recent authentication and remove identifying data while retaining audit references.
pub async fn close_account(
    state: &crate::state::app::AppState,
    session: &crate::state::session::SsoSession,
    confirmation: &str,
) -> Result<(), ManagementError> {
    let txn = state.db.begin().await?;
    super::admin::lock_policy(&txn).await?;
    // A concurrent organization creation must commit before the last-owner check.
    super::tenant_policy::lock_creator_creation(&txn, session.user_id).await?;
    // Take app and grant locks in issuance order in a single round trip.
    super::security::execute(
        &txn,
        "SELECT a.id FROM apps a JOIN user_app_access u ON u.app_id=a.id
         WHERE u.user_id=$1 ORDER BY a.id FOR SHARE OF a FOR UPDATE OF u",
        vec![session.user_id.into()],
    )
    .await?;
    let user = lock_recent_account_session(&txn, session, &state.config.sso).await?;
    if super::security::role(&txn, session.user_id)
        .await?
        .is_some()
    {
        return Err(ManagementError::Invalid("remove_admin_role_first"));
    }
    if confirmation != user.username {
        return Err(ManagementError::Invalid("confirmation_mismatch"));
    }
    // Token issuance takes application, user and session locks before the organization lock.
    super::tenant::ensure_other_active_owner(&txn, session.user_id).await?;
    SessionService::revoke_all_login_state_for_user_in_db(&txn, user.id, "account_closed").await?;
    super::contact::invalidate_contact_credentials(&txn, user.id, None).await?;
    let email = ContactChannel::Email.verified_value(&user);
    let phone = ContactChannel::Phone.verified_value(&user);
    super::security::execute(
        &txn,
        "UPDATE enrollments SET status='revoked'
         WHERE (email=$1::citext OR phone=$2::citext)
           AND status IN ('pending_verification','pending_approval','ready')",
        vec![email.into(), phone.into()],
    )
    .await?;
    super::security::execute(
        &txn,
        "DELETE FROM notification_outbox o USING enrollments e
         WHERE o.enrollment_id=e.id AND (e.email=$1::citext OR e.phone=$2::citext)",
        vec![email.into(), phone.into()],
    )
    .await?;
    super::security::execute(
        &txn,
        "DELETE FROM notification_outbox WHERE user_id=$1",
        vec![user.id.into()],
    )
    .await?;
    super::security::execute(
        &txn,
        "UPDATE tenant_invitations SET status='revoked'
         WHERE status='pending' AND (invited_by=$1 OR invitee_id=$1)",
        vec![user.id.into()],
    )
    .await?;
    super::security::execute(
        &txn,
        "WITH removed AS (DELETE FROM access_group_members WHERE user_id=$1 RETURNING group_id)
        UPDATE access_groups SET revision=revision+1 WHERE id IN(SELECT group_id FROM removed)",
        vec![user.id.into()],
    )
    .await?;
    super::security::execute(
        &txn,
        "UPDATE user_app_access SET status='disabled',admission_origin='explicit',
             direct_source=NULL,direct_granted_at=NULL,direct_expires_at=NULL,explicit_until=NULL,
             organization_activated=false,token_version=token_version+1,updated_at=now()
         WHERE user_id=$1",
        vec![user.id.into()],
    )
    .await?;
    super::security::execute(
        &txn,
        "DELETE FROM application_access_requests WHERE user_id=$1",
        vec![user.id.into()],
    )
    .await?;
    super::security::execute(
        &txn,
        "UPDATE tenant_members SET status='removed',auth_version=auth_version+1,updated_at=now() WHERE user_id=$1 AND status='active'",
        vec![user.id.into()],
    )
    .await?;
    // A personal workspace is named from the user's username or nickname at registration.
    // Scrub that copy too when closing the account; keep the tenant ID for referential integrity.
    super::security::execute(
        &txn,
        "UPDATE tenants SET name='Deleted account',updated_at=now() WHERE kind='personal' AND owner_user_id=$1",
        vec![user.id.into()],
    )
    .await?;
    super::security::execute(
        &txn,
        "DELETE FROM user_consents WHERE user_id=$1",
        vec![user.id.into()],
    )
    .await?;
    super::security::execute(
        &txn,
        "DELETE FROM identities WHERE user_id=$1",
        vec![user.id.into()],
    )
    .await?;
    super::security::execute(
        &txn,
        "DELETE FROM user_mfa WHERE user_id=$1",
        vec![user.id.into()],
    )
    .await?;
    super::security::execute(&txn,"INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status) VALUES($1,$2,'account_closed','/account/close','success',200)",vec![user.id.into(),user.username.clone().into()]).await?;
    for sql in [
        "DELETE FROM device_authorizations WHERE user_id=$1",
        "DELETE FROM inbox_messages WHERE user_id=$1",
        "DELETE FROM passkey_users WHERE user_id=$1",
    ] {
        super::security::execute(&txn, sql, vec![user.id.into()]).await?;
    }
    super::security::execute(&txn,"UPDATE users SET status='disabled',deleted_at=now(),updated_at=now(),username=$2,email=NULL,email_verified_at=NULL,phone=NULL,phone_verified_at=NULL,nickname=NULL,avatar_url=NULL WHERE id=$1",vec![user.id.into(),format!("deleted_{}",user.id.simple()).into()]).await?;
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
    let access = super::access::lock_active_grant(&txn, session.user_id, app_id)
        .await?
        .ok_or(ManagementError::Invalid("forbidden"))?;
    lock_recent_account_session(&txn, session, &state.config.sso).await?;
    if required && !super::security::mfa_enabled(&txn, session.user_id).await? {
        return Err(ManagementError::Invalid("mfa_not_enabled"));
    }
    if access.require_mfa != required {
        let mut active: user_app_access::ActiveModel = access.into();
        active.require_mfa = Set(required);
        active.updated_at = Set(OffsetDateTime::now_utc());
        active.update(&txn).await?;
        SessionService::revoke_app_grants(&txn, app_id, Some(session.user_id), "app_mfa_changed")
            .await?;
        super::security::execute(&txn,
            "INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status) SELECT id,username,$2,$3,'success',200 FROM users WHERE id=$1",
            vec![session.user_id.into(), format!("security:app_mfa:{}", required).into(), app_id.to_string().into()]).await?;
    }
    txn.commit().await?;
    Ok(())
}
