// User administration shares the credential lock with login and recovery.
use crate::{
    db::{
        entity::{identities, users},
        enums::{IdentityKind, UserStatus},
    },
    service::{
        ManagementError,
        accounts::{contact::ContactChannel, password::PasswordIdentityService},
        administration::permissions::{self, Actor, Permission as P},
        admission::enrollment,
        authentication::{security, session},
    },
};
use sea_orm::{ActiveModelTrait, DatabaseConnection, DbErr, Set, TransactionTrait};

pub(in crate::service) async fn lock_user(
    db: &sea_orm::DatabaseTransaction,
    id: uuid::Uuid,
) -> Result<users::Model, ManagementError> {
    PasswordIdentityService::lock_user(db, id)
        .await
        .map_err(|error| match error {
            DbErr::RecordNotFound(_) => ManagementError::Invalid("not_found"),
            error => error.into(),
        })
}

pub struct UserUpdate {
    pub email: Option<Option<String>>,
    pub phone: Option<Option<String>>,
    pub nickname: Option<Option<String>>,
    pub avatar_url: Option<Option<String>>,
}

pub async fn update(
    db: &DatabaseConnection,
    actor: &Actor,
    id: uuid::Uuid,
    input: UserUpdate,
) -> Result<(), ManagementError> {
    pero_utils::redirect::validate_optional_public_http_url(
        input.avatar_url.as_ref().and_then(|v| v.as_deref()),
    )
    .map_err(|_| ManagementError::Invalid("invalid_url"))?;
    let txn = db.begin().await?;
    let access = permissions::authorize(&txn, actor).await?;
    permissions::protect_user(&txn, &access, id).await?;

    let user = lock_user(&txn, id).await?;
    if input.nickname.is_some() || input.avatar_url.is_some() {
        access.require_global(P::UsersUpdate)?;
    }
    if input.email.is_some() || input.phone.is_some() {
        access.require_global(P::UsersContactUpdate)?;
    }
    let mut active: users::ActiveModel = user.clone().into();
    let mut contact_changed = false;
    for (channel, value) in [
        (ContactChannel::Email, input.email),
        (ContactChannel::Phone, input.phone),
    ] {
        if let Some(mut new_value) = value {
            if let Some(value) = &mut new_value {
                let normalized = channel
                    .normalize(value)
                    .ok_or(ManagementError::Invalid(channel.format_error()))?;
                if normalized != value.as_str() {
                    *value = normalized.into_owned();
                }
            }
            contact_changed |= channel.apply_user_contact_update(&user, &mut active, new_value);
        }
    }

    if let Some(nickname) = input.nickname {
        active.nickname = Set(nickname);
    }
    if let Some(avatar) = input.avatar_url {
        active.avatar_url = Set(avatar);
    }
    active.updated_at = Set(time::OffsetDateTime::now_utc());
    active.update(&txn).await?;
    if contact_changed {
        super::contact::invalidate_contact_credentials(&txn, id, None).await?;
        security::notify(&txn, &user, "contact_changed").await?;
    }
    txn.commit().await?;
    Ok(())
}

pub async fn set_status(
    db: &DatabaseConnection,
    actor: &Actor,
    id: uuid::Uuid,
    status: UserStatus,
) -> Result<(), ManagementError> {
    let txn = db.begin().await?;
    let access = permissions::authorize(&txn, actor).await?;
    permissions::protect_user(&txn, &access, id).await?;
    if id == actor.session.user_id {
        return Err(ManagementError::Invalid("cannot_modify_self"));
    }
    access.require_global(P::UsersStatusUpdate)?;

    if status != UserStatus::Active {
        crate::service::organizations::tenant_policy::lock_creator_creation(&txn, id).await?;
    }
    let user = lock_user(&txn, id).await?;
    apply_status(&txn, user, status).await?;
    txn.commit().await?;
    Ok(())
}

/// Caller holds the policy, creator (for deactivation) and user locks.
pub(in crate::service) async fn apply_status(
    txn: &sea_orm::DatabaseTransaction,
    user: users::Model,
    status: UserStatus,
) -> Result<(), ManagementError> {
    let id = user.id;
    let mut active: users::ActiveModel = user.into();
    if status != UserStatus::Active {
        // Match token issuance's user-before-organization lock order.
        crate::service::organizations::tenant::ensure_other_active_owner(txn, id).await?;
        crate::service::administration::admin::protect_last_super_admin(txn, id).await?;
        enrollment::invalidate_sponsor(txn, id).await?;
        security::execute(
            txn,
            "WITH withdrawn AS (
                 UPDATE tenant_app_requests SET status='withdrawn',updated_at=statement_timestamp()
                 WHERE requested_by=$1 AND status='pending'
             )
             UPDATE tenant_invitations SET status='revoked'
             WHERE (invited_by=$1 OR invitee_id=$1) AND status='pending'",
            vec![id.into()],
        )
        .await?;
        // Keep the enrolled authenticator and personal codes, but never
        // reactivate a setup draft or an administrator's temporary code.
        security::execute(
            txn,
            "WITH drafts AS (DELETE FROM user_mfa WHERE user_id=$1 AND NOT enabled)
             UPDATE user_mfa SET pending_secret_enc=NULL,setup_session=NULL,
                    assisted_recovery_hash=NULL,assisted_recovery_expires_at=NULL
             WHERE user_id=$1 AND enabled AND (pending_secret_enc IS NOT NULL OR assisted_recovery_hash IS NOT NULL)",
            vec![id.into()],
        )
        .await?;
    }
    active.status = Set(status.clone());
    active.updated_at = Set(time::OffsetDateTime::now_utc());
    active.update(txn).await?;
    if status != UserStatus::Active {
        super::contact::invalidate_contact_credentials(txn, id, None).await?;
        crate::service::admission::application_request::close(txn, Some(id), None).await?;
        session::SessionService::revoke_all_login_state_for_user_in_db(
            txn,
            id,
            "user_status_changed",
        )
        .await?;
    }
    Ok(())
}

pub async fn reset_password(
    db: &DatabaseConnection,
    actor: &Actor,
    policy: &crate::config::PasswordConfig,
    id: uuid::Uuid,
    password: &str,
) -> Result<(), ManagementError> {
    if password.is_empty() {
        return Err(ManagementError::Invalid("password_required"));
    }
    policy
        .validate_password(password)
        .map_err(ManagementError::Validation)?;
    let hash = PasswordIdentityService::hash_password(password).await?;
    let txn = db.begin().await?;
    let access = permissions::authorize(&txn, actor).await?;
    permissions::protect_user(&txn, &access, id).await?;
    access.require_global(P::UsersPasswordReset)?;

    let user = lock_user(&txn, id).await?;
    let identity = PasswordIdentityService::find(&txn, id)
        .await?
        .ok_or(ManagementError::Invalid("no_password_identity"))?;
    PasswordIdentityService::update_hashed(&txn, identity, hash, time::OffsetDateTime::now_utc())
        .await?;
    session::SessionService::revoke_all_login_state_for_user_in_db(
        &txn,
        id,
        "admin_password_reset",
    )
    .await?;
    crate::service::authentication::passkey::reset(&txn, user.id).await?;
    security::notify(&txn, &user, "admin_password_reset").await?;
    txn.commit().await?;
    Ok(())
}

pub(crate) enum RegistrationCredential<'a> {
    Password(pero_utils::crypto::password::PasswordHashResult),
    Social {
        provider_id: uuid::Uuid,
        subject: &'a str,
    },
}

/// Create an account and its initial identity in the caller's transaction.
pub(crate) async fn create_registered_user(
    txn: &sea_orm::DatabaseTransaction,
    username: &str,
    email: Option<String>,
    phone: Option<String>,
    contact_verified: bool,
    credential: RegistrationCredential<'_>,
) -> Result<(users::Model, identities::Model), ManagementError> {
    crate::db::helper::user::validate_username(username).map_err(ManagementError::Invalid)?;
    let now = time::OffsetDateTime::now_utc();
    let user = users::ActiveModel {
        id: Set(uuid::Uuid::now_v7()),
        username: Set(username.trim().to_owned()),
        email_verified_at: Set((contact_verified && email.is_some()).then_some(now)),
        phone_verified_at: Set((contact_verified && phone.is_some()).then_some(now)),
        email: Set(email),
        phone: Set(phone),
        status: Set(UserStatus::Active),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(txn)
    .await
    .map_err(registration_conflict)?;
    let identity = match credential {
        RegistrationCredential::Password(hash) => {
            let provider = crate::db::helper::identity_provider::find_local_provider(txn).await?;
            PasswordIdentityService::create_hashed(
                txn,
                user.id,
                provider.id,
                user.id.to_string(),
                hash,
                now,
            )
            .await?
        }
        RegistrationCredential::Social {
            provider_id,
            subject,
        } => {
            enrollment::allow_social(txn, provider_id).await?;
            identities::ActiveModel {
                id: Set(uuid::Uuid::now_v7()),
                user_id: Set(user.id),
                provider_id: Set(provider_id),
                kind: Set(IdentityKind::Oauth),
                subject: Set(Some(subject.to_owned())),
                profile: Set(serde_json::json!({})),
                created_at: Set(now),
                updated_at: Set(now),
                ..Default::default()
            }
            .insert(txn)
            .await
            .map_err(registration_conflict)?
        }
    };
    Ok((user, identity))
}

fn registration_conflict(error: DbErr) -> ManagementError {
    use sea_orm::{RuntimeErr, sqlx};

    if let DbErr::Exec(RuntimeErr::SqlxError(inner)) | DbErr::Query(RuntimeErr::SqlxError(inner)) =
        &error
        && let sqlx::Error::Database(database) = &**inner
    {
        match database.constraint() {
            Some("ux_users_username_alive") => {
                return ManagementError::Invalid("enrollment_username_taken");
            }
            Some("ux_users_email_alive" | "ux_users_phone_alive") => {
                return ManagementError::Invalid("existing_account_login_required");
            }
            Some("ux_identities_provider_subject_bound") => {
                return ManagementError::Invalid("social_identity_taken");
            }
            _ => {}
        }
    }
    error.into()
}
