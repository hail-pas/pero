use super::permissions::{self, Actor, Permission as P};
// User administration shares the credential lock with login and recovery.
use super::{ManagementError, contact::ContactChannel, password::PasswordIdentityService};
use crate::db::{
    entity::{identities, users},
    enums::{IdentityKind, UserStatus},
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DbErr, EntityTrait, QueryFilter, Set,
    TransactionTrait,
};

async fn lock_user(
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
    for (channel, value, error) in [
        (ContactChannel::Email, &input.email, "email_invalid"),
        (ContactChannel::Phone, &input.phone, "phone_invalid"),
    ] {
        if value
            .as_ref()
            .and_then(|value| value.as_deref())
            .is_some_and(|value| !channel.is_valid_format(value))
        {
            return Err(ManagementError::Invalid(error));
        }
    }
    let changed = input.email.as_ref().is_some_and(|v| v != &user.email)
        || input.phone.as_ref().is_some_and(|v| v != &user.phone);
    let mut active: users::ActiveModel = user.clone().into();
    if let Some(email) = input.email {
        ContactChannel::Email.apply_user_contact_update(&user, &mut active, email);
    }

    if let Some(phone) = input.phone {
        ContactChannel::Phone.apply_user_contact_update(&user, &mut active, phone);
    }

    if let Some(nickname) = input.nickname {
        active.nickname = Set(nickname);
    }
    if let Some(avatar) = input.avatar_url {
        active.avatar_url = Set(avatar);
    }
    active.updated_at = Set(time::OffsetDateTime::now_utc());
    active.update(&txn).await?;
    if changed {
        super::contact::invalidate_contact_credentials(&txn, id, None).await?;
        super::security::notify(&txn, &user, "contact_changed").await?;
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
        // Serialize creation before checking that no organization loses its last owner.
        super::tenant_policy::lock_creator_creation(&txn, id).await?;
    }
    let mut active: users::ActiveModel = lock_user(&txn, id).await?.into();
    if status != UserStatus::Active {
        // Match token issuance's user-before-organization lock order.
        super::tenant::ensure_other_active_owner(&txn, id).await?;
        super::admin::protect_last_super_admin(&txn, id).await?;
        super::enrollment::invalidate_sponsor(&txn, id).await?;
    }
    active.status = Set(status.clone());
    active.updated_at = Set(time::OffsetDateTime::now_utc());
    active.update(&txn).await?;
    if status != UserStatus::Active {
        PasswordIdentityService::invalidate_reset_tokens(&txn, id).await?;
        super::application_request::close(&txn, Some(id), None).await?;
        super::session::SessionService::revoke_all_login_state_for_user_in_db(
            &txn,
            id,
            "user_status_changed",
        )
        .await?;
    }
    txn.commit().await?;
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
    let identity = identities::Entity::find()
        .filter(identities::Column::UserId.eq(user.id))
        .filter(identities::Column::Kind.eq(IdentityKind::Password))
        .filter(identities::Column::UnboundAt.is_null())
        .one(&txn)
        .await?
        .ok_or(ManagementError::Invalid("no_password_identity"))?;
    PasswordIdentityService::update_hashed(&txn, identity, hash, time::OffsetDateTime::now_utc())
        .await?;
    super::session::SessionService::revoke_all_login_state_for_user_in_db(
        &txn,
        id,
        "admin_password_reset",
    )
    .await?;
    super::security::notify(&txn, &user, "admin_password_reset").await?;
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
            super::enrollment::allow_social(txn, provider_id).await?;
            identities::ActiveModel {
                id: Set(uuid::Uuid::now_v7()),
                user_id: Set(user.id),
                provider_id: Set(provider_id),
                kind: Set(IdentityKind::Oauth),
                subject: Set(subject.to_owned()),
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
