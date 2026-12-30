use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QuerySelect,
    Set,
};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::db::entity::identities;
use crate::db::enums::IdentityKind;

pub struct PasswordIdentityService;

impl PasswordIdentityService {
    pub async fn find<C: ConnectionTrait>(
        db: &C,
        user_id: Uuid,
    ) -> Result<Option<identities::Model>, DbErr> {
        identities::Entity::find()
            .filter(identities::Column::UserId.eq(user_id))
            .filter(identities::Column::Kind.eq(IdentityKind::Password))
            .filter(identities::Column::UnboundAt.is_null())
            .one(db)
            .await
    }

    pub async fn hash_password(
        password: &str,
    ) -> Result<pero_utils::crypto::password::PasswordHashResult, pero_error::AppError> {
        let password = password.to_owned();
        pero_utils::crypto::run_crypto(move || {
            Ok(pero_utils::crypto::password::hash_password(&password))
        })
        .await
    }

    pub async fn verify_password_hash(
        password: &str,
        hash: Option<&str>,
    ) -> Result<bool, pero_error::AppError> {
        // Use the same PBKDF2 cost when an identifier has no password identity.
        const DUMMY_HASH: &str = "pbkdf2-sha256$600000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let hash = hash.filter(|value| !value.is_empty());
        let present = hash.is_some();
        let hash = hash.unwrap_or(DUMMY_HASH).to_owned();
        let password = password.to_owned();
        pero_utils::crypto::run_crypto(move || {
            pero_utils::crypto::password::verify_password(&password, &hash)
                .map(|valid| present && valid)
                .map_err(|_| {
                    pero_error::AppError::internal(
                        "password_verify_failed",
                        "Password verification failed",
                    )
                })
        })
        .await
    }

    /// Serialize credential changes without blocking foreign-key references to the user.
    pub async fn lock_user<C: ConnectionTrait>(
        db: &C,
        user_id: Uuid,
    ) -> Result<crate::db::entity::users::Model, DbErr> {
        use crate::db::entity::users;
        users::Entity::find_by_id(user_id)
            .filter(users::Column::DeletedAt.is_null())
            .lock(sea_orm::sea_query::LockType::NoKeyUpdate)
            .one(db)
            .await?
            .ok_or_else(|| DbErr::RecordNotFound("user not found".into()))
    }

    /// Recheck the verified identity under the account lock. An unavailable
    /// store is a separate outcome from a changed password or an unbound identity.
    pub(in crate::service) async fn is_current<C: ConnectionTrait>(
        db: &C,
        verified: &identities::Model,
    ) -> Result<bool, DbErr> {
        let current = identities::Entity::find_by_id(verified.id)
            .filter(identities::Column::UserId.eq(verified.user_id))
            .filter(identities::Column::Kind.eq(IdentityKind::Password))
            .filter(identities::Column::UnboundAt.is_null())
            .select_only()
            .columns([
                identities::Column::PasswordHash,
                identities::Column::PasswordUpdatedAt,
            ])
            .into_tuple::<(String, Option<OffsetDateTime>)>()
            .one(db)
            .await?;
        Ok(current.is_some_and(|(hash, updated_at)| {
            Some(hash.as_str()) == verified.password_hash.as_deref()
                && updated_at == verified.password_updated_at
        }))
    }

    pub async fn create<C>(
        db: &C,
        user_id: Uuid,
        provider_id: Uuid,
        subject: String,
        password: &str,
        now: OffsetDateTime,
    ) -> Result<identities::Model, DbErr>
    where
        C: ConnectionTrait,
    {
        let hash_result = Self::hash_password(password)
            .await
            .map_err(|error| DbErr::Custom(error.to_string()))?;
        Self::create_hashed(db, user_id, provider_id, subject, hash_result, now).await
    }

    pub async fn create_hashed<C: ConnectionTrait>(
        db: &C,
        user_id: Uuid,
        provider_id: Uuid,
        subject: String,
        hash_result: pero_utils::crypto::password::PasswordHashResult,
        now: OffsetDateTime,
    ) -> Result<identities::Model, DbErr> {
        let identity = identities::ActiveModel {
            id: Set(Uuid::now_v7()),
            user_id: Set(user_id),
            provider_id: Set(provider_id),
            kind: Set(IdentityKind::Password),
            subject: Set(Some(subject)),
            password_hash: Set(Some(hash_result.hash)),
            password_algorithm: Set(Some(hash_result.algorithm)),
            password_updated_at: Set(Some(now)),
            profile: Set(serde_json::json!({})),
            last_login_at: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
            unbound_at: Set(None),
        };
        super::contact::invalidate_contact_credentials(db, user_id, None).await?;
        identity.insert(db).await
    }

    pub async fn update_hashed<C: ConnectionTrait>(
        db: &C,
        identity: identities::Model,
        hash_result: pero_utils::crypto::password::PasswordHashResult,
        now: OffsetDateTime,
    ) -> Result<identities::Model, DbErr> {
        super::contact::invalidate_contact_credentials(db, identity.user_id, None).await?;
        let mut active: identities::ActiveModel = identity.into();
        active.password_hash = Set(Some(hash_result.hash));
        active.password_algorithm = Set(Some(hash_result.algorithm));
        active.password_updated_at = Set(Some(now));
        active.updated_at = Set(now);
        active.update(db).await
    }
}
