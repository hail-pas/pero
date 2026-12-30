use crate::{
    db::{
        entity::{password_reset_tokens as prt, users},
        enums::UserStatus,
    },
    service::{
        accounts::password::PasswordIdentityService,
        authentication::{security, session},
    },
    state::app::AppState,
};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QuerySelect, TransactionTrait};
use uuid::Uuid;

pub enum PasswordResetError {
    MissingToken,
    InvalidToken,
    TokenAlreadyUsed,
    RateLimited,
    PasswordMismatch,
    InvalidPassword(String),
    Internal,
}

impl PasswordResetError {
    pub fn message_key(&self) -> &str {
        match self {
            Self::MissingToken => "missing_token",
            Self::InvalidToken => "invalid_token",
            Self::TokenAlreadyUsed => "token_already_used",
            Self::RateLimited => "rate_limited",
            Self::PasswordMismatch => "password_mismatch",
            Self::InvalidPassword(msg) => msg.as_str(),
            Self::Internal => "internal_error",
        }
    }
}

pub struct AccountService<'a> {
    state: &'a AppState,
}

impl<'a> AccountService<'a> {
    pub fn new(state: &'a AppState) -> Self {
        Self { state }
    }

    pub async fn change_password(
        &self,
        session: &crate::state::session::SsoSession,
        old_password: Option<&str>,
        new_password: &str,
        confirm_password: &str,
    ) -> Result<(), crate::service::ManagementError> {
        use crate::service::ManagementError;
        use pero_cache_redis::{
            RateLimitError, enforce_rate_limit, rate_limit_key::rl_change_password,
        };

        let key = rl_change_password.key(&session.user_id.to_string())?;
        match enforce_rate_limit(&self.state.cache, &key, 5).await {
            Ok(()) => {}
            Err(RateLimitError::Denied { .. }) => {
                return Err(ManagementError::Invalid("rate_limited"));
            }
            Err(RateLimitError::Redis(error)) => {
                tracing::error!(%error, "Password change rate limit unavailable");
                return Err(ManagementError::Credential(error));
            }
        }
        if new_password != confirm_password {
            return Err(ManagementError::Invalid("password_mismatch"));
        }
        self.state
            .config
            .password
            .validate_password(new_password)
            .map_err(ManagementError::Validation)?;

        let verified = PasswordIdentityService::find(&self.state.db, session.user_id).await?;
        if let Some(identity) = &verified
            && !PasswordIdentityService::verify_password_hash(
                old_password.unwrap_or_default(),
                identity.password_hash.as_deref(),
            )
            .await?
        {
            return Err(ManagementError::Invalid("invalid_credentials"));
        }
        let password_hash = PasswordIdentityService::hash_password(new_password).await?;
        let txn = self.state.db.begin().await?;
        let user = super::account_security::lock_recent_account_session(
            &txn,
            session,
            &self.state.config.sso,
        )
        .await?;
        let now = time::OffsetDateTime::now_utc();
        if let Some(identity) = verified {
            if !PasswordIdentityService::is_current(&txn, &identity).await? {
                return Err(ManagementError::Invalid("invalid_credentials"));
            }
            PasswordIdentityService::update_hashed(&txn, identity, password_hash, now).await?;
        } else {
            // A concurrent first-password change must not be overwritten without its password.
            if PasswordIdentityService::find(&txn, session.user_id)
                .await?
                .is_some()
            {
                return Err(ManagementError::Invalid("invalid_credentials"));
            }
            let provider = crate::db::helper::identity_provider::find_local_provider(&txn).await?;
            PasswordIdentityService::create_hashed(
                &txn,
                session.user_id,
                provider.id,
                session.user_id.to_string(),
                password_hash,
                now,
            )
            .await?;
        }
        session::SessionService::revoke_all_login_state_for_user_in_db(
            &txn,
            session.user_id,
            "password_change",
        )
        .await?;
        security::notify(&txn, &user, "password_changed").await?;
        txn.commit().await?;
        Ok(())
    }

    pub async fn inspect_password_reset_token(
        &self,
        token: &str,
    ) -> Result<Option<time::OffsetDateTime>, PasswordResetError> {
        Ok(self
            .usable_reset_token(token)
            .await?
            .map(|(_, _, expires)| expires))
    }

    async fn usable_reset_token(
        &self,
        token: &str,
    ) -> Result<Option<(Uuid, String, time::OffsetDateTime)>, PasswordResetError> {
        if token.is_empty() {
            return Err(PasswordResetError::MissingToken);
        }

        let claims = pero_utils::oauth::jwt::verify_password_reset_token(
            token,
            self.state.config.password_reset.signing_key.expose_secret(),
        )
        .map_err(|_| PasswordResetError::InvalidToken)?;

        if claims.purpose != "password_reset" {
            return Err(PasswordResetError::InvalidToken);
        }

        let user = Uuid::parse_str(&claims.sub).map_err(|_| PasswordResetError::InvalidToken)?;
        let hash = pero_utils::crypto::sha256_hex(token);
        let usable = prt::Entity::find()
            .inner_join(users::Entity)
            .filter(prt::Column::UserId.eq(user))
            .filter(prt::Column::TokenHash.eq(&hash))
            .filter(prt::Column::ConsumedAt.is_null())
            .filter(prt::Column::ExpiresAt.gt(time::OffsetDateTime::now_utc()))
            .filter(users::Column::DeletedAt.is_null())
            .filter(users::Column::Status.eq(UserStatus::Active))
            .select_only()
            .column(prt::Column::ExpiresAt)
            .into_tuple::<time::OffsetDateTime>()
            .one(&self.state.db)
            .await
            .map_err(|e| {
                tracing::error!(%e, "Reset token lookup failed");
                PasswordResetError::Internal
            })?;
        Ok(usable.map(|expires| (user, hash, expires)))
    }

    pub async fn reset_password(
        &self,
        token: &str,
        new_password: &str,
        confirm_password: &str,
    ) -> Result<(), PasswordResetError> {
        use pero_cache_redis::{
            RateLimitError, enforce_rate_limit, rate_limit_key::rl_reset_submit,
        };

        let (user_id, token_hash, _) = self
            .usable_reset_token(token)
            .await?
            .ok_or(PasswordResetError::TokenAlreadyUsed)?;
        let key = rl_reset_submit
            .key(&user_id.to_string())
            .map_err(|_| PasswordResetError::Internal)?;
        match enforce_rate_limit(&self.state.cache, &key, 5).await {
            Ok(()) => {}
            Err(RateLimitError::Denied { .. }) => return Err(PasswordResetError::RateLimited),
            Err(RateLimitError::Redis(error)) => {
                tracing::error!(%error, "Password reset rate limit unavailable");
                return Err(PasswordResetError::Internal);
            }
        }

        if new_password != confirm_password {
            return Err(PasswordResetError::PasswordMismatch);
        }

        if let Err(e) = self.state.config.password.validate_password(new_password) {
            return Err(PasswordResetError::InvalidPassword(e));
        }

        let hash_result = PasswordIdentityService::hash_password(new_password)
            .await
            .map_err(|e| {
                tracing::error!("Password hash error: {e}");
                PasswordResetError::Internal
            })?;

        let txn = self.state.db.begin().await.map_err(|e| {
            tracing::error!("Reset password transaction begin error: {e}");
            PasswordResetError::Internal
        })?;

        let user = PasswordIdentityService::lock_user(&txn, user_id)
            .await
            .map_err(|_| PasswordResetError::Internal)?;
        if user.status != UserStatus::Active {
            return Err(PasswordResetError::InvalidToken);
        }

        // Check expiry after the password hash and user lock, not at request start.
        let now = time::OffsetDateTime::now_utc();
        let _reset_token = match prt::Entity::find()
            .filter(prt::Column::TokenHash.eq(&token_hash))
            .filter(prt::Column::UserId.eq(user_id))
            .filter(prt::Column::ConsumedAt.is_null())
            .filter(prt::Column::ExpiresAt.gt(now))
            .lock_exclusive()
            .one(&txn)
            .await
        {
            Ok(Some(model)) => model,
            Ok(None) => return Err(PasswordResetError::TokenAlreadyUsed),
            Err(e) => {
                tracing::error!("Reset token lock error: {e}");
                return Err(PasswordResetError::Internal);
            }
        };

        let identity = PasswordIdentityService::find(&txn, user_id)
            .await
            .map_err(|_| PasswordResetError::Internal)?;
        let password_update = async {
            if let Some(identity) = identity {
                PasswordIdentityService::update_hashed(&txn, identity, hash_result, now).await?;
            } else {
                let provider =
                    crate::db::helper::identity_provider::find_local_provider(&txn).await?;
                PasswordIdentityService::create_hashed(
                    &txn,
                    user_id,
                    provider.id,
                    user_id.to_string(),
                    hash_result,
                    now,
                )
                .await?;
            }
            Ok::<_, sea_orm::DbErr>(())
        }
        .await;
        password_update.map_err(|error| {
            tracing::error!(%error, "Password recovery failed");
            PasswordResetError::Internal
        })?;

        if let Err(e) = session::SessionService::revoke_all_login_state_for_user_in_db(
            &txn,
            user_id,
            "password_reset",
        )
        .await
        {
            tracing::error!("Session revoke error during password reset: {e}");
            return Err(PasswordResetError::Internal);
        }

        crate::service::authentication::passkey::reset(&txn, user.id)
            .await
            .map_err(|_| PasswordResetError::Internal)?;
        security::notify(&txn, &user, "password_reset_completed")
            .await
            .map_err(|_| PasswordResetError::Internal)?;
        if let Err(e) = txn.commit().await {
            tracing::error!("Reset password transaction commit error: {e}");
            return Err(PasswordResetError::Internal);
        }

        Ok(())
    }
}
