use std::borrow::Cow;

use pero_cache_redis::RedisCacheStore;
use pero_cache_redis::rate_limit::{RateLimitError, enforce_rate_limit};
use pero_cache_redis::rate_limit_key::{rl_verify_attempt, rl_verify_send};
use phonenumbers_rs::format::{PhoneNumberFormat, format_number};
use phonenumbers_rs::region_meta::PhoneNumberType;
use phonenumbers_rs::validation::number_type;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait,
    QueryFilter, QuerySelect, Set, Statement, TransactionTrait, sea_query::OnConflict,
};
use uuid::Uuid;

use crate::db::entity::{contact_change_requests as ccr, sso_sessions, users};
use crate::db::enums::{ContactChangeStatus, ContactChangeType};

pub enum ContactError {
    Unauthorized,
    ReauthenticationRequired,
    Invalid(&'static str),
    SamePendingValue,
    ContactTaken,
    RateLimited,
    ServiceUnavailable,
    InvalidNonce,
    InvalidCode,
    CodeExpired,
    SendFailed,
    Internal(String),
}

#[derive(Clone, Copy, Debug, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ContactChannel {
    Email,
    Phone,
}

impl From<&ContactChangeType> for ContactChannel {
    fn from(change_type: &ContactChangeType) -> Self {
        match change_type {
            ContactChangeType::Email => Self::Email,
            ContactChangeType::Phone => Self::Phone,
        }
    }
}

impl ContactChannel {
    pub fn mask(self, value: &str) -> String {
        match self {
            Self::Email => mask_email(value),
            Self::Phone => mask_phone(value),
        }
    }

    pub fn change_type(self) -> ContactChangeType {
        match self {
            Self::Email => ContactChangeType::Email,
            Self::Phone => ContactChangeType::Phone,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Phone => "phone",
        }
    }

    pub fn format_error(self) -> &'static str {
        match self {
            Self::Email => "email_invalid",
            Self::Phone => "phone_invalid",
        }
    }

    pub fn current_value(self, user: &users::Model) -> Option<&str> {
        match self {
            Self::Email => user.email.as_deref().filter(|value| !value.is_empty()),
            Self::Phone => user.phone.as_deref().filter(|value| !value.is_empty()),
        }
    }

    pub fn is_verified(self, user: &users::Model) -> bool {
        match self {
            Self::Email => user.email_verified_at.is_some(),
            Self::Phone => user.phone_verified_at.is_some(),
        }
    }

    pub fn verified_value(self, user: &users::Model) -> Option<&str> {
        self.current_value(user).filter(|_| self.is_verified(user))
    }

    fn account_column(self) -> users::Column {
        match self {
            Self::Email => users::Column::Email,
            Self::Phone => users::Column::Phone,
        }
    }

    pub(crate) async fn find_account<C: ConnectionTrait>(
        self,
        db: &C,
        value: &str,
    ) -> Result<Option<users::Model>, sea_orm::DbErr> {
        users::Entity::find()
            .filter(self.account_column().eq(value))
            .filter(users::Column::DeletedAt.is_null())
            .one(db)
            .await
    }

    pub(super) fn matches(self, left: &str, right: &str) -> bool {
        match self {
            Self::Email => left.eq_ignore_ascii_case(right),
            Self::Phone => left == right,
        }
    }

    pub fn normalize(self, value: &str) -> Option<Cow<'_, str>> {
        match self {
            Self::Email => {
                let value = value.trim();
                if !validator::ValidateEmail::validate_email(&value) {
                    return None;
                }
                let (local, domain) = value.rsplit_once('@')?;
                let url::Host::Domain(domain) = url::Host::parse(domain).ok()? else {
                    return None;
                };
                let mut address = format!("{local}@{domain}");
                address.make_ascii_lowercase();
                if address.len() > 254 || address.parse::<lettre::message::Mailbox>().is_err() {
                    return None;
                }
                Some(Cow::Owned(address))
            }
            Self::Phone => {
                let digits = value.strip_prefix('+')?;
                if !(7..=15).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                let number = phonenumbers_rs::parse(value, None, false).ok()?;
                (matches!(
                    number_type(&number),
                    PhoneNumberType::Mobile | PhoneNumberType::FixedLineOrMobile
                ) && format_number(&number, PhoneNumberFormat::E164) == value)
                    .then_some(Cow::Borrowed(value))
            }
        }
    }

    pub(super) fn apply_user_contact_update(
        self,
        user: &users::Model,
        active: &mut users::ActiveModel,
        new_value: Option<String>,
    ) -> bool {
        let changed = match (self.current_value(user), new_value.as_deref()) {
            (Some(old), Some(new)) => !self.matches(old, new),
            (None, None) => false,
            _ => true,
        };
        match self {
            Self::Email => {
                if changed {
                    active.email_verified_at = Set(None);
                }
                active.email = Set(new_value);
            }
            Self::Phone => {
                if changed {
                    active.phone_verified_at = Set(None);
                }
                active.phone = Set(new_value);
            }
        }
        changed
    }
}

pub struct ContactVerificationService<'a> {
    db: &'a DatabaseConnection,
    cache: &'a RedisCacheStore,
    sso: &'a crate::config::SsoConfig,
}

impl<'a> ContactVerificationService<'a> {
    pub fn new(state: &'a crate::state::app::AppState) -> Self {
        Self {
            db: &state.db,
            cache: &state.cache,
            sso: &state.config.sso,
        }
    }

    async fn lock_session(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        session: &crate::state::session::SsoSession,
    ) -> Result<(users::Model, sso_sessions::Model), ContactError> {
        super::account_security::lock_account(txn, session, self.sso)
            .await
            .map_err(|error| match error {
                super::ManagementError::Invalid(_) => ContactError::Unauthorized,
                _ => ContactError::ServiceUnavailable,
            })
    }

    fn require_recent(&self, session: &sso_sessions::Model) -> Result<(), ContactError> {
        if !super::security::RecentAuthPolicy::from(self.sso)
            .allows_sensitive(session, time::OffsetDateTime::now_utc())
        {
            return Err(ContactError::ReauthenticationRequired);
        }
        Ok(())
    }

    fn code_hash(&self, nonce: &str, code: &str) -> String {
        pero_utils::crypto::hmac_sha256(
            format!("contact-verification:{nonce}:{code}").as_bytes(),
            self.sso.cookie_signing_secret.expose_secret().as_bytes(),
        )
    }

    pub async fn check_rate_limit(
        &self,
        user_id: Uuid,
        change_type: &str,
    ) -> Result<(), ContactError> {
        let key = rl_verify_send
            .key(&user_id.to_string(), change_type)
            .map_err(|e| ContactError::Internal(e.to_string()))?;
        map_rate_limit_result(enforce_rate_limit(self.cache, &key, 5).await)
    }

    async fn check_verify_attempt_limit(
        &self,
        user_id: Uuid,
        nonce: &str,
    ) -> Result<(), ContactError> {
        let key = rl_verify_attempt
            .key(&user_id.to_string(), nonce)
            .map_err(|e| ContactError::Internal(e.to_string()))?;
        map_rate_limit_result(enforce_rate_limit(self.cache, &key, 10).await)
    }

    pub async fn create_contact_request(
        &self,
        session: &crate::state::session::SsoSession,
        channel: ContactChannel,
        new_value: Option<String>,
        notification_base_url: Option<&str>,
    ) -> Result<(String, String), ContactError> {
        let txn = self.db.begin().await.map_err(|e| {
            tracing::error!("Transaction begin: {e}");
            ContactError::Internal("internal_error".into())
        })?;

        let (user, current) = self.lock_session(&txn, session).await?;
        let existing = channel.current_value(&user);
        let value = match new_value {
            Some(value) => {
                if existing.is_some_and(|existing| channel.matches(existing, &value)) {
                    return Err(ContactError::Invalid(match channel {
                        ContactChannel::Email => "same_email",
                        ContactChannel::Phone => "same_phone",
                    }));
                }
                self.require_recent(&current)?;
                value
            }
            None => {
                let value = existing.ok_or(ContactError::Invalid(match channel {
                    ContactChannel::Email => "no_email",
                    ContactChannel::Phone => "no_phone",
                }))?;
                if channel.is_verified(&user) {
                    return Err(ContactError::Invalid("already_verified"));
                }
                value.to_owned()
            }
        };
        let verification = self
            .create_request_in_transaction(
                &txn,
                session.user_id,
                channel,
                value,
                notification_base_url,
            )
            .await?;
        txn.commit().await.map_err(|e| {
            tracing::error!("Transaction commit: {e}");
            ContactError::Internal("internal_error".into())
        })?;
        Ok(verification)
    }

    // The caller holds the user's lock or is creating the user in this transaction.
    pub(crate) async fn create_request_in_transaction(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        user_id: Uuid,
        channel: ContactChannel,
        value: String,
        notification_base_url: Option<&str>,
    ) -> Result<(String, String), ContactError> {
        expire_reservations(txn, channel, &value, user_id)
            .await
            .map_err(|_| ContactError::ServiceUnavailable)?;

        if ccr::Entity::find()
            .filter(ccr::Column::UserId.eq(user_id))
            .filter(ccr::Column::ChangeType.eq(channel.change_type()))
            .filter(ccr::Column::Status.eq(ContactChangeStatus::Pending))
            .filter(ccr::Column::ExpiresAt.gt(time::OffsetDateTime::now_utc()))
            .filter(ccr::Column::NewValue.eq(&value))
            .one(txn)
            .await
            .map_err(|_| ContactError::ServiceUnavailable)?
            .is_some()
        {
            return Err(ContactError::SamePendingValue);
        }

        if is_contact_taken(txn, channel, &value, user_id)
            .await
            .map_err(|_| ContactError::ServiceUnavailable)?
        {
            return Err(ContactError::ContactTaken);
        }

        let verification = crate::service::verification::generate_code();

        ccr::Entity::delete_many()
            .filter(ccr::Column::UserId.eq(user_id))
            .filter(ccr::Column::ChangeType.eq(channel.change_type()))
            .filter(ccr::Column::Status.eq(ContactChangeStatus::Pending))
            .exec(txn)
            .await
            .map_err(|e| {
                tracing::error!("Cancel pending: {e}");
                ContactError::Internal("internal_error".into())
            })?;

        let now = time::OffsetDateTime::now_utc();
        let expires_at = now + time::Duration::minutes(15);
        ccr::Entity::insert(ccr::ActiveModel {
            id: Set(Uuid::now_v7()),
            user_id: Set(user_id),
            change_type: Set(channel.change_type()),
            new_value: Set(value.clone()),
            status: Set(ContactChangeStatus::Pending),
            verification_code_hash: Set(self.code_hash(&verification.nonce, &verification.code)),
            nonce: Set(verification.nonce.clone()),
            requested_at: Set(now),
            expires_at: Set(expires_at),
            verified_at: Set(None),
            cancelled_at: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
        })
        .on_conflict(
            OnConflict::columns([
                ccr::Column::UserId,
                ccr::Column::ChangeType,
                ccr::Column::NewValue,
            ])
            .update_columns([
                ccr::Column::NewValue,
                ccr::Column::Status,
                ccr::Column::VerificationCodeHash,
                ccr::Column::Nonce,
                ccr::Column::RequestedAt,
                ccr::Column::ExpiresAt,
                ccr::Column::VerifiedAt,
                ccr::Column::CancelledAt,
                ccr::Column::UpdatedAt,
            ])
            .to_owned(),
        )
        .exec_without_returning(txn)
        .await
        .map_err(|e| {
            tracing::error!("Contact change upsert: {e}");
            if crate::db::error::is_unique_violation(&e) {
                ContactError::ContactTaken
            } else {
                ContactError::Internal("internal_error".into())
            }
        })?;

        cancel_verification_messages(txn, user_id, Some(channel.key()))
            .await
            .map_err(|_| ContactError::ServiceUnavailable)?;

        if let Some(base_url) = notification_base_url {
            crate::service::notify::enqueue_verification(
                txn,
                user_id,
                base_url,
                channel.key(),
                &value,
                &verification,
                expires_at,
            )
            .await
            .map_err(|_| ContactError::SendFailed)?;
        }

        Ok((verification.code, verification.nonce))
    }

    pub async fn verify_contact(
        &self,
        session: &crate::state::session::SsoSession,
        nonce: &str,
        code: &str,
    ) -> Result<ContactChangeType, ContactError> {
        let user_id = session.user_id;
        let txn = match self.db.begin().await {
            Ok(t) => t,
            Err(e) => {
                tracing::error!("Transaction begin: {e}");
                return Err(ContactError::Internal("internal_error".into()));
            }
        };

        let (user, current) = self.lock_session(&txn, session).await?;

        let req = match ccr::Entity::find()
            .filter(ccr::Column::Nonce.eq(nonce))
            .filter(ccr::Column::UserId.eq(user_id))
            .filter(ccr::Column::Status.eq(ContactChangeStatus::Pending))
            .lock_exclusive()
            .one(&txn)
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) => return Err(ContactError::InvalidNonce),
            Err(e) => {
                tracing::error!("Find change request for verification: {e}");
                return Err(ContactError::Internal("internal_error".into()));
            }
        };

        let now = time::OffsetDateTime::now_utc();
        if req.expires_at <= now {
            return Err(ContactError::CodeExpired);
        }

        let channel = ContactChannel::from(&req.change_type);
        let contact_changed = !channel
            .current_value(&user)
            .is_some_and(|value| channel.matches(value, &req.new_value));
        if contact_changed {
            self.require_recent(&current)?;
        }

        self.check_verify_attempt_limit(user_id, nonce).await?;
        let code_hash = self.code_hash(nonce, code.trim());
        if !pero_utils::crypto::constant_time_eq(
            req.verification_code_hash.as_bytes(),
            code_hash.as_bytes(),
        ) {
            return Err(ContactError::InvalidCode);
        }

        let req_id = req.id;
        let change_type = req.change_type;
        let new_value = req.new_value;

        let contact_taken = match users::Entity::find()
            .filter(channel.account_column().eq(&new_value))
            .filter(users::Column::Id.ne(user_id))
            .filter(users::Column::DeletedAt.is_null())
            .one(&txn)
            .await
        {
            Ok(row) => row.is_some(),
            Err(e) => {
                tracing::error!("Check verified contact conflict: {e}");
                return Err(ContactError::Internal("internal_error".into()));
            }
        };
        if contact_taken {
            return Err(ContactError::ContactTaken);
        }

        let mut user_active: users::ActiveModel = user.clone().into();
        user_active.updated_at = Set(now);
        match change_type {
            ContactChangeType::Email => {
                user_active.email = Set(Some(new_value));
                user_active.email_verified_at = Set(Some(now));
            }
            ContactChangeType::Phone => {
                user_active.phone = Set(Some(new_value));
                user_active.phone_verified_at = Set(Some(now));
            }
        }

        let mut recipient = user_active.update(&txn).await.map_err(|e| {
            tracing::error!("Update user contact: {e}");
            if crate::db::error::is_unique_violation(&e) {
                ContactError::ContactTaken
            } else {
                ContactError::Internal("internal_error".into())
            }
        })?;

        if contact_changed && channel.current_value(&user).is_some() {
            invalidate_contact_credentials(&txn, user_id, Some(req_id))
                .await
                .map_err(|_| ContactError::ServiceUnavailable)?;
        } else {
            cancel_verification_messages(&txn, user_id, Some(channel.key()))
                .await
                .map_err(|_| ContactError::ServiceUnavailable)?;
            if contact_changed {
                // A first-time binding should preserve the other channel's verification.
                super::recovery::invalidate(&txn, user_id)
                    .await
                    .map_err(|_| ContactError::ServiceUnavailable)?;
            }
        }
        if contact_changed {
            super::security::notify(&txn, &user, "contact_changed")
                .await
                .map_err(|_| ContactError::ServiceUnavailable)?;
            match change_type {
                ContactChangeType::Email => recipient.phone_verified_at = None,
                ContactChangeType::Phone => recipient.email_verified_at = None,
            }
            super::security::notify_contacts(&txn, &recipient, "contact_changed")
                .await
                .map_err(|_| ContactError::ServiceUnavailable)?;
        }
        let verified_req = ccr::ActiveModel {
            id: Set(req_id),
            status: Set(ContactChangeStatus::Verified),
            verified_at: Set(Some(now)),
            updated_at: Set(now),
            ..Default::default()
        };
        if let Err(e) = verified_req.update(&txn).await {
            tracing::error!("Update change request: {e}");
            return Err(ContactError::Internal("internal_error".into()));
        }

        if let Err(e) = txn.commit().await {
            tracing::error!("Transaction commit: {e}");
            return Err(ContactError::Internal("internal_error".into()));
        }

        Ok(change_type)
    }

    pub async fn cancel_contact(
        &self,
        session: &crate::state::session::SsoSession,
        nonce: &str,
    ) -> Result<(), ContactError> {
        let txn = self
            .db
            .begin()
            .await
            .map_err(|_| ContactError::ServiceUnavailable)?;
        self.lock_session(&txn, session).await?;
        // Check ownership, nonce and state in the write itself. A concurrent
        // verification or replacement must not be deleted after a stale read.
        let deleted = txn.query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "DELETE FROM contact_change_requests WHERE user_id=$1 AND nonce=$2 AND status='pending'
             RETURNING change_type::text AS channel",
            [session.user_id.into(), nonce.into()],
        ))
            .await
            .map_err(|error| {
                tracing::error!(%error, "Cancel contact request failed");
                ContactError::ServiceUnavailable
            })?
            .ok_or(ContactError::InvalidNonce)?;
        let channel: String = deleted
            .try_get("", "channel")
            .map_err(|_| ContactError::ServiceUnavailable)?;
        cancel_verification_messages(&txn, session.user_id, Some(&channel))
            .await
            .map_err(|_| ContactError::ServiceUnavailable)?;
        txn.commit()
            .await
            .map_err(|_| ContactError::ServiceUnavailable)?;
        Ok(())
    }

    pub async fn load_pending_request(
        &self,
        user_id: Uuid,
        nonce: &str,
    ) -> Result<Option<ccr::Model>, ContactError> {
        match ccr::Entity::find()
            .filter(ccr::Column::Nonce.eq(nonce))
            .filter(ccr::Column::UserId.eq(user_id))
            .filter(ccr::Column::Status.eq(ContactChangeStatus::Pending))
            .filter(ccr::Column::ExpiresAt.gt(time::OffsetDateTime::now_utc()))
            .one(self.db)
            .await
        {
            Ok(r) => Ok(r),
            Err(e) => {
                tracing::error!("Find pending request: {e}");
                Err(ContactError::Internal("internal_error".into()))
            }
        }
    }
}

fn map_rate_limit_result(result: Result<(), RateLimitError>) -> Result<(), ContactError> {
    match result {
        Ok(()) => Ok(()),
        Err(RateLimitError::Denied { .. }) => Err(ContactError::RateLimited),
        Err(RateLimitError::Redis(e)) => {
            tracing::error!(error = %e, "rate_limit_check redis error");
            Err(ContactError::ServiceUnavailable)
        }
    }
}

/// Invalidate pending verification and recovery credentials in the account-change transaction.
pub async fn invalidate_contact_credentials<C: sea_orm::ConnectionTrait>(
    db: &C,
    user_id: Uuid,
    completing: Option<Uuid>,
) -> Result<(), sea_orm::DbErr> {
    crate::service::recovery::invalidate(db, user_id).await?;
    let mut pending = ccr::Entity::delete_many()
        .filter(ccr::Column::UserId.eq(user_id))
        .filter(ccr::Column::Status.eq(ContactChangeStatus::Pending));
    if let Some(id) = completing {
        pending = pending.filter(ccr::Column::Id.ne(id));
    }
    pending.exec(db).await?;
    cancel_verification_messages(db, user_id, None).await
}

async fn cancel_verification_messages<C: ConnectionTrait>(
    db: &C,
    user_id: Uuid,
    channel: Option<&str>,
) -> Result<(), sea_orm::DbErr> {
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "DELETE FROM notification_outbox o USING notification_deliveries d
         WHERE o.id=d.id AND o.user_id=$1 AND o.kind='verify_contact'
           AND ($2::text IS NULL OR d.channel=$2)",
        [user_id.into(), channel.into()],
    ))
    .await?;
    Ok(())
}

pub(crate) async fn is_contact_taken<C: sea_orm::ConnectionTrait>(
    db: &C,
    channel: ContactChannel,
    value: &str,
    self_id: Uuid,
) -> Result<bool, sea_orm::DbErr> {
    if users::Entity::find()
        .filter(channel.account_column().eq(value))
        .filter(users::Column::Id.ne(self_id))
        .filter(users::Column::DeletedAt.is_null())
        .one(db)
        .await?
        .is_some()
    {
        return Ok(true);
    }

    Ok(ccr::Entity::find()
        .filter(ccr::Column::ChangeType.eq(channel.change_type()))
        .filter(ccr::Column::NewValue.eq(value))
        .filter(ccr::Column::UserId.ne(self_id))
        .filter(ccr::Column::Status.eq(ContactChangeStatus::Pending))
        .filter(ccr::Column::ExpiresAt.gt(time::OffsetDateTime::now_utc()))
        .one(db)
        .await?
        .is_some())
}

/// Release only the expired reservations relevant to this user's next claim.
pub(crate) async fn expire_reservations<C: sea_orm::ConnectionTrait>(
    db: &C,
    channel: ContactChannel,
    value: &str,
    user_id: Uuid,
) -> Result<(), sea_orm::DbErr> {
    let now = time::OffsetDateTime::now_utc();
    ccr::Entity::update_many()
        .col_expr(
            ccr::Column::Status,
            sea_orm::sea_query::Expr::value(ContactChangeStatus::Expired),
        )
        .col_expr(ccr::Column::UpdatedAt, sea_orm::sea_query::Expr::value(now))
        .filter(ccr::Column::ChangeType.eq(channel.change_type()))
        .filter(ccr::Column::Status.eq(ContactChangeStatus::Pending))
        .filter(ccr::Column::ExpiresAt.lte(now))
        .filter(
            sea_orm::Condition::any()
                .add(ccr::Column::UserId.eq(user_id))
                .add(ccr::Column::NewValue.eq(value)),
        )
        .exec(db)
        .await?;
    Ok(())
}

fn mask_email(email: &str) -> String {
    let Some(at_pos) = email.find('@') else {
        return "***".to_owned();
    };
    let local = &email[..at_pos];
    let domain = &email[at_pos..];
    let first = local.chars().next().unwrap_or('*');
    format!("{first}******{domain}")
}

fn mask_phone(phone: &str) -> String {
    let chars: Vec<char> = phone.chars().collect();
    if chars.len() >= 7 {
        let n = chars.len();
        format!(
            "{}{}{}****{}{}{}{}",
            chars[0],
            chars[1],
            chars[2],
            chars[n - 4],
            chars[n - 3],
            chars[n - 2],
            chars[n - 1]
        )
    } else {
        "***".to_owned()
    }
}
