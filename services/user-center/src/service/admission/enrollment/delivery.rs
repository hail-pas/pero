//! Registration links, token rotation and delivery quotas.
use super::{Enrollment, Error, check, contact, invalid, progress};
use crate::{
    service::{
        accounts::contact::ContactChannel, authentication::security::execute, messaging::notify,
    },
    state::app::AppState,
};
use sea_orm::{ConnectionTrait, TransactionTrait};
use time::OffsetDateTime;
use uuid::Uuid;

pub(super) fn registration_link(state: &AppState, token: &str) -> String {
    pero_utils::oauth::url::credential_link(
        &state.config.sso.base_url,
        "sso/register?entry=enrollment",
        token,
    )
}

pub(super) fn require_notification_channel(state: &AppState, channel: &str) -> Result<(), Error> {
    if !state.config.notification.available(channel) {
        return Err(Error::Invalid("notification_disabled"));
    }
    Ok(())
}

pub(super) async fn enqueue_delivery<C: ConnectionTrait>(
    db: &C,
    state: &AppState,
    id: Uuid,
    contact: (ContactChannel, &str),
    token: &str,
    expires: OffsetDateTime,
    organization: bool,
) -> Result<(), Error> {
    let (channel, address) = contact;
    notify::enqueue(
        db,
        notify::Owner::Enrollment(id),
        &notify::Notification {
            channel: channel.key(),
            kind: if organization {
                "tenant_invitation"
            } else {
                "enrollment"
            },
            to: address,
            code: None,
            link: &registration_link(state, token),
        },
        expires,
    )
    .await?;
    Ok(())
}

pub(super) async fn cancel_notifications<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
) -> Result<(), Error> {
    execute(
        db,
        "DELETE FROM notification_outbox WHERE enrollment_id=$1",
        vec![id.into()],
    )
    .await?;
    Ok(())
}

pub(super) async fn rotate_token<C: ConnectionTrait>(
    db: &C,
    row: &Enrollment,
    manual_delivery: bool,
) -> Result<String, Error> {
    let token = pero_utils::crypto::generate_token();
    let changed = db.execute_raw(crate::db::pg(
        "UPDATE enrollments
         SET token_hash=$2,last_sent_at=statement_timestamp(),manual_delivery=$3
         WHERE id=$1 AND status IN ('pending_verification','pending_approval','ready') AND expires_at>clock_timestamp()",
        [row.id.into(),pero_utils::crypto::sha256_hex(&token).into(),manual_delivery.into()])).await?;
    if changed.rows_affected() != 1 {
        return Err(invalid());
    }
    cancel_notifications(db, row.id).await?;
    Ok(token)
}

pub(super) async fn redeliver<C: ConnectionTrait>(
    db: &C,
    state: &AppState,
    row: &Enrollment,
    limit_recipient: bool,
) -> Result<(), Error> {
    check_redelivery(db, row).await?;
    let (channel, address) = contact(row).ok_or_else(invalid)?;
    require_notification_channel(state, channel.key())?;
    if limit_recipient {
        limit_contact(state, address, row.invitation).await?;
    }
    let token = rotate_token(db, row, false).await?;
    enqueue_delivery(
        db,
        state,
        row.id,
        (channel, address),
        &token,
        row.expires_at,
        row.organization_role.is_some(),
    )
    .await
}

pub(super) async fn check_redelivery<C: ConnectionTrait>(
    db: &C,
    row: &Enrollment,
) -> Result<(), Error> {
    if row.last_sent_at > OffsetDateTime::now_utc() - time::Duration::seconds(60) {
        return Err(Error::Invalid("rate_limited"));
    }
    check(db, row).await?;
    Ok(())
}

pub(crate) async fn resend(state: &AppState, id: Uuid, verified: bool) -> Result<(), Error> {
    let txn = state.db.begin().await?;
    crate::service::administration::admin::lock_policy(&txn).await?;
    let row = progress(&txn, id).await?;
    if !row.allows_browser_resend(verified) {
        return Err(invalid());
    }
    redeliver(&txn, state, &row, true).await?;
    txn.commit().await?;
    Ok(())
}

pub(super) async fn limit_contact(
    state: &AppState,
    address: &str,
    invitation: bool,
) -> Result<(), Error> {
    use pero_cache_redis::rate_limit_key::{rl_enrollment_email, rl_enrollment_invite_recipient};

    let hash = pero_utils::crypto::hmac_sha256(
        address.as_bytes(),
        state
            .config
            .sso
            .cookie_signing_secret
            .expose_secret()
            .as_bytes(),
    );
    let key = if invitation {
        rl_enrollment_invite_recipient.key(&hash)?
    } else {
        rl_enrollment_email.key(&hash)?
    };
    match pero_cache_redis::enforce_rate_limit(&state.cache, &key, 3).await {
        Ok(()) => Ok(()),
        Err(pero_cache_redis::RateLimitError::Denied { .. }) => Err(Error::Invalid("rate_limited")),
        Err(pero_cache_redis::RateLimitError::Redis(e)) => Err(Error::Credential(e)),
    }
}
