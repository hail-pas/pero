//! Durable notification delivery through SMTP, SMS, or an optional HTTP gateway.
use pero_http_client_core::HttpClientExt;
use sea_orm::{ConnectionTrait, DbBackend, DbErr, FromQueryResult, Statement, TransactionTrait};
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::state::app::AppState;

mod text;
pub(crate) use text::Locale;

tokio::task_local! {
    pub(crate) static NOTIFICATION_LOCALE: Option<Locale>;
}

#[derive(Serialize)]
pub struct Notification<'a> {
    pub channel: &'a str,
    pub kind: &'a str,
    pub to: &'a str,
    pub code: Option<&'a str>,
    pub link: &'a str,
}

#[derive(Serialize)]
struct QueuedNotification<'a> {
    #[serde(flatten)]
    message: &'a Notification<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    locale: Option<Locale>,
}

pub enum Owner {
    User(Uuid),
    Enrollment(Uuid),
    AppAccess { user: Uuid, reminder_id: Uuid },
}

pub async fn enqueue<C: ConnectionTrait>(
    db: &C,
    owner: Owner,
    message: &Notification<'_>,
    expires_at: OffsetDateTime,
) -> Result<Uuid, DbErr> {
    let (user_id, enrollment_id, id) = match owner {
        Owner::User(user) => (Some(user), None, Uuid::now_v7()),
        Owner::Enrollment(id) => (None, Some(id), Uuid::now_v7()),
        Owner::AppAccess { user, reminder_id } => (Some(user), None, reminder_id),
    };
    // An organization invitation is addressed to someone other than the initiator.
    let locale = if message.kind == "tenant_invitation" {
        None
    } else {
        NOTIFICATION_LOCALE
            .try_with(|locale| *locale)
            .unwrap_or_default()
    };
    let payload = serde_json::to_string(&QueuedNotification { message, locale })
        .map_err(|_| DbErr::Custom("notification serialization failed".into()))?;
    let recipient = match message.channel {
        "email" => super::contact::ContactChannel::Email.mask(message.to),
        "phone" => super::contact::ContactChannel::Phone.mask(message.to),
        _ => "***".into(),
    };
    // Queue and metadata are atomic even for callers without an explicit transaction.
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "WITH queued AS (
            INSERT INTO notification_outbox(id,payload_enc,expires_at,user_id,enrollment_id,kind)
            VALUES($1,pgp_sym_encrypt($2,current_setting('app.encrypt_key')),$3,$4,$5,$6)
            RETURNING id,user_id,enrollment_id,kind
         )
         INSERT INTO notification_deliveries(id,user_id,enrollment_id,kind,channel,recipient)
         SELECT id,user_id,enrollment_id,kind,$7,$8 FROM queued",
        [
            id.into(),
            payload.into(),
            expires_at.into(),
            user_id.into(),
            enrollment_id.into(),
            message.kind.into(),
            message.channel.into(),
            recipient.into(),
        ],
    ))
    .await?;
    Ok(id)
}

pub async fn retry(
    state: &AppState,
    actor: &super::permissions::Actor,
    id: Uuid,
) -> Result<(), super::ManagementError> {
    let txn = state.db.begin().await?;
    super::permissions::authorize(&txn, actor)
        .await?
        .require_global(super::permissions::Permission::NotificationsRetry)?;
    let row = txn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT channel FROM notification_deliveries WHERE id=$1",
            [id.into()],
        ))
        .await?
        .ok_or(super::ManagementError::Invalid(
            "notification_not_retryable",
        ))?;
    let channel: String = row.try_get("", "channel")?;
    if !state.config.notification.available(&channel) {
        return Err(super::ManagementError::Invalid("notification_disabled"));
    }
    let updated = txn.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "UPDATE notification_outbox SET next_attempt_at=now() WHERE id=$1 AND attempts>0 AND expires_at>now() AND next_attempt_at>now() AND (leased_until IS NULL OR leased_until<=now())",
        [id.into()])).await?.rows_affected();
    if updated == 0 {
        return Err(super::ManagementError::Invalid(
            "notification_not_retryable",
        ));
    }
    txn.commit().await?;
    Ok(())
}

pub async fn enqueue_verification<C: ConnectionTrait>(
    db: &C,
    user_id: Uuid,
    base_url: &str,
    channel: &str,
    to: &str,
    verification: &super::verification::VerificationCode,
    expires_at: OffsetDateTime,
) -> Result<(), DbErr> {
    let mut link =
        pero_utils::oauth::url::issuer_endpoint(base_url, "account/profile/verify-contact");
    pero_utils::encode::append_query_param(&mut link, "nonce", &verification.nonce);
    enqueue(
        db,
        Owner::User(user_id),
        &Notification {
            channel,
            kind: "verify_contact",
            to,
            code: Some(&verification.code),
            link: &link,
        },
        expires_at,
    )
    .await
    .map(|_| ())
}

#[derive(FromQueryResult)]
struct Delivery {
    id: Uuid,
    payload: String,
}

pub(crate) async fn deliver_one(state: &AppState) -> Result<bool, DbErr> {
    let txn = state.db.begin().await?;
    let delivery = Delivery::find_by_statement(Statement::from_string(DbBackend::Postgres,
        "SELECT id, pgp_sym_decrypt(payload_enc, current_setting('app.encrypt_key')) AS payload FROM notification_outbox WHERE next_attempt_at <= now() AND expires_at > now() AND (leased_until IS NULL OR leased_until <= now()) ORDER BY next_attempt_at FOR UPDATE SKIP LOCKED LIMIT 1".to_owned()))
        .one(&txn).await?;
    let Some(delivery) = delivery else {
        txn.commit().await?;
        return Ok(false);
    };
    let lease_id = Uuid::now_v7();
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "WITH claimed AS (UPDATE notification_outbox SET lease_id = $2, leased_until = now() + interval '120 seconds', attempts = attempts + 1 WHERE id = $1 RETURNING id,attempts) UPDATE notification_deliveries d SET attempts=c.attempts,updated_at=now() FROM claimed c WHERE d.id=c.id",
        [delivery.id.into(), lease_id.into()],
    )).await?;
    txn.commit().await?;
    let started = std::time::Instant::now();
    let (error, status) = match tokio::time::timeout(
        std::time::Duration::from_secs(60),
        send(state, delivery.id, &delivery.payload),
    )
    .await
    {
        Ok(Ok(status)) => (None, status),
        Ok(Err((error, status))) => (Some(error), status),
        Err(_) => (Some("timeout"), None),
    };
    let txn = state.db.begin().await?;
    // Lock the leased message before changing metadata; cancellation and stale workers cannot revive it.
    let owned = txn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT id FROM notification_outbox WHERE id=$1 AND lease_id=$2 FOR UPDATE",
            [delivery.id.into(), lease_id.into()],
        ))
        .await?
        .is_some();
    if owned {
        txn.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "UPDATE notification_deliveries SET status=$2,last_error=$3,http_status=$4,updated_at=now() WHERE id=$1",
            [delivery.id.into(),if error.is_none() { "delivered" } else { "retrying" }.into(),error.map(str::to_owned).into(),status.into()])).await?;
        if error.is_none() {
            txn.execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "DELETE FROM notification_outbox WHERE id=$1",
                [delivery.id.into()],
            ))
            .await?;
        } else {
            txn.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
                "UPDATE notification_outbox SET next_attempt_at=now()+interval '30 seconds'*LEAST(attempts,10),lease_id=NULL,leased_until=NULL WHERE id=$1",
                [delivery.id.into()])).await?;
            tracing::warn!(delivery_id = %delivery.id, error, http_status = status, "Notification delivery failed; retry scheduled");
        }
    }
    txn.commit().await?;
    tracing::debug!(delivery_id = %delivery.id, elapsed_ms = started.elapsed().as_millis() as u64, lease_lost = !owned, "Notification attempt completed");
    Ok(true)
}

pub(crate) async fn summary(db: &impl ConnectionTrait) -> Result<super::delivery::Summary, DbErr> {
    super::delivery::Summary::find_by_statement(Statement::from_string(
        DbBackend::Postgres,
        "SELECT count(*) AS pending,
            count(*) FILTER(WHERE (o.leased_until IS NULL OR o.leased_until<=now())
                              AND o.next_attempt_at<now()-interval '5 minutes') AS overdue,
            count(*) FILTER(WHERE (o.leased_until IS NULL OR o.leased_until<=now())
                              AND o.attempts>=3) AS failing,
            greatest(0,extract(epoch FROM now()-min(d.created_at)))::bigint AS oldest_seconds
         FROM notification_outbox o LEFT JOIN notification_deliveries d ON d.id=o.id
         WHERE o.expires_at>now()",
    ))
    .one(db)
    .await?
    .ok_or_else(|| DbErr::Custom("missing notification summary".into()))
}

async fn warn_backlog(db: &sea_orm::DatabaseConnection) -> Result<(), DbErr> {
    let summary = summary(db).await?;
    if summary.overdue > 0 || summary.failing > 0 {
        tracing::warn!(
            pending = summary.pending,
            overdue = summary.overdue,
            failing = summary.failing,
            "Notification backlog requires attention"
        );
    }
    Ok(())
}

pub fn start_delivery_task(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let delivery = async {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                deliver_batch(&state).await;
            }
        };
        // Check independently of slow gateway requests and the hourly cleanup task.
        // Keep monitoring when delivery is disabled so queued security notices remain visible.
        let monitor = async {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                if let Err(error) = super::keys::maintain(&state.db).await {
                    tracing::error!(%error,"Signing-key maintenance failed");
                }
                if let Err(error) = warn_backlog(&state.db).await {
                    tracing::error!(%error, "Notification backlog check failed");
                }
                super::delivery::Queue::monitor(&state.db).await;
            }
        };
        tokio::join!(delivery, monitor);
    })
}

pub(crate) async fn deliver_batch(state: &AppState) {
    match crate::db::helper::cleanup::clean_expired_notification_batch(&state.db).await {
        Ok(expired) if expired > 0 => tracing::debug!(expired, "Expired notifications removed"),
        Ok(_) => {}
        Err(error) => tracing::error!(%error, "Expired notifications could not be removed"),
    }
    super::delivery::batch(state, "notification", 4, async |state| {
        deliver_one(&state).await
    })
    .await;
}

#[derive(serde::Deserialize)]
struct Payload {
    channel: String,
    kind: String,
    to: String,
    code: Option<String>,
    link: String,
    #[serde(default)]
    locale: Option<Locale>,
}
async fn send(
    state: &AppState,
    id: Uuid,
    payload: &str,
) -> Result<Option<i32>, (&'static str, Option<i32>)> {
    use base64::Engine;
    use lettre::AsyncTransport;
    let message: Payload = serde_json::from_str(payload).map_err(|_| ("invalid_payload", None))?;
    let config = &state.config.notification;
    if message.channel == "email"
        && let Some(smtp) = &config.smtp
    {
        let transport = smtp.transport().map_err(|e| (e, None))?;
        let (subject, body) = text::render(&message);
        let mail = lettre::Message::builder()
            .from(smtp.from.parse().map_err(|_| ("smtp_invalid_from", None))?)
            .to(message
                .to
                .parse()
                .map_err(|_| ("invalid_recipient", None))?)
            .message_id(Some(format!("<{id}@pero.invalid>")))
            .subject(subject)
            .body(body)
            .map_err(|_| ("invalid_message", None))?;
        transport
            .send(mail)
            .await
            .map_err(|_| ("smtp_delivery_failed", None))?;
        return Ok(None);
    }
    if message.channel == "phone"
        && let Some(sms) = &config.sms
    {
        if !config.available("phone") {
            return Err(("sms_not_configured", None));
        }
        let endpoint = format!(
            "https://api.twilio.com/2010-04-01/Accounts/{}/Messages.json",
            sms.account_sid
        );
        let auth = base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            sms.account_sid,
            sms.auth_token.expose_secret()
        ));
        let (_, body) = text::render(&message);
        let response = state
            .http_client
            .post(&endpoint)
            .no_retry()
            .header(
                http::header::AUTHORIZATION,
                http::HeaderValue::from_str(&format!("Basic {auth}"))
                    .map_err(|_| ("sms_invalid_configuration", None))?,
            )
            .form(&[
                ("To", message.to.as_str()),
                ("From", sms.from.as_str()),
                ("Body", body.as_str()),
            ])
            .send()
            .await
            .map_err(http_error)?;
        return Ok(Some(i32::from(response.status.as_u16())));
    }
    if !config.available(&message.channel) {
        return Err(("notification_disabled", None));
    }
    let body = serde_json::to_vec(&Notification {
        channel: &message.channel,
        kind: &message.kind,
        to: &message.to,
        code: message.code.as_deref(),
        link: &message.link,
    })
    .map_err(|_| ("invalid_payload", None))?;
    let request = state
        .http_client
        .post(&config.endpoint)
        .no_retry()
        .bearer_auth(config.bearer_token.expose_secret())
        .map_err(|_| ("notification_disabled", None))?
        .header(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        )
        .header(
            http::HeaderName::from_static("idempotency-key"),
            http::HeaderValue::from_str(&id.to_string()).expect("UUID header"),
        )
        .body(body);
    let request = match message.locale {
        Some(locale) => request.header(http::header::ACCEPT_LANGUAGE, locale.header_value()),
        None => request,
    };
    let response = request.send().await.map_err(http_error)?;
    Ok(Some(i32::from(response.status.as_u16())))
}
fn http_error(error: pero_error::AppError) -> (&'static str, Option<i32>) {
    let status = error
        .extensions()
        .get("upstream_status")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| i32::try_from(v).ok());
    (
        if status.is_some() {
            "http_error"
        } else if error.kind() == pero_error::ErrorKind::Timeout {
            "timeout"
        } else {
            "transport_error"
        },
        status,
    )
}
