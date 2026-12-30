//! Each statement locks one ordered page. Expiry checks on reads remain authoritative.
use sea_orm::{ConnectionTrait, DatabaseConnection as Db, DbErr};
use time::OffsetDateTime;

const BATCH_SIZE: u64 = 500;
const MAX_BATCHES: usize = 20;
pub(crate) const CLEANUP_PASS_LIMIT: u64 = BATCH_SIZE * MAX_BATCHES as u64;
type Count = Result<u64, DbErr>;

async fn run(db: &Db, sql: String, batches: usize) -> Count {
    let statement = crate::db::pg(sql, [OffsetDateTime::now_utc().into()]);
    let mut total = 0;
    for _ in 0..batches {
        let rows = db.execute_raw(statement.clone()).await?.rows_affected();
        total += rows;
        if rows < BATCH_SIZE {
            break;
        }
        tokio::task::yield_now().await;
    }
    Ok(total)
}

// Use the earlier clock, so a fast worker cannot remove a still-valid credential.
// Only internal SQL fragments and typed durations are used to build these statements.
const NOW: &str = "LEAST($1::timestamptz,statement_timestamp())";
const UNLEASED: &str = "(leased_until IS NULL OR leased_until <= LEAST($1,statement_timestamp()))";

fn locked_batch(table: &str, column: &str, condition: &str) -> String {
    // The lock keeps ctid stable within this statement. ANY avoids joining
    // a small batch back to the entire table.
    format!(
        "ARRAY(SELECT ctid FROM ONLY {table} WHERE {condition}
            ORDER BY {column} LIMIT {BATCH_SIZE} FOR UPDATE SKIP LOCKED)"
    )
}

fn deletion(table: &str, column: &str, condition: &str) -> String {
    let batch = locked_batch(table, column, condition);
    format!("DELETE FROM ONLY {table} WHERE ctid=ANY({batch})")
}

async fn update(db: &Db, table: &str, column: &str, condition: &str, set: &str) -> Count {
    let batch = locked_batch(table, column, condition);
    run(
        db,
        format!("UPDATE ONLY {table} SET {set} WHERE ctid=ANY({batch})"),
        MAX_BATCHES,
    )
    .await
}

async fn purge(db: &Db, table: &str, column: &str, condition: &str) -> Count {
    run(db, deletion(table, column, condition), MAX_BATCHES).await
}

async fn purge_history(db: &Db, table: &str, column: &str, days: u16, filter: &str) -> Count {
    if days == 0 {
        return Ok(0);
    }
    let condition = format!("{column} < {NOW} - {days} * interval '24 hours' {filter}");
    purge(db, table, column, &condition).await
}

pub async fn clean_device_authorizations(db: &Db) -> Count {
    purge(
        db,
        "device_authorizations",
        "expires_at",
        &format!("expires_at < {NOW} - interval '1 hour'"),
    )
    .await
}

pub async fn clean_inbox(db: &Db) -> Count {
    purge_history(db, "inbox_messages", "created_at", 90, "").await
}

pub async fn clean_portal_history(db: &Db) -> Count {
    let batch = locked_batch(
        "user_portal_apps",
        "last_opened_at",
        &format!("last_opened_at <= {NOW} - interval '720 hours'"),
    );
    run(
        db,
        format!(
            "MERGE INTO user_portal_apps p USING (SELECT {batch} AS tids) sweep
         ON p.ctid=ANY(sweep.tids)
         WHEN MATCHED AND p.favorited_at IS NULL THEN DELETE
         WHEN MATCHED THEN UPDATE SET last_opened_at=NULL"
        ),
        MAX_BATCHES,
    )
    .await
}

macro_rules! clean_expired {
    ($name:ident, $table:literal) => {
        pub async fn $name(db: &Db) -> Count {
            purge(db, $table, "expires_at", &format!("expires_at < {NOW}")).await
        }
    };
}
clean_expired!(
    clean_expired_authorization_requests,
    "authorization_requests"
);
clean_expired!(clean_expired_authorization_codes, "authorization_codes");
clean_expired!(clean_expired_refresh_tokens, "refresh_tokens");
clean_expired!(
    clean_expired_contact_change_requests,
    "contact_change_requests"
);

pub async fn clean_revoked_service_tokens(db: &Db) -> Count {
    purge(
        db,
        "revoked_service_tokens",
        "expires_at",
        &format!("expires_at <= {NOW}"),
    )
    .await
}

pub async fn clean_expired_sso_sessions(db: &Db, idle_ttl_seconds: u64) -> Count {
    // Keep independent index scans and the logout trigger on the parent row.
    let absolute = purge(
        db,
        "sso_sessions",
        "expires_at, id",
        &format!("expires_at <= {NOW}"),
    )
    .await?;
    let idle = format!("last_seen_at <= {NOW} - {idle_ttl_seconds} * interval '1 second'");
    Ok(absolute + purge(db, "sso_sessions", "last_seen_at, id", &idle).await?)
}

pub async fn clean_expired_password_reset_tokens(db: &Db) -> Count {
    let expired = purge(
        db,
        "password_reset_tokens",
        "expires_at",
        &format!("expires_at < {NOW}"),
    )
    .await?;
    Ok(expired + purge_history(db, "password_reset_tokens", "consumed_at", 1, "").await?)
}

/// Serialize with enrollment and verification on the user's credential lock.
/// Recheck the current factor in the outer write after locking its owner.
pub async fn clean_expired_mfa(db: &Db) -> Count {
    let mut total = 0;
    for (action, filter, deadline) in [
        ("DELETE FROM user_mfa", "NOT enabled", "setup_expires_at"),
        (
            "UPDATE user_mfa SET pending_secret_enc=NULL,setup_session=NULL",
            "enabled AND pending_secret_enc IS NOT NULL",
            "setup_expires_at",
        ),
        (
            "UPDATE user_mfa SET assisted_recovery_hash=NULL,assisted_recovery_expires_at=NULL",
            "enabled",
            "assisted_recovery_expires_at",
        ),
    ] {
        let due = format!("{filter} AND {deadline} <= {NOW}");
        let sql = format!(
            "{action} WHERE {due} AND user_id IN (
               SELECT u.id FROM user_mfa m JOIN users u ON u.id=m.user_id
               WHERE {due} ORDER BY {deadline} LIMIT {BATCH_SIZE} FOR UPDATE OF u SKIP LOCKED)"
        );
        total += run(db, sql, MAX_BATCHES).await?;
    }
    Ok(total)
}

pub async fn clean_login_events(db: &Db, days: u16) -> Count {
    purge_history(db, "login_events", "created_at", days, "").await
}

pub async fn clean_unbound_identities(db: &Db, days: u16) -> Count {
    purge_history(
        db,
        "identities",
        "unbound_at",
        days,
        "AND NOT EXISTS (SELECT 1 FROM login_events e WHERE e.identity_id=identities.id)
         AND NOT EXISTS (SELECT 1 FROM sso_sessions s WHERE s.identity_id=identities.id)",
    )
    .await
}

pub async fn clean_audit_events(db: &Db, days: u16) -> Count {
    let audit = purge_history(db, "audit_events", "created_at", days, "").await?;
    Ok(audit + purge_history(db, "approval_history", "created_at", days, "").await?)
}

fn expired_notifications() -> String {
    deletion(
        "notification_outbox",
        "expires_at",
        &format!("expires_at <= {NOW} AND {UNLEASED}"),
    )
}

pub(crate) async fn clean_expired_notification_batch(db: &Db) -> Count {
    run(db, expired_notifications(), 1).await
}

pub async fn clean_notifications(db: &Db) -> Count {
    let expired = run(db, expired_notifications(), MAX_BATCHES).await?;
    let archived = purge_history(
        db,
        "notification_deliveries",
        "updated_at",
        30,
        "AND status IN ('delivered','expired','cancelled')",
    )
    .await?;
    Ok(expired + archived)
}

// Never bypass approval history or cancellation triggers, even during a backlog.
async fn settle_invitations(db: &Db, table: &str, pending: &str) -> Count {
    let expired = update(
        db,
        table,
        "expires_at",
        &format!("expires_at <= {NOW} AND {pending}"),
        "status='expired'",
    )
    .await?;
    let terminal = format!("AND NOT ({pending})");
    Ok(expired + purge_history(db, table, "expires_at", 30, &terminal).await?)
}

pub async fn clean_enrollments(db: &Db) -> Count {
    settle_invitations(
        db,
        "enrollments",
        "status IN ('pending_verification','pending_approval','ready')",
    )
    .await
}

pub async fn clean_tenant_invitations(db: &Db) -> Count {
    settle_invitations(db, "tenant_invitations", "status='pending'").await
}

async fn clean_delivery_history(db: &Db, table: &str, pending: &str) -> Count {
    let expired = update(
        db,
        table,
        "expires_at",
        &format!("{pending} AND expires_at <= {NOW} AND {UNLEASED}"),
        "expired_at=statement_timestamp(),lease_id=NULL,leased_until=NULL",
    )
    .await?;
    let terminal = format!("AND NOT ({pending}) AND {UNLEASED}");
    Ok(expired + purge_history(db, table, "created_at", 30, &terminal).await?)
}

pub async fn clean_backchannel_deliveries(db: &Db) -> Count {
    clean_delivery_history(
        db,
        "backchannel_logout_deliveries",
        "delivered_at IS NULL AND expired_at IS NULL",
    )
    .await
}

pub async fn clean_account_sync_deliveries(db: &Db) -> Count {
    let deliveries = clean_delivery_history(
        db,
        "account_sync_deliveries",
        "delivered_at IS NULL AND cancelled_at IS NULL AND expired_at IS NULL",
    )
    .await?;
    Ok(deliveries + purge_history(db, "account_resync_jobs", "finished_at", 30, "").await?)
}

pub async fn clean_expired_client_secrets(db: &Db) -> Count {
    update(
        db,
        "oauth_clients",
        "previous_secret_expires_at",
        &format!("previous_secret_expires_at <= {NOW}"),
        "previous_secret_hash=NULL,previous_secret_expires_at=NULL",
    )
    .await
}

pub async fn clean_expired_signing_key_material(db: &Db) -> Count {
    // Keep public keys for previously issued tokens.
    update(
        db,
        "identity_provider_keys",
        "expires_at",
        &format!(
            "expires_at <= {NOW} AND (private_key_pem_enc IS NOT NULL OR activate_at IS NOT NULL)"
        ),
        "private_key_pem_enc=NULL,activate_at=NULL,updated_at=now()",
    )
    .await
}
