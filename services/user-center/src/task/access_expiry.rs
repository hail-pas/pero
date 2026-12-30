//! Expiry is enforced on reads. This worker settles sessions, sync events and reminders.
use crate::{
    service::{administration::admin, messaging::notify},
    state::app::AppState,
};
use sea_orm::{ConnectionTrait, DbBackend, DbErr, Statement, TransactionTrait};

pub fn start(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let delay = match run(&state).await {
                Ok(true) => 1,
                Ok(false) => 30,
                Err(error) => {
                    tracing::error!(%error, "Application access maintenance failed");
                    30
                }
            };
            tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
        }
    })
}

const DUE_REQUESTS: &str = "SELECT id,expires_at FROM current_app_requests
    WHERE stored_status='pending' AND requested_until IS NOT NULL
      AND expires_at<=statement_timestamp()";

pub async fn run(state: &AppState) -> Result<bool, DbErr> {
    // Idle replicas only probe the two deadline indexes. Re-select actual work
    // under the policy lock, since another replica may have settled it meanwhile.
    let work = state
        .db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            format!(
                "SELECT EXISTS({DUE_REQUESTS}) OR EXISTS(
                     SELECT FROM user_app_access WHERE explicit_until<=statement_timestamp()
                 ) AS expired, EXISTS(
                     SELECT FROM user_app_access WHERE explicit_until>statement_timestamp()
                       AND explicit_until<=statement_timestamp()+interval '24 hours'
                 ) AS reminders"
            ),
        ))
        .await?
        .expect("EXISTS returns a row");
    if !work.try_get::<bool>("", "expired")? {
        return if work.try_get("", "reminders")? {
            send_reminders(state).await
        } else {
            Ok(false)
        };
    }

    let txn = state.db.begin().await?;
    admin::lock_policy(&txn).await?;
    let closed = txn
        .execute_raw(Statement::from_string(
            DbBackend::Postgres,
            format!(
                "UPDATE application_access_requests r SET status='closed',updated_at=due.expires_at
             FROM ({DUE_REQUESTS} ORDER BY expires_at LIMIT 100) due WHERE r.id=due.id"
            ),
        ))
        .await?
        .rows_affected();
    let due = txn
        .query_all_raw(Statement::from_string(
            DbBackend::Postgres,
            "WITH due AS MATERIALIZED (
            SELECT user_id,app_id FROM user_app_access
            WHERE explicit_until<=statement_timestamp()
            ORDER BY explicit_until,app_id,user_id LIMIT 100
         )
         SELECT pero_reconcile_access(user_id,app_id) FROM due ORDER BY app_id,user_id",
        ))
        .await?;
    txn.commit().await?;
    let more_reminders = send_reminders(state).await?;
    Ok(closed == 100 || due.len() == 100 || more_reminders)
}

async fn send_reminders(state: &AppState) -> Result<bool, DbErr> {
    let email = state.config.notification.available("email");
    let phone = state.config.notification.available("phone");
    let txn = state.db.begin().await?;
    admin::read_lock_policy(&txn).await?;
    // Claim even a previously notified deadline restored after a policy edit.
    // Count claims so a full batch of conflicts still drains the queue.
    let claimed = txn
        .execute_unprepared(
            "WITH due AS (
            SELECT a.user_id,a.app_id,a.explicit_until
            FROM user_app_access a JOIN users u ON u.id=a.user_id JOIN apps p ON p.id=a.app_id
            WHERE NULLIF(a.explicit_until,a.inbox_reminded_until)>statement_timestamp()
              AND NULLIF(a.explicit_until,a.inbox_reminded_until)<=statement_timestamp()+interval '24 hours'
              AND a.status='active' AND u.status='active' AND u.deleted_at IS NULL
              AND p.status='active' AND NOT p.system
            ORDER BY NULLIF(a.explicit_until,a.inbox_reminded_until),a.app_id,a.user_id LIMIT 50
            FOR UPDATE OF a SKIP LOCKED FOR SHARE OF u,p SKIP LOCKED
         ), published AS (
            INSERT INTO inbox_messages(user_id,kind,app_id,deadline)
            SELECT user_id,'app_access_expiring',app_id,explicit_until FROM due
            ON CONFLICT (app_id,user_id,deadline) WHERE deadline IS NOT NULL DO NOTHING
         )
         UPDATE user_app_access a SET inbox_reminded_until=due.explicit_until
         FROM due WHERE a.user_id=due.user_id AND a.app_id=due.app_id",
        )
        .await?
        .rows_affected();
    if !email && !phone {
        txn.commit().await?;
        return Ok(claimed == 50);
    }
    // Claim and enqueue atomically. A cancelled message can be replaced after a
    // contact change or reactivation. Queued, retrying and delivered jobs stay unique.
    let reminders = txn
        .query_all_raw(crate::db::pg("WITH due AS (
                SELECT a.user_id,a.app_id,
                       CASE WHEN $1 AND u.email_verified_at IS NOT NULL THEN u.email::text END AS email,
                       u.phone::text
                FROM user_app_access a JOIN users u ON u.id=a.user_id JOIN apps p ON p.id=a.app_id
                WHERE a.explicit_until>statement_timestamp()
                  AND a.explicit_until<=statement_timestamp()+interval '24 hours'
                  AND (a.reminder_id IS NULL OR EXISTS (
                      SELECT 1 FROM notification_deliveries d WHERE d.id=a.reminder_id AND d.status='cancelled'
                  ))
                  AND a.status='active'
                  AND u.status='active' AND u.deleted_at IS NULL AND p.status='active'
                  AND (($1 AND u.email_verified_at IS NOT NULL) OR ($2 AND u.phone_verified_at IS NOT NULL))
                ORDER BY a.explicit_until,a.app_id,a.user_id LIMIT 50
                FOR UPDATE OF a SKIP LOCKED FOR SHARE OF u SKIP LOCKED
             )
             UPDATE user_app_access a SET reminder_id=uuidv7()
             FROM due WHERE a.user_id=due.user_id AND a.app_id=due.app_id
             RETURNING a.user_id,a.reminder_id,a.explicit_until,due.email,due.phone",
            [email.into(),phone.into()],
        ))
        .await?;
    let link = format!(
        "{}/account/applications",
        state.config.sso.base_url.trim_end_matches('/')
    );
    for row in &reminders {
        let (channel, to) = match row.try_get::<Option<String>>("", "email")? {
            Some(email) => ("email", email),
            None => ("phone", row.try_get("", "phone")?),
        };
        notify::enqueue(
            &txn,
            notify::Owner::AppAccess {
                user: row.try_get("", "user_id")?,
                reminder_id: row.try_get("", "reminder_id")?,
            },
            &notify::Notification {
                channel,
                to: &to,
                kind: "app_access_expiring",
                code: None,
                link: &link,
            },
            row.try_get("", "explicit_until")?,
        )
        .await?;
    }
    txn.commit().await?;
    Ok(claimed == 50 || reminders.len() == 50)
}
