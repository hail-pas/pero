mod history;
pub(crate) use history::{Filter, Queue, SYNC_CLIENT, Summary};

use std::{future::Future, time::Duration};

use sea_orm::{ConnectionTrait, DbErr};
use uuid::Uuid;

use crate::state::app::AppState;

impl Queue {
    /// Both RP queues use the same timeout, lease ownership and retry schedule.
    pub(in crate::service) async fn deliver(
        self,
        state: &AppState,
        id: Uuid,
        lease: Uuid,
        endpoint: &str,
        claims: &serde_json::Value,
    ) -> Result<bool, DbErr> {
        let (typ, field) = match self {
            Self::Logout => ("logout+jwt", "logout_token"),
            Self::Sync => ("pero-account-sync+jwt", "event_token"),
        };
        let send = super::backchannel::send_signed(state, endpoint, typ, field, claims);
        let error = tokio::time::timeout(Duration::from_secs(60), send)
            .await
            .unwrap_or(Err("timeout"))
            .err();
        let sql = format!("UPDATE {} SET delivered_at=CASE WHEN $3::text IS NULL THEN now() END,
                           last_error=$3,next_attempt_at=now()+interval '30 seconds'*LEAST(attempts,120),
                           leased_until=NULL,lease_id=NULL WHERE id=$1 AND lease_id=$2", self.table());
        let updated = state
            .db
            .execute_raw(crate::db::pg(sql, [id.into(), lease.into(), error.into()]))
            .await?;
        if updated.rows_affected() == 1
            && let Some(error) = error
        {
            tracing::warn!(queue=?self, delivery_id=%id, error, "Application delivery failed; retry scheduled");
        }
        Ok(true)
    }
}

pub(in crate::service) async fn poll_queue<F>(
    state: AppState,
    queue: &'static str,
    concurrency: usize,
    deliver_one: impl Fn(AppState) -> F + Copy + Send + 'static,
) where
    F: Future<Output = Result<bool, DbErr>> + Send + 'static,
{
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        batch(&state, queue, concurrency, deliver_one).await;
    }
}

pub(in crate::service) async fn batch<F>(
    state: &AppState,
    queue: &'static str,
    concurrency: usize,
    deliver_one: impl Fn(AppState) -> F + Copy + Send + 'static,
) where
    F: Future<Output = Result<bool, DbErr>> + Send + 'static,
{
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..concurrency {
        let state = state.clone();
        workers.spawn(async move {
            for _ in 0..5 {
                match deliver_one(state.clone()).await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(error) => {
                        tracing::error!(queue, %error, "Delivery queue unavailable");
                        break;
                    }
                }
            }
        });
    }
    while let Some(result) = workers.join_next().await {
        if let Err(error) = result {
            tracing::error!(queue, %error, "Delivery worker stopped unexpectedly");
        }
    }
}
