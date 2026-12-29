mod history;
pub(crate) use history::{Event, Filter, Queue, SYNC_CLIENT, Summary};

use std::{future::Future, time::Duration};

use sea_orm::DbErr;

use crate::state::app::AppState;

pub(super) async fn poll_queue<F>(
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

pub(super) async fn batch<F>(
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
