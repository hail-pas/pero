//! Authentication outcomes are recorded at decision points, not inferred from redirects.
//! This fixed-size window is independent of the audit log and never queues a request.
use pero_cache_redis::{RedisCacheStore, RedisConfig};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};
use time::OffsetDateTime;
use uuid::Uuid;

mod cluster;
mod gauges;
#[cfg(test)]
mod tests;
pub(crate) use gauges::Data;
use gauges::Gauges;

const WINDOW: usize = 15;
const ROUTES: &[&str] = &[
    "/account/login",
    "/sso/login",
    "/sso/passkey/start",
    "/sso/passkey/finish",
    "/sso/social/{provider}/callback",
    "/account/reauth",
    "/account/reauth/passkey/start",
    "/account/reauth/passkey/finish",
    "/sso/mfa",
    "/oauth2/authorize",
    "/oauth2/authorize/resume",
    "/sso/consent",
    "/device",
    "/api/oauth2/device_authorization",
    "/api/oauth2/token",
    "/api/oauth2/introspect",
    "/api/oauth2/revoke",
    "/api/oauth2/userinfo",
    "/oauth2/session/end",
];
const BUCKETS: [u32; 15] = [
    1,
    2,
    5,
    10,
    20,
    50,
    100,
    200,
    500,
    1000,
    2000,
    5000,
    10000,
    30000,
    u32::MAX,
];

#[derive(Copy, Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Primary,
    Mfa,
    Authorization,
    Device,
    Token,
}
const STAGES: [Stage; 5] = [
    Stage::Primary,
    Stage::Mfa,
    Stage::Authorization,
    Stage::Device,
    Stage::Token,
];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Rejected,
    Restricted,
    RateLimited,
    Dependency,
    Expired,
    Cancelled,
    Unknown,
    Pending,
    SlowDown,
}
const OUTCOMES: usize = Outcome::SlowDown as usize + 1;

impl Outcome {
    pub(crate) fn management(error: &super::ManagementError) -> Self {
        match error {
            super::ManagementError::Invalid("rate_limited") => Self::RateLimited,
            super::ManagementError::Invalid("passkey_expired" | "mfa_challenge_expired") => {
                Self::Expired
            }
            super::ManagementError::Invalid("forbidden" | "access_denied" | "account_locked") => {
                Self::Restricted
            }
            super::ManagementError::Invalid(_) | super::ManagementError::Validation(_) => {
                Self::Rejected
            }
            super::ManagementError::Dependency(_) | super::ManagementError::Credential(_) => {
                Self::Dependency
            }
        }
    }
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct Histogram {
    buckets: [u64; BUCKETS.len()],
    errors: u64,
}
impl Histogram {
    fn observe(&mut self, ms: f64, error: bool) {
        let bucket = BUCKETS
            .partition_point(|upper| f64::from(*upper) < ms)
            .min(BUCKETS.len() - 1);
        self.buckets[bucket] += 1;
        self.errors += u64::from(error);
    }
    fn report(&self, path: &'static str) -> RouteReport {
        let requests: u64 = self.buckets.iter().sum();
        let quantile = |percent: u64| {
            let mut rank = (requests * percent).div_ceil(100);
            for (bucket, n) in BUCKETS.iter().zip(self.buckets) {
                if rank <= n {
                    return *bucket;
                }
                rank -= n;
            }
            u32::MAX
        };
        RouteReport {
            path,
            requests,
            errors: self.errors,
            p50: quantile(50),
            p95: quantile(95),
            p99: quantile(99),
        }
    }
}
#[derive(Serialize)]
pub(crate) struct RouteReport {
    path: &'static str,
    requests: u64,
    errors: u64,
    p50: u32,
    p95: u32,
    p99: u32,
}
#[derive(Serialize)]
pub(crate) struct StageReport {
    stage: Stage,
    terminals: u64,
    success_rate: Option<f64>,
    success: u64,
    rejected: u64,
    restricted: u64,
    rate_limited: u64,
    dependency: u64,
    expired: u64,
    cancelled: u64,
    unknown: u64,
    pending: u64,
    slow_down: u64,
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Sample {
    // Anonymous, instance-local client diagnostics. Keep these out of the
    // shared report and never allocate a bucket for an arbitrary client_id.
    #[serde(skip)]
    clients: std::collections::HashMap<Uuid, [u64; OUTCOMES]>,
    #[serde(skip)]
    saturated: bool,
    outcomes: [[u64; OUTCOMES]; STAGES.len()],
    routes: [Histogram; ROUTES.len()],
}
impl Sample {
    fn client(&mut self, id: Uuid, outcome: Outcome) {
        if self.clients.len() >= 256 && !self.clients.contains_key(&id) {
            self.saturated = true;
            return;
        }
        self.clients.entry(id).or_default()[outcome as usize] += 1;
    }

    fn record(&mut self, stage: Stage, outcome: Outcome) {
        self.outcomes[stage as usize][outcome as usize] += 1;
    }
    // Reject corrupt Redis counters before merging. Even with 16 publishers
    // per minute plus local data, totals stay exact in the dashboard and
    // percentile rank multiplication cannot overflow.
    fn valid_peer_counts(&self) -> bool {
        const MAX: u64 = ((1_u64 << 53) - 1) / (17 * WINDOW as u64 * BUCKETS.len() as u64);
        self.outcomes.iter().flatten().all(|n| *n <= MAX)
            && self.routes.iter().all(|hist| {
                hist.buckets.iter().all(|n| *n <= MAX)
                    && hist.errors <= hist.buckets.iter().sum::<u64>()
            })
    }
    fn merge(&mut self, other: &Self) {
        for (row, values) in self.outcomes.iter_mut().zip(&other.outcomes) {
            for (v, n) in row.iter_mut().zip(values) {
                *v += n;
            }
        }
        for (row, hist) in self.routes.iter_mut().zip(&other.routes) {
            for (v, n) in row.buckets.iter_mut().zip(hist.buckets) {
                *v += n;
            }
            row.errors += hist.errors;
        }
    }
    fn stage(&self, stage: Stage) -> StageReport {
        let [
            success,
            rejected,
            restricted,
            rate_limited,
            dependency,
            expired,
            cancelled,
            unknown,
            pending,
            slow_down,
        ] = self.outcomes[stage as usize];
        let terminals = success + rejected + restricted + rate_limited + dependency + expired;
        let success_rate = match terminals {
            0 => None,
            n => Some(success as f64 / n as f64),
        };
        StageReport {
            stage,
            terminals,
            success_rate,
            success,
            rejected,
            restricted,
            rate_limited,
            dependency,
            expired,
            cancelled,
            unknown,
            pending,
            slow_down,
        }
    }
}

#[derive(Default)]
struct Window {
    minutes: VecDeque<(i64, Sample)>,
}
impl Window {
    fn sample(&mut self, minute: i64) -> &mut Sample {
        if self.minutes.back().is_none_or(|(last, _)| *last != minute) {
            if self.minutes.back().is_some_and(|(last, _)| *last > minute) {
                self.minutes.clear();
            }
            while self
                .minutes
                .front()
                .is_some_and(|(first, _)| *first <= minute - WINDOW as i64)
            {
                self.minutes.pop_front();
            }
            self.minutes.push_back((minute, Sample::default()));
        }
        &mut self.minutes.back_mut().expect("minute inserted above").1
    }
    fn client(&self, id: Uuid, now: i64) -> Option<StageReport> {
        let mut total = Sample::default();
        for (_, sample) in self
            .minutes
            .iter()
            .filter(|(m, _)| *m > now - WINDOW as i64 && *m <= now)
        {
            match sample.clients.get(&id) {
                Some(row) => {
                    for (sum, n) in total.outcomes[Stage::Token as usize].iter_mut().zip(row) {
                        *sum += n;
                    }
                }
                None if sample.saturated => return None,
                None => {}
            }
        }
        Some(total.stage(Stage::Token))
    }

    fn total(&self, now: i64) -> Sample {
        let mut total = Sample::default();
        for (minute, sample) in &self.minutes {
            if *minute > now - WINDOW as i64 && *minute <= now {
                total.merge(sample);
            }
        }
        total
    }
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}
fn route(template: &str) -> Option<usize> {
    ROUTES.iter().position(|v| *v == template)
}

pub struct Monitor {
    boot: Uuid,
    started: i64,
    namespace: String,
    window: Mutex<Window>,
    shared: Option<RedisCacheStore>,
    gauges: Gauges,
}
impl Monitor {
    pub fn new(issuer: &str, redis: &RedisConfig) -> Self {
        // A stalled metrics backend must never exhaust the authentication pool.
        let config = RedisConfig {
            pool_size: 1,
            connect_timeout_secs: 1,
            command_timeout_secs: 1,
            ..redis.clone()
        };
        let shared = RedisCacheStore::from_config(&config)
            .map_err(|_| {
                tracing::warn!("Operations aggregation disabled: cache configuration unavailable")
            })
            .ok();
        Self {
            boot: Uuid::now_v7(),
            started: now(),
            namespace: pero_utils::crypto::sha256_hex(issuer),
            shared,
            window: Mutex::new(Window::default()),
            gauges: Gauges::default(),
        }
    }
    fn window(&self) -> std::sync::MutexGuard<'_, Window> {
        self.window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    /// Local decisions in the same rolling window as the dashboard.
    pub fn count(&self, stage: Stage, outcome: Outcome) -> u64 {
        self.window().total(now() / 60).outcomes[stage as usize][outcome as usize]
    }
    pub fn record(&self, stage: Stage, outcome: Outcome) {
        self.window().sample(now() / 60).record(stage, outcome);
    }
    pub(crate) fn record_client(&self, id: Uuid, outcome: Outcome) {
        self.window().sample(now() / 60).client(id, outcome);
    }
    pub(crate) fn client_report(&self, id: Uuid) -> Option<StageReport> {
        self.window().client(id, now() / 60)
    }
    pub(crate) fn authorization(&self, result: &Result<String, super::oauth2::oauth::OAuthError>) {
        use super::oauth2::oauth::OAuthError;
        let outcome = match result {
            Ok(_) => Outcome::Success,
            Err(OAuthError::InteractionRequired | OAuthError::LoginRequired) => return,
            Err(OAuthError::Internal(_)) => Outcome::Dependency,
            Err(OAuthError::AccessDenied) => Outcome::Restricted,
            Err(_) => Outcome::Rejected,
        };
        self.record(Stage::Authorization, outcome);
    }
    pub(crate) fn observe(&self, path: &str, status: http::StatusCode, ms: f64) {
        if let Some(idx) = route(path) {
            self.window().sample(now() / 60).routes[idx]
                .observe(ms, status.is_client_error() || status.is_server_error());
        }
    }
    pub fn start(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let monitor = self.clone();
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(Duration::from_secs(15));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                timer.tick().await;
                if monitor.flush().await.is_err() {
                    tracing::warn!("Operations snapshot unavailable; serving local metrics");
                }
            }
        })
    }
    pub async fn shutdown(&self, task: tokio::task::JoinHandle<()>) {
        task.abort();
        if let Err(e) = task.await
            && !e.is_cancelled()
        {
            tracing::warn!("Operations publisher stopped unexpectedly");
        }
        if !matches!(
            tokio::time::timeout(Duration::from_secs(2), self.flush()).await,
            Ok(Ok(()))
        ) {
            tracing::warn!("Final operations snapshot unavailable");
        }
    }
}
