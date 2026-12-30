use super::*;
use crate::service::messaging::delivery::{Queue, Summary};
use sea_orm::{DatabaseConnection, DatabaseTransaction, DbErr, FromQueryResult};
use std::{future::Future, time::Instant};
use tokio::sync::Mutex as AsyncMutex;

// Cache only fixed aggregates. Authorization is checked on every GET before
// selecting a cache slot; failing queries cannot become a zero count.
struct Cached<T>(AsyncMutex<Option<(Instant, T)>>);
impl<T> Default for Cached<T> {
    fn default() -> Self {
        Self(AsyncMutex::new(None))
    }
}
impl<T: Clone> Cached<T> {
    async fn read(&self, load: impl Future<Output = T>) -> T {
        self.read_if(load, |_| true).await
    }
    async fn read_if(&self, load: impl Future<Output = T>, fresh: impl Fn(&T) -> bool) -> T {
        let mut cache = self.0.lock().await;
        if let Some((at, value)) = &*cache
            && at.elapsed() < Duration::from_secs(15)
            && fresh(value)
        {
            return value.clone();
        }
        // Queries observe the database at their start, not at completion.
        let at = Instant::now();
        let value = load.await;
        *cache = Some((at, value.clone()));
        value
    }
}
#[derive(Clone, Serialize, FromQueryResult)]
pub(crate) struct Sessions {
    browser: i64,
    device: i64,
    clients: i64,
}
#[derive(Clone, Serialize)]
pub(crate) struct Queues {
    notifications: Option<Summary>,
    sync: Option<Summary>,
    logout: Option<Summary>,
}
#[derive(Serialize)]
pub(crate) struct Data {
    observed_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    coverage: Option<Coverage>,
    stages: Option<Vec<StageReport>>,
    routes: Option<Vec<RouteReport>>,
    sessions: Option<Sessions>,
    queues: Option<Queues>,
}
#[derive(Clone, Serialize)]
pub(crate) struct Coverage {
    from: i64,
    started: i64,
    local_started: i64,
    shared: bool,
    instances: usize,
    missing_minutes: usize,
    partial: bool,
}
#[derive(Default)]
pub(crate) struct Gauges {
    activity: Cached<Arc<cluster::Aggregate>>,
    sessions: Cached<Option<Sessions>>,
    notifications: Cached<(i64, Option<Summary>)>,
    sync: Cached<Option<Summary>>,
    logout: Cached<Option<Summary>>,
}
async fn sessions(db: &DatabaseTransaction, idle: i64) -> Result<Sessions, DbErr> {
    let sql = "WITH live AS MATERIALIZED (
          SELECT s.id,s.session_kind FROM sso_sessions s JOIN users u ON u.id=s.user_id
          WHERE s.revoked_at IS NULL AND s.expires_at>now()
            AND s.last_seen_at>now()-make_interval(secs=>$1::bigint) AND NOT s.recovery_pending
            AND u.status='active' AND u.deleted_at IS NULL
            AND (s.session_kind='browser' OR EXISTS (SELECT 1 FROM app_sessions a
                 WHERE a.sso_session_id=s.id AND a.revoked_at IS NULL))
        ) SELECT count(*) FILTER(WHERE session_kind='browser') AS browser,
                 count(*) FILTER(WHERE session_kind='device') AS device,
                 (SELECT count(*) FROM live l JOIN app_sessions a ON a.sso_session_id=l.id
                  JOIN client_sessions c ON c.app_session_id=a.id
                  WHERE a.revoked_at IS NULL AND c.revoked_at IS NULL) AS clients FROM live";
    Sessions::find_by_statement(crate::db::pg(sql, [idle.into()]))
        .one(db)
        .await?
        .ok_or_else(|| DbErr::Custom("missing session aggregate".into()))
}
async fn gauge<T>(
    db: &DatabaseConnection,
    load: impl AsyncFnOnce(&DatabaseTransaction) -> Result<T, DbErr>,
) -> Option<T> {
    let result = crate::db::helper::best_effort(db, Duration::from_secs(3), load).await;
    if result.is_none() {
        tracing::warn!("Operations gauge temporarily unavailable");
    }
    result
}
impl Gauges {
    pub(super) async fn activity(
        &self,
        monitor: &Monitor,
        clock: impl Fn() -> i64,
    ) -> Arc<cluster::Aggregate> {
        self.activity
            .read_if(
                async { Arc::new(monitor.aggregate_at(&clock).await) },
                |sample| sample.at / 60 == clock() / 60,
            )
            .await
    }
}
impl Monitor {
    pub(crate) async fn report(
        &self,
        state: &crate::state::app::AppState,
        access: &crate::service::administration::permissions::Access,
    ) -> Data {
        use crate::service::administration::permissions::Permission;
        let super_admin = access.super_admin;
        let db = &state.db;
        // Overlap independent reads, with at most two database queries per
        // batch. Each cache slot admits a single loader across all viewers.
        let (activity, sessions, notifications) = tokio::join!(
            async {
                if access.can_global(Permission::EventsRead) {
                    Some(self.gauges.activity(self, now).await)
                } else {
                    None
                }
            },
            async {
                if !super_admin {
                    return None;
                }
                let idle = state.config.sso.session_idle_ttl_seconds as i64;
                self.gauges
                    .sessions
                    .read(gauge(db, async |tx| sessions(tx, idle).await))
                    .await
            },
            async {
                if !access.can_global(Permission::NotificationsRead) {
                    return None;
                }
                Some(
                    self.gauges
                        .notifications
                        .read(async {
                            (
                                now(),
                                gauge(db, crate::service::messaging::notify::summary).await,
                            )
                        })
                        .await,
                )
            }
        );
        let (mut stages, mut routes, mut coverage) = (None, None, None);
        let mut observed_at = now();
        if let Some(a) = activity {
            observed_at = a.at;
            stages = Some(
                STAGES
                    .iter()
                    .take(if super_admin { STAGES.len() } else { 2 })
                    .map(|s| a.total.stage(*s))
                    .collect(),
            );
            if super_admin {
                routes = Some(
                    ROUTES
                        .iter()
                        .zip(&a.total.routes)
                        .filter(|(_, r)| r.buckets.iter().any(|v| *v != 0))
                        .map(|(p, r)| r.report(p))
                        .collect(),
                );
            }
            coverage = Some(Coverage {
                from: (observed_at / 60 - WINDOW as i64 + 1) * 60,
                started: a.first,
                local_started: self.started,
                shared: a.shared,
                instances: a.instances,
                missing_minutes: a.missing,
                partial: a.stale,
            });
        }
        let queues = if let Some((at, notifications)) = notifications {
            if coverage.is_none() {
                observed_at = at;
            }
            let (sync, logout) = if super_admin {
                tokio::join!(
                    self.gauges
                        .sync
                        .read(gauge(db, async |tx| Queue::Sync.summary(tx).await)),
                    self.gauges
                        .logout
                        .read(gauge(db, async |tx| Queue::Logout.summary(tx).await))
                )
            } else {
                (None, None)
            };
            Some(Queues {
                notifications,
                sync,
                logout,
            })
        } else {
            None
        };
        Data {
            observed_at,
            coverage,
            stages,
            routes,
            sessions,
            queues,
        }
    }
}
