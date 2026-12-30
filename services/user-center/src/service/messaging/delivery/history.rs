//! Dashboard and workers use the same destination and open-state predicates.
use crate::service::{
    ManagementError, administration::permissions, messaging::account_sync::MEMBERSHIP_SOURCE,
};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DbBackend, DbErr, FromQueryResult, Statement,
    TransactionTrait,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Copy, Clone, Debug, Deserialize)]
pub(crate) enum Queue {
    #[serde(rename = "account-sync")]
    Sync,
    #[serde(rename = "logout")]
    Logout,
}

#[derive(Default, Deserialize)]
pub struct Filter {
    client: Option<String>,
    #[serde(default)]
    status: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    from: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    to: Option<OffsetDateTime>,
    before: Option<String>,
}

#[derive(Serialize, FromQueryResult)]
struct Event {
    id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    identifier: String,
    attempts: i32,
    last_error: Option<String>,
    status: String,
    can_retry: bool,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
}

#[derive(Clone, Serialize, FromQueryResult)]
pub(crate) struct Summary {
    pub(crate) pending: i64,
    pub(crate) overdue: i64,
    pub(crate) failing: i64,
    pub(crate) oldest_seconds: i64,
}
#[derive(Serialize)]
pub(crate) struct Page {
    rows: Vec<Event>,
    next: Option<String>,
    summary: Option<Summary>,
}

impl Page {
    pub(crate) fn for_operator(mut self, can_retry: bool) -> Self {
        for row in &mut self.rows {
            row.can_retry &= can_retry;
        }
        self
    }
}

pub(crate) const SYNC_CLIENT: &str =
    "c.status='active' AND c.type='confidential' AND c.account_sync_enabled
    AND c.account_sync_uri IS NOT NULL AND NOT app.system";
const AVAILABLE: &str = "(d.leased_until IS NULL OR d.leased_until<=statement_timestamp())";
const WAITING: &str = "d.attempts>0 AND d.next_attempt_at>statement_timestamp()";

impl Queue {
    pub(super) fn table(self) -> &'static str {
        match self {
            Self::Sync => "account_sync_deliveries",
            Self::Logout => "backchannel_logout_deliveries",
        }
    }
    fn joins(self) -> &'static str {
        match self {
            Self::Sync => "oauth_clients c JOIN apps app ON app.id=c.app_id",
            Self::Logout => "oauth_clients c",
        }
    }
    fn eligible(self) -> String {
        match self {
            Self::Sync => format!(
                "d.cancelled_at IS NULL AND {SYNC_CLIENT} AND c.account_sync_uri=d.endpoint
           AND (d.tenant_id IS NULL OR EXISTS (SELECT 1 FROM tenant_app_history h
                WHERE h.app_id=c.app_id AND h.tenant_id=d.tenant_id AND h.user_id=d.user_id
                  AND ({MEMBERSHIP_SOURCE})))"
            ),
            // Even a disabled RP must be notified that its sessions were revoked.
            Self::Logout => {
                "c.backchannel_logout_uri IS NOT NULL AND c.backchannel_logout_uri=d.endpoint"
                    .into()
            }
        }
    }
    pub(crate) fn pending(self) -> String {
        format!(
            "d.delivered_at IS NULL AND d.expired_at IS NULL AND d.expires_at>statement_timestamp() AND {}",
            self.eligible()
        )
    }
    pub(crate) fn claim(self, lease: Uuid) -> Statement {
        self.claim_matching(lease, "")
    }
    pub(crate) fn claim_increment(lease: Uuid) -> Statement {
        Self::Sync.claim_matching(lease, "AND d.resync_id IS NULL")
    }
    fn claim_matching(self, lease: Uuid, restriction: &str) -> Statement {
        let table = self.table();
        let joins = self.joins();
        let pending = self.pending();
        let (priority, fields) = match self {
            Self::Sync => (
                "(d.resync_id IS NOT NULL),",
                "d.tenant_id,d.kind,d.created_at",
            ),
            Self::Logout => ("", "d.session_id"),
        };
        let sql = format!(
            "WITH candidate AS (
                SELECT d.id,c.identifier::text FROM {table} d JOIN {joins} ON c.id=d.client_id
                WHERE {pending} {restriction} AND {AVAILABLE} AND d.next_attempt_at<=statement_timestamp()
                ORDER BY {priority} d.next_attempt_at
                LIMIT 1 FOR UPDATE OF d SKIP LOCKED FOR SHARE OF c SKIP LOCKED
             )
             UPDATE {table} d SET lease_id=$1,leased_until=now()+interval '120 seconds',attempts=d.attempts+1
             FROM candidate c WHERE d.id=c.id
             RETURNING d.id,d.user_id,d.endpoint,c.identifier,{fields}"
        );
        crate::db::pg(sql, [lease.into()])
    }
    pub(crate) async fn retry(
        self,
        db: &DatabaseConnection,
        actor: &permissions::Actor,
        id: Uuid,
        app: Option<Uuid>,
    ) -> Result<(), ManagementError> {
        let txn = db.begin().await?;
        if let Some(app) = app {
            let access = permissions::authorize(&txn, actor).await?;
            permissions::app(&txn, &access, app, permissions::Permission::DeliveriesRetry).await?;
        } else {
            permissions::require_super(&txn, actor).await?;
        }
        let table = self.table();
        // Configuration updates lock the client before cancelling outstanding events.
        txn.query_one_raw(crate::db::pg(
            format!(
                "SELECT c.id FROM oauth_clients c JOIN {table} d ON c.id=d.client_id
                 WHERE d.id=$1 AND ($2::uuid IS NULL OR c.app_id=$2) FOR SHARE OF c"
            ),
            [id.into(), app.into()],
        ))
        .await?
        .ok_or(ManagementError::Invalid("notification_not_retryable"))?;
        let sql = format!(
            "UPDATE {table} d SET next_attempt_at=statement_timestamp() FROM {}
             WHERE d.id=$1 AND c.id=d.client_id AND ($2::uuid IS NULL OR c.app_id=$2)
               AND {} AND {AVAILABLE} AND {WAITING}",
            self.joins(),
            self.pending()
        );
        if txn
            .execute_raw(crate::db::pg(sql, [id.into(), app.into()]))
            .await?
            .rows_affected()
            == 0
        {
            return Err(ManagementError::Invalid("notification_not_retryable"));
        }
        txn.commit().await?;
        Ok(())
    }
    pub(crate) async fn summary(self, db: &impl ConnectionTrait) -> Result<Summary, DbErr> {
        let sql = format!(
            "SELECT count(*) AS pending,
                    count(*) FILTER (WHERE {AVAILABLE} AND d.next_attempt_at<now()-interval '5 minutes') AS overdue,
                    count(*) FILTER (WHERE {AVAILABLE} AND d.attempts>=3 AND d.last_error IS NOT NULL) AS failing,
                    greatest(0,extract(epoch FROM now()-min(d.created_at)))::bigint AS oldest_seconds
             FROM {} d JOIN {} ON c.id=d.client_id WHERE {}",
            self.table(),
            self.joins(),
            self.pending()
        );
        Summary::find_by_statement(Statement::from_string(DbBackend::Postgres, sql))
            .one(db)
            .await?
            .ok_or_else(|| DbErr::Custom("missing queue summary".into()))
    }
    pub(crate) async fn monitor(db: &DatabaseConnection) {
        for queue in [Self::Sync, Self::Logout] {
            match queue.summary(db).await {
                Ok(Summary {
                    pending,
                    overdue,
                    failing,
                    oldest_seconds,
                }) if overdue > 0 || failing > 0 => tracing::warn!(
                    ?queue,
                    pending,
                    overdue,
                    failing,
                    oldest_seconds,
                    "Application delivery backlog requires attention"
                ),
                Ok(_) => {}
                Err(error) => tracing::error!(?queue,%error,"Delivery backlog check failed"),
            }
        }
    }
    pub(crate) async fn page(
        self,
        db: &DatabaseConnection,
        filter: Filter,
        app: Option<Uuid>,
    ) -> Result<Page, ManagementError> {
        let first = filter.before.is_none();
        let limit = crate::config::DASHBOARD_PAGE_SIZE as usize;
        let mut rows = self.rows(db, filter, limit + 1, app).await?;
        let more = rows.len() > limit;
        rows.truncate(limit);
        let next = rows.last().filter(|_| more).map(|row| {
            format!(
                "{}.{}",
                row.created_at.unix_timestamp_nanos() / 1000,
                row.id
            )
        });
        let summary = if first && app.is_none() {
            Some(self.summary(db).await?)
        } else {
            None
        };
        Ok(Page {
            rows,
            next,
            summary,
        })
    }
    async fn rows(
        self,
        db: &DatabaseConnection,
        filter: Filter,
        limit: usize,
        app: Option<Uuid>,
    ) -> Result<Vec<Event>, ManagementError> {
        let invalid = || ManagementError::Invalid("invalid_request");
        if matches!((filter.from,filter.to),(Some(a),Some(b)) if a>b) {
            return Err(invalid());
        }
        let fields = match self {
            Self::Sync if app.is_some() => "NULL::uuid AS user_id,d.kind",
            Self::Sync => "d.user_id,d.kind",
            Self::Logout => "NULL::uuid AS user_id,NULL::text AS kind",
        };
        let eligible = self.eligible();
        let pending = self.pending();
        let status = format!(
            "CASE WHEN d.delivered_at IS NOT NULL THEN 'delivered'
           WHEN NOT ({eligible}) THEN 'cancelled'
           WHEN d.expired_at IS NOT NULL OR d.expires_at<=statement_timestamp() THEN 'expired'
           WHEN d.attempts>0 THEN 'retrying' ELSE 'queued' END"
        );
        let joins = self.joins();
        let source = if app.is_some() {
            "WHERE d.client_id=c.id".to_owned()
        } else {
            format!("JOIN {joins} ON c.id=d.client_id WHERE true")
        };
        let mut sql = format!(
            "SELECT d.id,d.created_at,c.identifier::text,d.attempts,d.last_error,{fields},
            {status} AS status,({pending} AND {WAITING} AND {AVAILABLE}) AS can_retry
            FROM {} d {source}",
            self.table()
        );
        let mut args: Vec<sea_orm::Value> = Vec::new();
        match filter.status.as_str() {
            "" => {}
            "retrying" | "queued" => {
                sql.push_str(" AND ");
                sql.push_str(&pending);
                sql.push_str(if filter.status == "queued" {
                    " AND d.attempts=0"
                } else {
                    " AND d.attempts>0"
                });
            }
            "delivered" => sql.push_str(" AND d.delivered_at IS NOT NULL"),
            "expired" | "cancelled" => {
                sql.push_str(&format!(" AND d.delivered_at IS NULL AND {status}=$1"));
                args.push(filter.status.into());
            }
            _ => return Err(invalid()),
        }
        if let Some(client) = filter.client {
            args.push(client.into());
            sql.push_str(&format!(
                " AND d.client_id=(SELECT id FROM oauth_clients WHERE identifier=${})",
                args.len()
            ));
        }
        for (op, bound) in [(">=", filter.from), ("<=", filter.to)] {
            if let Some(bound) = bound {
                args.push(bound.into());
                sql.push_str(&format!(" AND d.created_at{op}${}", args.len()));
            }
        }
        if let Some(before) = filter.before {
            let (micros, id) = before.split_once('.').ok_or_else(invalid)?;
            let micros = micros.parse::<i64>().map_err(|_| invalid())?;
            let created = OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1000)
                .map_err(|_| invalid())?;
            args.push(created.into());
            args.push(Uuid::parse_str(id).map_err(|_| invalid())?.into());
            sql.push_str(&format!(
                " AND (d.created_at,d.id)<(${},${})",
                args.len() - 1,
                args.len()
            ));
        }
        let order = format!(" ORDER BY d.created_at DESC,d.id DESC LIMIT {limit}");
        sql.push_str(&order);
        if let Some(app) = app {
            // Merge at most one filtered page per client. A quiet application
            // should never scan newer deliveries belonging to other applications.
            args.push(app.into());
            sql = format!(
                "SELECT d.* FROM {joins} CROSS JOIN LATERAL ({sql}) d
                 WHERE c.app_id=${}{order}",
                args.len()
            );
        }
        Ok(Event::find_by_statement(crate::db::pg(sql, args))
            .all(db)
            .await?)
    }
}
