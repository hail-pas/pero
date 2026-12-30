//! Reconciliation produces new hints, never snapshots or replayed logout tokens.
use crate::service::{
    ManagementError,
    administration::permissions,
    messaging::{
        account_sync::MEMBERSHIP_SOURCE,
        delivery::{Queue, SYNC_CLIENT},
    },
};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DbBackend, DbErr, FromQueryResult, Statement,
    TransactionTrait,
};
use serde::Serialize;
use uuid::Uuid;

const BATCH: i64 = 10;
const PENDING_LIMIT: i64 = 40;

#[derive(Serialize, FromQueryResult)]
pub(crate) struct Preview {
    client_id: Uuid,
    revision: i64,
    enabled: bool,
    accounts: Option<i64>,
    memberships: Option<i64>,
    latest: Option<serde_json::Value>,
}

pub(crate) async fn preview(
    db: &DatabaseConnection,
    identifier: String,
    progress: bool,
) -> Result<Preview, ManagementError> {
    let sql = format!(
        "SELECT c.id AS client_id,c.sync_revision AS revision,({SYNC_CLIENT}) AS enabled,
                CASE WHEN NOT $2 THEN (SELECT count(*) FROM user_app_access WHERE app_id=c.app_id) END AS accounts,
                CASE WHEN NOT $2 THEN (SELECT count(*) FROM tenant_app_history h
                    WHERE h.app_id=c.app_id AND EXISTS ({MEMBERSHIP_SOURCE})) END AS memberships,
                (SELECT jsonb_build_object('id',id,'status',status,'accounts',accounts,'memberships',memberships,
                         'created_at',created_at,'updated_at',updated_at)
                 FROM account_resync_jobs WHERE client_id=c.id ORDER BY created_at DESC,id DESC LIMIT 1) AS latest
         FROM oauth_clients c JOIN apps app ON app.id=c.app_id WHERE c.identifier=$1"
    );
    Preview::find_by_statement(crate::db::pg(sql, [identifier.into(), progress.into()]))
        .one(db)
        .await?
        .ok_or(ManagementError::Invalid("resync_unavailable"))
}

pub(crate) async fn request(
    db: &DatabaseConnection,
    actor: &permissions::Actor,
    client: Uuid,
    id: Uuid,
    revision: i64,
) -> Result<(), ManagementError> {
    let txn = db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    let sql = format!(
        "SELECT c.id FROM oauth_clients c JOIN apps app ON app.id=c.app_id
        WHERE c.id=$1 AND c.sync_revision=$2 AND {SYNC_CLIENT} FOR SHARE OF c"
    );
    if txn
        .query_one_raw(crate::db::pg(sql, [client.into(), revision.into()]))
        .await?
        .is_none()
    {
        return Err(ManagementError::Invalid("resync_unavailable"));
    }
    let args = [id.into(), client.into(), revision.into()];
    let inserted = txn
        .execute_raw(crate::db::pg("INSERT INTO account_resync_jobs(id,client_id,revision) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
            args.clone(),
        ))
        .await?;
    if inserted.rows_affected() == 0
        && txn
            .query_one_raw(crate::db::pg(
                "SELECT 1 FROM account_resync_jobs WHERE id=$1 AND client_id=$2 AND revision=$3",
                args,
            ))
            .await?
            .is_none()
    {
        return Err(ManagementError::Invalid("resync_conflict"));
    }
    txn.commit().await?;
    Ok(())
}

#[derive(FromQueryResult)]
struct Batch {
    id: Uuid,
    client_id: Uuid,
    app_id: Uuid,
    valid: bool,
    members: bool,
    after_user: Option<Uuid>,
    after_tenant: Option<Uuid>,
    pending: i64,
}

/// Claim at most one client per tick. Configuration changes take the same
/// client lock before touching jobs. A crash rolls back both inserts and cursor.
pub async fn advance(db: &DatabaseConnection) -> Result<(), DbErr> {
    let txn = db.begin().await?;
    let Some(candidate) = txn
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT j.id FROM account_resync_jobs j JOIN oauth_clients c ON c.id=j.client_id
             WHERE j.finished_at IS NULL ORDER BY j.updated_at,j.id
             LIMIT 1 FOR NO KEY UPDATE OF c SKIP LOCKED",
        ))
        .await?
    else {
        return txn.commit().await;
    };
    let id: Uuid = candidate.try_get("", "id")?;
    let pending = Queue::Sync.pending();
    let sql = format!(
        "SELECT j.id,c.id AS client_id,c.app_id,
                ({SYNC_CLIENT} AND j.revision=c.sync_revision) AS valid,
                j.status='memberships' AS members,j.after_user,j.after_tenant,
                (SELECT count(*) FROM (
                    SELECT 1 FROM account_sync_deliveries d
                    WHERE d.client_id=c.id AND d.resync_id IS NOT NULL AND {pending}
                    LIMIT {PENDING_LIMIT}
                ) backlog) AS pending
         FROM account_resync_jobs j
         JOIN oauth_clients c ON c.id=j.client_id JOIN apps app ON app.id=c.app_id
         WHERE j.id=$1 AND j.finished_at IS NULL FOR UPDATE OF j"
    );
    let Some(batch) = Batch::find_by_statement(crate::db::pg(sql, [id.into()]))
        .one(&txn)
        .await?
    else {
        return txn.commit().await;
    };
    if !batch.valid {
        txn.execute_raw(crate::db::pg("UPDATE account_resync_jobs SET status='cancelled',finished_at=now(),updated_at=now() WHERE id=$1",
            [id.into()],
        ))
        .await?;
    } else {
        txn.execute_raw(batch.enqueue()).await?;
    }
    txn.commit().await
}

impl Batch {
    fn enqueue(self) -> Statement {
        let limit = BATCH.min(PENDING_LIMIT - self.pending);
        let mut args = vec![self.id.into(), self.client_id.into(), self.app_id.into()];
        let (source, kind, counter, next) = if self.members {
            let cursor = if let (Some(tenant), Some(user)) = (self.after_tenant, self.after_user) {
                args.push(tenant.into());
                args.push(user.into());
                "AND (tenant_id,user_id)>($4,$5)"
            } else {
                ""
            };
            (
                format!(
                    "SELECT user_id,tenant_id FROM tenant_app_history h
                     WHERE h.app_id=$3 {cursor} AND ({MEMBERSHIP_SOURCE}) ORDER BY tenant_id,user_id"
                ),
                "tenant.membership.changed",
                "memberships",
                "completed",
            )
        } else {
            let cursor = if let Some(user) = self.after_user {
                args.push(user.into());
                "AND user_id>$4"
            } else {
                ""
            };
            (
                format!(
                    "SELECT user_id,NULL::uuid AS tenant_id FROM user_app_access WHERE app_id=$3 {cursor} ORDER BY user_id"
                ),
                "sync.requested",
                "accounts",
                "memberships",
            )
        };
        // Probe one extra key even at zero capacity. A full queue may have
        // finished generation; otherwise keep the last *inserted* cursor.
        let lookahead = limit + 1;
        let sql = format!(
            "WITH page AS ({source} LIMIT {lookahead}), added AS (
                INSERT INTO account_sync_deliveries(resync_id,client_id,user_id,tenant_id,kind,endpoint)
                SELECT $1,c.id,p.user_id,p.tenant_id,'{kind}',c.account_sync_uri
                FROM page p CROSS JOIN oauth_clients c WHERE c.id=$2
                ORDER BY p.tenant_id,p.user_id LIMIT {limit}
                RETURNING user_id,tenant_id
             ), progress AS (
                SELECT count(*) AS n,(SELECT count(*) FROM page)>{limit} AS more FROM added
             )
             UPDATE account_resync_jobs SET {counter}={counter}+n,updated_at=clock_timestamp(),
                after_user=CASE WHEN more THEN COALESCE(last_key.user_id,after_user) END,
                after_tenant=CASE WHEN more THEN COALESCE(last_key.tenant_id,after_tenant) END,
                status=CASE WHEN more THEN status ELSE '{next}' END,
                finished_at=CASE WHEN NOT more AND status='memberships' THEN now() END
             FROM progress LEFT JOIN (
                SELECT user_id,tenant_id FROM added ORDER BY tenant_id DESC,user_id DESC LIMIT 1
             ) last_key ON true
             WHERE id=$1"
        );
        crate::db::pg(sql, args)
    }
}

pub fn start(db: DatabaseConnection) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if let Err(error) = advance(&db).await {
                tracing::error!(%error,"Account resynchronization batch failed");
            }
        }
    })
}
