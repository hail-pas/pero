//! Organization-owned application requests; only platform administrators approve grants.
use super::ManagementError as Error;
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, Statement,
    TransactionTrait,
};
use uuid::Uuid;

pub(super) async fn lock_restricted_app(
    txn: &DatabaseTransaction,
    app: Uuid,
    require_active: bool,
) -> Result<(), Error> {
    txn.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT id FROM apps WHERE id=$1 AND NOT system AND tenant_mode IN ('organization','both')
         AND organization_access='restricted' AND (NOT $2 OR status='active') FOR SHARE",
        [app.into(), require_active.into()],
    ))
    .await?
    .ok_or(Error::Invalid("invalid_app"))?;
    Ok(())
}

pub async fn change(
    db: &DatabaseConnection,
    actor: super::tenant::Actor<'_>,
    tenant: Uuid,
    app: Uuid,
    action: &str,
    request_id: Option<Uuid>,
) -> Result<(), Error> {
    let request = match action {
        "request" => true,
        "withdraw" => false,
        _ => return Err(Error::Invalid("invalid_request")),
    };
    let txn = db.begin().await?;
    // Match approval's app -> tenant lock order and serialize policy changes.
    lock_restricted_app(&txn, app, request).await?;
    let actor = actor.authorize(&txn, Some(tenant)).await?.id;
    let organization = super::tenant::get(&txn, actor, tenant).await?;
    if request && organization.status != "active" {
        return Err(Error::Invalid("not_found"));
    }
    if organization.role != "owner" {
        return Err(Error::Invalid("forbidden"));
    }
    if request {
        let granted = txn
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT 1 FROM tenant_app_grants WHERE tenant_id=$1 AND app_id=$2",
                [tenant.into(), app.into()],
            ))
            .await?
            .is_some();
        if granted {
            return Err(Error::Invalid("already_granted"));
        }
        let changed = txn
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO tenant_app_requests(tenant_id, app_id, requested_by, status)
             VALUES ($1, $2, $3, 'pending')
             ON CONFLICT (tenant_id, app_id) DO UPDATE SET status='pending', request_id=EXCLUDED.request_id,
                 requested_by=EXCLUDED.requested_by, reviewed_by=NULL, reviewed_at=NULL,
                 created_at=now(), updated_at=now()
             WHERE tenant_app_requests.status <> 'pending'",
                [tenant.into(), app.into(), actor.into()],
            ))
            .await?
            .rows_affected();
        if changed == 0 {
            return Ok(());
        }
    } else {
        let request_id = request_id.ok_or(Error::Invalid("invalid_request"))?;
        let updated = txn
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "UPDATE tenant_app_requests SET status='withdrawn', updated_at=now()
             WHERE tenant_id=$1 AND app_id=$2 AND request_id=$3 AND status='pending'",
                [tenant.into(), app.into(), request_id.into()],
            ))
            .await?
            .rows_affected();
        if updated == 0 {
            return Err(Error::Invalid("request_not_pending"));
        }
    }
    super::tenant::audit(
        &txn,
        actor,
        &format!("tenant.app.{action}"),
        &format!("{tenant}/{app}"),
    )
    .await?;
    txn.commit().await?;
    Ok(())
}
