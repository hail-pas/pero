//! Organization-owned application requests; only platform administrators approve grants.
use crate::service::ManagementError as Error;
use sea_orm::{ConnectionTrait, DatabaseConnection, DatabaseTransaction, TransactionTrait};
use uuid::Uuid;

pub(in crate::service) async fn lock_restricted_app(
    txn: &DatabaseTransaction,
    app: Uuid,
    require_active: bool,
) -> Result<(), Error> {
    txn.query_one_raw(crate::db::pg(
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
    note: &str,
) -> Result<(), Error> {
    if note.chars().count() > 500 {
        return Err(Error::Invalid("invalid_request"));
    }
    let request = match action {
        "request" | "suggest" => true,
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
    if organization.role != "owner" && action != "suggest" {
        return Err(Error::Invalid("forbidden"));
    }
    if request {
        let granted = txn
            .query_one_raw(crate::db::pg(
                "SELECT 1 FROM tenant_app_grants WHERE tenant_id=$1 AND app_id=$2",
                [tenant.into(), app.into()],
            ))
            .await?
            .is_some();
        if granted {
            return Err(Error::Invalid("already_granted"));
        }
        if action == "suggest" {
            if organization.role == "owner" {
                return Err(Error::Invalid("invalid_request"));
            }
            // The organization lock serializes simultaneous reminders. One
            // notification per owner, app and day, independent of team size.
            crate::service::authentication::security::execute(&txn, "INSERT INTO inbox_messages(user_id,kind,event_id,tenant_id,app_id)
                SELECT m.user_id,'tenant_app_suggested',uuidv7(),$1,$2 FROM tenant_members m
                JOIN users u ON u.id=m.user_id AND u.status='active' AND u.deleted_at IS NULL
                WHERE m.tenant_id=$1 AND m.status='active' AND m.role='owner'
                  AND NOT EXISTS (SELECT 1 FROM tenant_app_requests WHERE tenant_id=$1 AND app_id=$2 AND status='pending')
                  AND NOT EXISTS (SELECT 1 FROM inbox_messages WHERE tenant_id=$1 AND app_id=$2
                    AND kind='tenant_app_suggested' AND created_at>statement_timestamp()-interval '1 day')",
                vec![tenant.into(),app.into()]).await?;
            txn.commit().await?;
            return Ok(());
        }
        let changed = txn
            .execute_raw(crate::db::pg("INSERT INTO tenant_app_requests(tenant_id, app_id, requested_by, status,request_note)
             VALUES ($1, $2, $3, 'pending',$4)
             ON CONFLICT (tenant_id, app_id) DO UPDATE SET status='pending', request_id=EXCLUDED.request_id,
                 requested_by=EXCLUDED.requested_by, reviewed_by=NULL, reviewed_at=NULL,request_note=EXCLUDED.request_note,reason='',
                 created_at=now(), updated_at=now()
             WHERE tenant_app_requests.status <> 'pending'",
                [tenant.into(), app.into(), actor.into(),note.trim().into()],
            ))
            .await?
            .rows_affected();
        if changed == 0 {
            return Ok(());
        }
    } else {
        let request_id = request_id.ok_or(Error::Invalid("invalid_request"))?;
        let updated = txn
            .execute_raw(crate::db::pg(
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
