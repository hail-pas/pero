//! Preview and commit use the same policy transaction. Never suspend a
//! shared identity merely to move it between groups.
use crate::{
    db::enums::UserStatus,
    service::{
        ManagementError as Error,
        accounts::{account_security, user},
        administration::permissions::{self, Actor},
        authentication::security::execute,
        organizations::tenant,
    },
    state::app::AppState,
};
use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

const PREVIEW_TTL: i64 = 300;
const STALE: Error = Error::Invalid("access_preview_changed");

#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Change {
    offboard: bool,
    add_group: Option<Uuid>,
    remove_groups: Vec<Uuid>,
    remove_direct: Vec<Uuid>,
    leave: Vec<Uuid>,
    revoke_sessions: bool,
    reason: String,
    #[serde(skip_serializing)]
    confirmation: String,
    #[serde(skip_serializing)]
    preview_digest: String,
}

pub(crate) async fn snapshot(
    db: &impl ConnectionTrait,
    user: Uuid,
    idle: u64,
) -> Result<Value, Error> {
    let row = db
        .query_one_raw(crate::db::pg(
            include_str!("lifecycle.sql"),
            [user.into(), (idle as f64).into()],
        ))
        .await?
        .ok_or(Error::Invalid("not_found"))?;
    Ok(row.try_get("", "snapshot")?)
}

pub(crate) async fn change(
    state: &AppState,
    actor: &Actor,
    user: Uuid,
    mut input: Change,
) -> Result<Value, Error> {
    let by = actor.session.user_id;
    if user == by {
        return Err(Error::Invalid("cannot_modify_self"));
    }
    let edits = input.remove_groups.len()
        + input.leave.len()
        + input.remove_direct.len()
        + usize::from(input.add_group.is_some())
        + usize::from(input.revoke_sessions);
    if input.reason.trim().is_empty()
        || input.reason.chars().count() > 500
        || input.offboard != (edits == 0)
        || edits > 100
        || input
            .add_group
            .is_some_and(|g| input.remove_groups.contains(&g))
    {
        return Err(Error::Invalid("invalid_request"));
    }
    let preview = input.preview_digest.is_empty();
    let deadline = if preview {
        OffsetDateTime::now_utc().unix_timestamp() + PREVIEW_TTL
    } else {
        input
            .preview_digest
            .split_once('.')
            .and_then(|(value, _)| value.parse::<i64>().ok())
            .filter(|end| *end > OffsetDateTime::now_utc().unix_timestamp())
            .ok_or(STALE)?
    };
    let txn = state.db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    account_security::lock_sources(&txn, user).await?;
    let account = user::lock_user(&txn, user).await?;
    let revision = account.updated_at.unix_timestamp_nanos();
    execute(
        &txn,
        "SELECT t.id FROM tenants t JOIN tenant_members m ON m.tenant_id=t.id
        WHERE m.user_id=$1 AND m.status='active' AND t.kind='organization' AND t.status<>'deleted'
        ORDER BY t.id FOR UPDATE OF t",
        vec![user.into()],
    )
    .await?;
    let idle = state.config.sso.session_idle_ttl_seconds;
    let before = snapshot(&txn, user, idle).await?;
    if input.offboard {
        if !preview && input.confirmation != account.username {
            return Err(Error::Invalid("confirmation_mismatch"));
        }
        user::apply_status(&txn, account, UserStatus::Disabled).await?;
        account_security::remove_all_sources(&txn, user).await?;
        for sql in [
            "DELETE FROM admin_roles WHERE user_id=$1",
            "UPDATE tenant_members m SET status='removed',auth_version=m.auth_version+1,updated_at=now()
                FROM tenants t WHERE t.id=m.tenant_id AND t.kind='organization' AND m.user_id=$1 AND m.status='active'",
        ] {
            execute(&txn, sql, vec![user.into()]).await?;
        }
    } else {
        if account.status != UserStatus::Active {
            return Err(Error::Invalid("forbidden"));
        }
        crate::service::admission::access_group::reassign(
            &txn,
            by,
            user,
            input.add_group,
            &input.remove_groups,
            &input.remove_direct,
        )
        .await?;
        if !input.leave.is_empty() {
            input.leave.sort_unstable();
            input.leave.dedup();
            tenant::ensure_successors(&txn, user, Some(&input.leave)).await?;
            tenant::remove_memberships(&txn, &input.leave, user).await?;
        }
        if input.revoke_sessions {
            crate::service::authentication::session::SessionService::revoke_all_login_state_for_user_in_db(
                &txn,
                user,
                "access_transfer",
            )
            .await?;
        }
    }
    let after = snapshot(&txn, user, idle).await?;
    let signature = pero_utils::crypto::hmac_sha256(
        &serde_json::to_vec(&(
            "lifecycle",
            actor.session.id,
            user,
            revision,
            deadline,
            &input,
            &before,
            &after,
        ))
        .expect("serializable lifecycle preview"),
        state
            .config
            .sso
            .cookie_signing_secret
            .expose_secret()
            .as_bytes(),
    );
    let digest = format!("{deadline}.{signature}");
    if preview {
        txn.rollback().await?;
        return Ok(json!({"baseline":before,"proposed":after,"preview_digest":digest}));
    }
    if !pero_utils::crypto::constant_time_eq(digest.as_bytes(), input.preview_digest.as_bytes()) {
        return Err(STALE);
    }
    let action = if input.offboard {
        "user.offboard"
    } else {
        "user.transfer"
    };
    execute(
        &txn,
        "INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status,details)
         SELECT id,username,$2,$3,'success',200,$4 FROM users WHERE id=$1",
        vec![by.into(), action.into(), user.to_string().into(),
            json!({"change":input,"before":before,"after":after}).into()],
    ).await?;
    // Large transfers can wait on grants and outbox writes past a proof's lifetime.
    permissions::require_actor_session(&txn, actor).await?;
    if deadline <= OffsetDateTime::now_utc().unix_timestamp() {
        return Err(STALE);
    }
    txn.commit().await?;
    Ok(json!({"id":user}))
}
