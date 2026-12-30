//! Platform groups only distribute access to ordinary applications.
use crate::service::{
    ManagementError as Error,
    administration::permissions::{self, Actor},
    admission::access,
    authentication::security::execute,
};
use sea_orm::{ConnectionTrait, DatabaseConnection, DatabaseTransaction, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Deserialize, Serialize, Default)]
#[serde(default)]
pub struct Change {
    pub action: String,
    pub code: String,
    pub name: String,
    pub description: String,
    pub revision: i64,
    pub ids: Vec<Uuid>,
    pub expires_at: String,
    pub reason: String,
    pub confirmation: String,
    #[serde(skip_serializing)]
    pub preview_digest: String,
}

pub async fn change(
    db: &DatabaseConnection,
    actor: &Actor,
    id: Option<Uuid>,
    mut form: Change,
) -> Result<Value, Error> {
    let txn = db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    let by = actor.session.user_id;
    let group = id.unwrap_or_else(Uuid::now_v7);
    let action = form.action.as_str();
    let enabled = if id.is_some() {
        let current = txn
            .query_one_raw(crate::db::pg(
                "SELECT revision,code::text,status::text FROM access_groups WHERE id=$1 FOR UPDATE",
                [group.into()],
            ))
            .await?
            .ok_or(Error::Invalid("not_found"))?;
        if current.try_get::<i64>("", "revision")? != form.revision {
            return Err(Error::Invalid("group_revision_conflict"));
        }
        let enabled = current.try_get::<String>("", "status")? == "active";
        if action == "delete"
            && (enabled || current.try_get::<String>("", "code")? != form.confirmation)
        {
            return Err(Error::Invalid("confirmation_mismatch"));
        }
        enabled
    } else if action == "create" {
        false
    } else {
        return Err(Error::Invalid("invalid_request"));
    };
    if matches!(action, "create" | "edit")
        && (!(1..=100).contains(&form.name.trim().chars().count())
            || form.description.chars().count() > 500)
    {
        return Err(Error::Invalid("invalid_request"));
    }
    let mut details = json!({"revision":form.revision});
    match action {
        "create" if id.is_none() => {
            if form.code.is_empty()
                || form.code.len() > 64
                || !form
                    .code
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
            {
                return Err(Error::Invalid("invalid_group_code"));
            }
            let result = txn
                .execute_raw(crate::db::pg(
                    "INSERT INTO access_groups(id,code,name,description,created_by)
                     VALUES($1,$2,$3,$4,$5) ON CONFLICT(code) DO NOTHING",
                    [
                        group.into(),
                        form.code.into(),
                        form.name.trim().into(),
                        form.description.trim().into(),
                        by.into(),
                    ],
                ))
                .await?;
            if result.rows_affected() == 0 {
                return Err(Error::Invalid("code_exists"));
            }
        }
        "edit" => {
            execute(
                &txn,
                "UPDATE access_groups SET name=$2,description=$3 WHERE id=$1",
                vec![
                    group.into(),
                    form.name.trim().into(),
                    form.description.trim().into(),
                ],
            )
            .await?
        }
        "delete" => {
            execute(
                &txn,
                "DELETE FROM access_groups WHERE id=$1",
                vec![group.into()],
            )
            .await?
        }
        _ => {
            form.ids.sort_unstable();
            form.ids.dedup();
            let affected = apply_assignments(&txn, group, enabled, by, &form).await?;
            // The source rows have changed, but the effective grants still hold the old state.
            let before = affected.snapshot(&txn).await?;
            affected.reconcile(&txn).await?;
            let after = affected.snapshot(&txn).await?;
            // Issuing an invitation does not change the group's membership revision.
            let revoked = if action == "disable" {
                revoke_invitations(&txn, group).await?
            } else {
                Vec::new()
            };
            let hash = pero_utils::crypto::sha256_hex(
                &json!([group, by, form, before, after, revoked]).to_string(),
            );
            if form.preview_digest.is_empty() {
                txn.rollback().await?;
                return Ok(json!({
                    "before": before, "after": after, "preview_digest": hash,
                    "revoked_invitations": revoked.len()
                }));
            }
            if hash != form.preview_digest {
                return Err(Error::Invalid("access_preview_changed"));
            }
            details = json!({
                "reason": form.reason.trim(), "targets": form.ids, "expires_at": form.expires_at,
                "pairs": affected.pairs(), "revoked_invitations": revoked.len()
            });
        }
    }
    record_change(&txn, group, by, action, details).await?;
    txn.commit().await?;
    Ok(json!({"id":group}))
}

async fn revoke_invitations(txn: &DatabaseTransaction, group: Uuid) -> Result<Vec<Uuid>, Error> {
    let row = txn
        .query_one_raw(crate::db::pg(
            "WITH revoked AS (
                UPDATE enrollments SET status='revoked'
                WHERE group_id=$1 AND status IN ('pending_verification','ready')
                  AND expires_at>statement_timestamp() RETURNING id
             ), cancelled AS (
                DELETE FROM notification_outbox o USING revoked r WHERE o.enrollment_id=r.id
             )
             SELECT ARRAY(SELECT id FROM revoked ORDER BY id) AS ids",
            [group.into()],
        ))
        .await?
        .expect("array result");
    Ok(row.try_get("", "ids")?)
}

async fn record_change(
    txn: &DatabaseTransaction,
    group: Uuid,
    by: Uuid,
    action: &str,
    details: Value,
) -> Result<(), Error> {
    if !matches!(action, "create" | "delete") {
        execute(
            txn,
            "UPDATE access_groups SET revision=revision+1,updated_at=now() WHERE id=$1",
            vec![group.into()],
        )
        .await?;
    }
    execute(txn,
        "INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status,details)
         SELECT id,username,$2,$3,'success',200,$4 FROM users WHERE id=$1",
        vec![by.into(),format!("group.{action}").into(),group.to_string().into(),details.into()]
    ).await?;
    Ok(())
}

pub(in crate::service) async fn require_active(
    txn: &DatabaseTransaction,
    group: Uuid,
) -> Result<(), Error> {
    txn.query_one_raw(crate::db::pg(
        "SELECT id FROM access_groups WHERE id=$1 AND status='active'",
        [group.into()],
    ))
    .await?
    .ok_or(Error::Invalid("enrollment_unavailable"))?;
    Ok(())
}

// The enrollment transaction holds the policy lock. Only a newly created account joins here.
pub(in crate::service) async fn add_invitee(
    txn: &DatabaseTransaction,
    group: Uuid,
    user: Uuid,
    inviter: Uuid,
    enrollment: Uuid,
) -> Result<(), Error> {
    require_active(txn, group).await?;
    let form = Change {
        action: "add_member".into(),
        ids: vec![user],
        ..Default::default()
    };
    let affected = apply_assignments(txn, group, true, inviter, &form).await?;
    affected.reconcile(txn).await?;
    record_change(
        txn,
        group,
        inviter,
        &form.action,
        json!({"targets":form.ids,"enrollment_id":enrollment,"pairs":affected.pairs()}),
    )
    .await
}

/// Change several sources before reconciling each affected app once. Losing
/// one group during a transfer must not terminate a still-authorized session.
pub(in crate::service) async fn reassign(
    txn: &DatabaseTransaction,
    by: Uuid,
    user: Uuid,
    add: Option<Uuid>,
    remove: &[Uuid],
    direct: &[Uuid],
) -> Result<(), Error> {
    let mut apps = direct.to_vec();
    if !remove.is_empty() {
        // One round trip under the global policy lock, regardless of group count.
        let removed = txn.query_one_raw(crate::db::pg("WITH removed AS (
                 DELETE FROM access_group_members WHERE group_id=ANY($1) AND user_id=$2 RETURNING group_id
             ), changed AS (
                 UPDATE access_groups SET revision=revision+1,updated_at=now()
                 WHERE id IN (SELECT group_id FROM removed) RETURNING id,status
             ), logged AS (
                 INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status,details)
                 SELECT u.id,u.username,'group.remove_member',g.id::text,'success',200,
                     jsonb_build_object('targets',jsonb_build_array($2::uuid))
                 FROM changed g JOIN users u ON u.id=$3
             )
             SELECT (SELECT count(*) FROM changed) AS total,
                 ARRAY(SELECT DISTINCT a.app_id FROM changed g JOIN access_group_apps a ON a.group_id=g.id
                       WHERE g.status='active' AND (a.expires_at IS NULL OR a.expires_at>statement_timestamp())) AS apps",
            [remove.to_vec().into(),user.into(),by.into()],
        )).await?.expect("aggregate row");
        if removed.try_get::<i64>("", "total")? != remove.len() as i64 {
            return Err(Error::Invalid("group_relation_conflict"));
        }
        apps.extend(removed.try_get::<Vec<Uuid>>("", "apps")?);
    }
    if let Some(group) = add {
        require_active(txn, group).await?;
        let change = Change {
            action: "add_member".into(),
            ids: vec![user],
            ..Default::default()
        };
        let affected = apply_assignments(txn, group, true, by, &change).await?;
        apps.extend(affected.apps);
        record_change(txn, group, by, &change.action, json!({"targets":[user]})).await?;
    }
    apps.sort_unstable();
    apps.dedup();
    if apps.len() > 1000 {
        return Err(Error::Invalid("group_too_large"));
    }
    if !direct.is_empty() {
        let result = txn
            .execute_raw(crate::db::pg(
                "UPDATE user_app_access g
                 SET direct_source=NULL,direct_granted_at=NULL,direct_expires_at=NULL
                 FROM apps a WHERE g.app_id=a.id AND NOT a.system AND g.user_id=$1 AND g.app_id=ANY($2)
                 AND g.direct_source IS NOT NULL AND g.status='active'
                 AND (g.direct_expires_at IS NULL OR g.direct_expires_at>statement_timestamp())",
                [user.into(), direct.to_vec().into()],
            ))
            .await?;
        if result.rows_affected() != direct.len() as u64 {
            return Err(Error::Invalid("access_revision_conflict"));
        }
    }
    Affected {
        users: vec![user],
        apps,
    }
    .reconcile(txn)
    .await
}

#[derive(Default)]
struct Affected {
    users: Vec<Uuid>,
    apps: Vec<Uuid>,
}

impl Affected {
    fn pairs(&self) -> usize {
        self.users.len() * self.apps.len()
    }

    async fn snapshot(&self, txn: &DatabaseTransaction) -> Result<Value, Error> {
        if self.pairs() == 0 {
            return Ok(json!([]));
        }
        let row = txn
            .query_one_raw(crate::db::pg(
                "SELECT coalesce(jsonb_agg(jsonb_build_object(
                    'user_id',u.id,'app_id',a.id,'username',u.username,'app',a.name,
                    'admin',r.role IS NOT NULL,
                    'origin',CASE WHEN v.status='disabled' AND v.admission_origin<>'none'
                                  THEN 'blocked' ELSE coalesce(v.admission_origin,'none') END,
                    'until',v.explicit_until,'revision',v.access_revision
                 ) ORDER BY a.id,u.id),'[]') AS impact
                 FROM users u CROSS JOIN apps a LEFT JOIN admin_roles r ON r.user_id=u.id
                 LEFT JOIN effective_user_app_access v ON v.user_id=u.id AND v.app_id=a.id
                 WHERE a.id=ANY($1) AND u.id=ANY($2) AND u.deleted_at IS NULL",
                [self.apps.clone().into(), self.users.clone().into()],
            ))
            .await?
            .expect("aggregate row");
        Ok(row.try_get("", "impact")?)
    }

    async fn reconcile(&self, txn: &DatabaseTransaction) -> Result<(), Error> {
        if self.pairs() > 0 {
            execute(
                txn,
                "SELECT pero_reconcile_access(u,a)
                 FROM unnest($1::uuid[]) a CROSS JOIN unnest($2::uuid[]) u ORDER BY a,u",
                vec![self.apps.clone().into(), self.users.clone().into()],
            )
            .await?;
        }
        Ok(())
    }
}

async fn apply_assignments(
    txn: &DatabaseTransaction,
    group: Uuid,
    enabled: bool,
    by: Uuid,
    form: &Change,
) -> Result<Affected, Error> {
    let action = form.action.as_str();
    if form.reason.chars().count() > 500 {
        return Err(Error::Invalid("invalid_request"));
    }
    let ids = &form.ids;
    let end = access::deadline(&form.expires_at)?;
    let (op, kind) = match action.split_once('_') {
        None if matches!(action, "enable" | "disable") => {
            if enabled == (action == "enable") {
                return Err(Error::Invalid("group_revision_conflict"));
            }
            (action, "group")
        }
        Some((op @ ("add" | "remove" | "term"), kind @ ("member" | "app")))
            if (1..=1000).contains(&ids.len()) =>
        {
            (op, kind)
        }
        _ => return Err(Error::Invalid("invalid_request")),
    };
    let row = txn
        .query_one_raw(crate::db::pg("SELECT ARRAY(SELECT user_id FROM access_group_members WHERE group_id=$1 AND $2<>'member'
                     AND (expires_at IS NULL OR expires_at>statement_timestamp())) AS users,
                 ARRAY(SELECT app_id FROM access_group_apps WHERE group_id=$1 AND $2<>'app'
                     AND (expires_at IS NULL OR expires_at>statement_timestamp())) AS apps,
                 (SELECT emergency_stop FROM registration_policies WHERE app_id IS NULL) AS paused",
            [group.into(), kind.into()],
        ))
        .await?
        .unwrap();
    let apps: Vec<Uuid> = if kind == "app" {
        ids.clone()
    } else {
        row.try_get("", "apps")?
    };
    let paused: bool = row.try_get("", "paused")?;
    let expanding = matches!(op, "enable" | "add");
    if expanding && paused {
        return Err(Error::Invalid("registration_closed"));
    }
    let checked = txn.query_one_raw(crate::db::pg("SELECT count(*) AS total, count(*) FILTER (WHERE status='disabled') AS disabled
         FROM (SELECT status FROM apps WHERE id=ANY($1) AND NOT system ORDER BY id FOR SHARE) locked",
        [apps.clone().into()],
    )).await?.expect("aggregate row");
    let disabled = checked.try_get::<i64>("", "disabled")? > 0;
    if checked.try_get::<i64>("", "total")? != apps.len() as i64 || (expanding && disabled) {
        return Err(Error::Invalid("invalid_app_id"));
    }
    if op == "add" && kind == "member" {
        let valid = txn
            .query_all_raw(crate::db::pg(
                "SELECT id FROM users WHERE id=ANY($1) AND deleted_at IS NULL AND status='active'",
                [ids.clone().into()],
            ))
            .await?;
        if valid.len() != ids.len() {
            return Err(Error::Invalid("not_found"));
        }
    }
    if kind == "group" {
        execute(txn,"UPDATE access_groups SET status=CASE WHEN $2 THEN 'active' ELSE 'disabled' END::common_status WHERE id=$1",vec![group.into(),(op=="enable").into()]).await?;
    } else {
        let (table, col) = if kind == "member" {
            ("access_group_members", "user_id")
        } else {
            ("access_group_apps", "app_id")
        };
        let mut params = vec![group.into(), ids.clone().into()];
        let sql = match op {
            "add" => {
                params.extend([by.into(), end.into()]);
                format!("INSERT INTO {table}(group_id,{col},granted_by,expires_at) SELECT $1,id,$3,$4 FROM unnest($2::uuid[]) id
                            ON CONFLICT(group_id,{col}) DO UPDATE SET granted_at=statement_timestamp(),granted_by=$3,expires_at=$4 WHERE {table}.expires_at<=statement_timestamp()")
            }
            "term" => {
                // Like direct grants, a suspended application permits shortening only.
                params.extend([end.into(), (paused || disabled).into()]);
                format!("UPDATE {table} SET expires_at=$3 WHERE group_id=$1 AND {col}=ANY($2)
                            AND (expires_at IS NULL OR expires_at>statement_timestamp())
                            AND (NOT $4 OR ($3 IS NOT NULL AND (expires_at IS NULL OR $3<=expires_at)))")
            }
            _ => format!("DELETE FROM {table} WHERE group_id=$1 AND {col}=ANY($2)"),
        };
        if txn
            .execute_raw(crate::db::pg(sql, params))
            .await?
            .rows_affected()
            != ids.len() as u64
        {
            return Err(Error::Invalid("group_relation_conflict"));
        }
    }
    // Count all stored assignments for the size limit, including renewable expired rows.
    if op == "add" {
        let size = txn.query_one_raw(crate::db::pg(
            "SELECT greatest(1,(SELECT count(*) FROM access_group_members WHERE group_id=$1)) *
                    greatest(1,(SELECT count(*) FROM access_group_apps WHERE group_id=$1)) AS pairs",
            [group.into()])).await?.unwrap();
        if size.try_get::<i64>("", "pairs")? > 1000 {
            return Err(Error::Invalid("group_too_large"));
        }
    }
    // Editing a disabled group must not change existing grants or their revisions.
    if !enabled && op != "enable" {
        return Ok(Affected::default());
    }
    let users = if kind == "member" {
        ids.clone()
    } else {
        row.try_get("", "users")?
    };
    Ok(Affected { users, apps })
}
