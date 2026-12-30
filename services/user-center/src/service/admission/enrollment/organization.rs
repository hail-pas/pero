//! An email link proves control of a mailbox, never of an existing account.
//! The platform enrollment flow owns verification, approval and account setup.
use super::{ContactChannel, Enrollment, Error, delivery, invalid};
use crate::{
    service::{administration::admin, organizations::tenant},
    state::app::AppState,
};
use sea_orm::{ConnectionTrait, FromQueryResult, TransactionTrait};
use uuid::Uuid;

pub(super) async fn check_sponsor<C: ConnectionTrait>(
    db: &C,
    row: &Enrollment,
) -> Result<(), Error> {
    db.query_one_raw(crate::db::pg("SELECT 1 FROM tenant_members m JOIN tenants t ON t.id=m.tenant_id JOIN users u ON u.id=m.user_id
         WHERE t.id=$1 AND t.kind='organization' AND t.status='active' AND m.user_id=$2
           AND m.status='active' AND u.status='active' AND u.deleted_at IS NULL
           AND (m.role='owner' OR (m.role='admin' AND $3='member'))",
        [row.tenant_id.into(),row.invited_by.into(),row.organization_role.clone().into()]))
        .await?.ok_or_else(invalid)?;
    Ok(())
}

pub(crate) async fn invite<'a>(
    state: &AppState,
    actor: tenant::Actor<'_>,
    tenant: Uuid,
    addresses: impl Iterator<Item = &'a str>,
    role: &str,
) -> Result<(), Error> {
    let emails = addresses
        .take(11)
        .map(super::email)
        .collect::<Result<Vec<_>, _>>()?;
    if !(1..=10).contains(&emails.len()) || !matches!(role, "admin" | "member") {
        return Err(Error::Invalid("invalid_request"));
    }
    if emails
        .iter()
        .enumerate()
        .any(|(i, email)| emails[..i].contains(email))
    {
        return Err(Error::Invalid("enrollment_invitation_exists"));
    }
    // Preflight before spending recipient quotas. Never hold tenant locks
    // across a batch of Redis calls. Check all authority again at commit.
    let sender = actor.user_id();
    let space = tenant::governance(&state.db, sender, tenant).await?;
    if role == "admin" && space.role != "owner" {
        return Err(Error::Invalid("forbidden"));
    }
    if space.status != "active" {
        return Err(Error::Invalid("tenant_disabled"));
    }
    delivery::require_notification_channel(state, "email")?;
    let policy = super::policy(&state.db, None).await?;
    for email in &emails {
        super::policy::eligible(&policy, Some(email), true, false).map_err(Error::Invalid)?;
    }
    for email in &emails {
        tenant::limit_invitation(
            state,
            pero_cache_redis::rate_limit_key::rl_tenant_invite_actor.key(&sender.to_string())?,
            10,
        )
        .await?;
        delivery::limit_contact(state, email, true).await?;
    }
    let txn = state.db.begin().await?;
    admin::read_lock_policy(&txn).await?;
    let (sender, client, _) = tenant::invitation_authority(&txn, actor, tenant, role).await?;
    let current = super::policy(&txn, None).await?;
    if current.version != policy.version || current.emergency_stop {
        return Err(Error::Invalid("policy_conflict"));
    }
    let expiry = time::OffsetDateTime::now_utc() + time::Duration::hours(72);
    super::execute(
        &txn,
        "UPDATE enrollments SET status='expired' WHERE tenant_id=$1 AND organization_role IS NOT NULL
           AND email=ANY($2::citext[]) AND status IN ('pending_verification','pending_approval','ready')
           AND expires_at<=statement_timestamp()",
        vec![tenant.into(), emails.clone().into()],
    ).await?;
    for email in emails {
        let id = Uuid::now_v7();
        let token = pero_utils::crypto::generate_token();
        // Do not disclose whether an address is registered, or replace a
        // pending admin invitation with a lower-privilege member invitation.
        let created = txn.execute_raw(crate::db::pg(
            "INSERT INTO enrollments(id,tenant_id,organization_role,email,invitation,invited_by,
                                     invited_account,client_id,token_hash,expires_at)
             VALUES($1,$2,$3,$4::citext,true,$5,(SELECT id FROM users WHERE email=$4::citext AND deleted_at IS NULL FOR SHARE),$6,$7,$8)
             ON CONFLICT DO NOTHING",
            [id.into(), tenant.into(), role.into(), email.clone().into(), sender.into(), client.into(),
                pero_utils::crypto::sha256_hex(&token).into(), expiry.into()],
        )).await?;
        if created.rows_affected() != 1 {
            return Err(Error::Invalid("enrollment_invitation_exists"));
        }
        delivery::enqueue_delivery(
            &txn,
            state,
            id,
            (ContactChannel::Email, &email),
            &token,
            expiry,
            true,
        )
        .await?;
        tenant::audit(
            &txn,
            sender,
            "tenant.email_invitation.created",
            &format!("{tenant}/{id}"),
        )
        .await?;
    }
    txn.commit().await?;
    Ok(())
}

#[derive(serde::Serialize, FromQueryResult)]
pub(crate) struct Invitation {
    id: Uuid,
    address: String,
    role: String,
    status: String,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: time::OffsetDateTime,
    #[serde(skip)]
    total: i64,
}

pub(crate) async fn list<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    tenant: Uuid,
    page: u64,
) -> Result<(Vec<Invitation>, u64), Error> {
    let size = crate::config::DASHBOARD_PAGE_SIZE;
    let mut rows = Invitation::find_by_statement(crate::db::pg(
        "SELECT e.id,e.email::text AS address,e.organization_role AS role,e.expires_at,
                count(*) OVER() AS total,
                CASE WHEN e.expires_at<=statement_timestamp()
                       AND e.status IN ('pending_verification','pending_approval','ready')
                     THEN 'expired' ELSE e.status END AS status
         FROM enrollments e JOIN tenant_members m ON m.tenant_id=e.tenant_id
           AND m.user_id=$1 AND m.status='active'
         WHERE e.tenant_id=$2 AND e.organization_role IS NOT NULL
            AND (m.role='owner' OR (m.role='admin' AND e.organization_role='member'))
         ORDER BY e.created_at DESC,e.id DESC LIMIT $3 OFFSET $4",
        [
            user.into(),
            tenant.into(),
            (size as i64).into(),
            (((page - 1) * size) as i64).into(),
        ],
    ))
    .all(db)
    .await?;
    let pages = rows.first().map_or(0, |r| (r.total as u64).div_ceil(size));
    for row in &mut rows {
        row.address = ContactChannel::Email.mask(&row.address);
    }
    Ok((rows, pages))
}

async fn manageable(
    db: &impl ConnectionTrait,
    user: Uuid,
    tenant: Uuid,
    id: Uuid,
) -> Result<Enrollment, Error> {
    Enrollment::find_by_statement(crate::db::pg("SELECT e.* FROM enrollments e JOIN tenant_members m ON m.tenant_id=e.tenant_id
         WHERE e.id=$3 AND e.tenant_id=$2 AND e.organization_role IS NOT NULL
           AND m.user_id=$1 AND m.status='active'
           AND (m.role='owner' OR (m.role='admin' AND e.organization_role='member'))
           AND e.status IN ('pending_verification','pending_approval','ready') AND e.expires_at>statement_timestamp()
         FOR UPDATE OF e",
        [user.into(),tenant.into(),id.into()])).one(db).await?.ok_or_else(invalid)
}

pub(crate) async fn manage(
    state: &AppState,
    actor: tenant::Actor<'_>,
    tenant: Uuid,
    id: Uuid,
    action: &str,
) -> Result<(), Error> {
    if action == "resend" {
        // Keep recipient quotas separate from self-registration. Recheck
        // authority and cooldown under lock after the Redis round trip.
        let row = manageable(&state.db, actor.user_id(), tenant, id).await?;
        delivery::check_redelivery(&state.db, &row).await?;
        delivery::limit_contact(state, row.email.as_deref().ok_or_else(invalid)?, true).await?;
    }
    let txn = state.db.begin().await?;
    admin::lock_policy(&txn).await?;
    let user = actor.authorize(&txn, Some(tenant)).await?.id;
    let row = manageable(&txn, user, tenant, id).await?;
    match action {
        "revoke" => super::revoke(&txn, &row).await?,
        "resend" => delivery::redeliver(&txn, state, &row, false).await?,
        _ => return Err(Error::Invalid("invalid_request")),
    }
    tenant::audit(
        &txn,
        user,
        &format!("tenant.email_invitation.{action}"),
        &format!("{tenant}/{id}"),
    )
    .await?;
    txn.commit().await?;
    Ok(())
}
