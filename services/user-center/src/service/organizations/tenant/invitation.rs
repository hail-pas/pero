//! Account-bound organization invitations and recipient actions.
use super::{
    Actor, Error, Result, audit, authorize_delegation, can_invite, exec, governance, join_member,
};
use crate::{
    db::entity::users,
    service::{
        accounts::{account_security, contact::ContactChannel},
        administration::admin,
        admission::enrollment,
        messaging::notify,
    },
};
use pero_cache_redis::{
    rate_limit::{RateLimitError, enforce_rate_limit},
    rate_limit_key::{
        rl_tenant_invite_actor, rl_tenant_invite_recipient, rl_tenant_invitee_search,
    },
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    FromQueryResult, QueryFilter, QuerySelect, TransactionTrait,
};
use serde::Serialize;
use uuid::Uuid;

#[derive(FromQueryResult, Serialize)]
pub struct Invitation {
    pub id: Uuid,
    pub username: Option<String>,
    pub role: String,
    pub status: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: time::OffsetDateTime,
}

const INVITATION_STATUS: &str = "CASE
    WHEN i.status = 'pending' AND i.expires_at <= now() THEN 'expired'
    WHEN i.status = 'pending' AND t.status = 'deleted' THEN 'revoked'
    WHEN i.status = 'pending' AND t.status = 'disabled' THEN 'blocked'
    ELSE i.status END";

pub async fn invitations<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    id: Uuid,
) -> Result<Vec<Invitation>> {
    governance(db, user, id).await?;
    Ok(Invitation::find_by_statement(crate::db::pg(
        format!(
            "SELECT i.id,u.username::text,i.role,{INVITATION_STATUS} AS status,i.expires_at
                FROM tenant_invitations i JOIN tenants t ON t.id=i.tenant_id
                LEFT JOIN users u ON u.id=i.invitee_id AND u.deleted_at IS NULL
                WHERE i.tenant_id=$1 ORDER BY i.created_at DESC LIMIT 100"
        ),
        [id.into()],
    ))
    .all(db)
    .await?)
}

#[derive(FromQueryResult, Serialize)]
pub struct ReceivedInvitation {
    pub id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub app_id: Option<Uuid>,
    pub tenant_name: String,
    pub role: String,
    pub status: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: time::OffsetDateTime,
}

pub async fn received_invitations<C: ConnectionTrait>(
    db: &C,
    user: &crate::db::entity::users::Model,
    invitation: Option<Uuid>,
) -> Result<Vec<ReceivedInvitation>> {
    Ok(
        ReceivedInvitation::find_by_statement(crate::db::pg(format!(
                "SELECT i.id, t.name AS tenant_name, i.role, {INVITATION_STATUS} AS status, i.expires_at,
                    m.tenant_id,c.app_id
                FROM tenant_invitations i JOIN tenants t ON t.id = i.tenant_id
                LEFT JOIN tenant_members m ON i.status='accepted' AND m.tenant_id=t.id AND m.user_id=$1 AND m.status='active'
                LEFT JOIN oauth_clients c ON m.tenant_id IS NOT NULL AND t.status='active'
                    AND c.id=i.client_id AND c.status='active' AND i.expires_at>statement_timestamp()
                WHERE i.invitee_id = $1 AND t.status <> 'deleted' AND ($2::uuid IS NULL OR i.id=$2)
                ORDER BY i.created_at DESC, i.id DESC"
            ),
            [user.id.into(), invitation.into()],
        ))
        .all(db)
        .await?,
    )
}

pub(crate) async fn limit_suggestions(
    state: &crate::state::app::AppState,
    user: Uuid,
) -> Result<()> {
    limit_invitation(
        state,
        rl_tenant_invite_actor.key(&format!("suggest:{user}"))?,
        10,
    )
    .await
}

pub(in crate::service) async fn limit_invitation(
    state: &crate::state::app::AppState,
    key: pero_cache_redis::CacheKey<u64>,
    limit: u64,
) -> Result<()> {
    match enforce_rate_limit(&state.cache, &key, limit).await {
        Ok(()) => Ok(()),
        Err(RateLimitError::Denied { .. }) => Err(Error::Invalid("rate_limited")),
        Err(RateLimitError::Redis(error)) => Err(Error::Credential(error)),
    }
}

#[derive(FromQueryResult, Serialize)]
pub struct Invitee {
    pub id: Uuid,
    pub username: String,
}

pub async fn search_invitees(
    state: &crate::state::app::AppState,
    actor: Uuid,
    tenant: Uuid,
    query: &str,
) -> Result<Vec<Invitee>> {
    if governance(&state.db, actor, tenant).await?.status != "active" {
        return Err(Error::Invalid("tenant_disabled"));
    }
    let prefix = query.trim();
    if crate::db::helper::user::validate_username(prefix).is_err() {
        return Ok(Vec::new());
    }
    limit_invitation(state, rl_tenant_invitee_search.key(&actor.to_string())?, 30).await?;
    Ok(Invitee::find_by_statement(crate::db::pg(
        r#"SELECT u.id, u.username::text FROM users u
           WHERE u.deleted_at IS NULL AND u.status='active'
             AND starts_with(lower(u.username::text) COLLATE "C", lower($2))
             AND NOT EXISTS (SELECT 1 FROM tenant_members m
                             WHERE m.tenant_id=$1 AND m.user_id=u.id AND m.status='active')
           ORDER BY lower(u.username::text) COLLATE "C" LIMIT 20"#,
        [tenant.into(), prefix.into()],
    ))
    .all(&state.db)
    .await?)
}

pub(in crate::service) async fn invitation_authority(
    txn: &DatabaseTransaction,
    actor: Actor<'_>,
    id: Uuid,
    role: &str,
) -> Result<(Uuid, Option<Uuid>, bool)> {
    let (user, client_id) = match actor {
        Actor::Account(..) => (actor.authorize(txn, Some(id)).await?.id, None),
        Actor::Delegated(access, config) => {
            let (user, client) = authorize_delegation(txn, access, config, Some(id), false).await?;
            if crate::service::applications::client::browser_login_uri(&client).is_none() {
                return Err(Error::Invalid("enrollment_unavailable"));
            }
            (user.id, Some(client.id))
        }
    };
    let space = governance(txn, user, id).await?;
    if space.status != "active" {
        return Err(Error::Invalid("tenant_disabled"));
    }
    if !can_invite(txn, id).await? {
        return Err(Error::Invalid("tenant_member_limit"));
    }
    if role == "admin" && space.role != "owner" {
        return Err(Error::Invalid("forbidden"));
    }
    Ok((user, client_id, space.role == "owner"))
}

pub async fn invite(
    state: &crate::state::app::AppState,
    actor: Actor<'_>,
    id: Uuid,
    invitee_id: Uuid,
    role: &str,
) -> Result<()> {
    use crate::db::enums::UserStatus;
    if !matches!(role, "admin" | "member") {
        return Err(Error::Invalid("invalid_request"));
    }
    let txn = state.db.begin().await?;
    admin::read_lock_policy(&txn).await?;
    let (user, client_id, is_owner) = invitation_authority(&txn, actor, id, role).await?;
    // Count attempts to invite unavailable accounts against the sender's quota too.
    limit_invitation(state, rl_tenant_invite_actor.key(&user.to_string())?, 10).await?;
    // Keep the verified destination stable until the notification is queued.
    let invitee = users::Entity::find_by_id(invitee_id)
        .filter(users::Column::Status.eq(UserStatus::Active))
        .filter(users::Column::DeletedAt.is_null())
        .lock_shared()
        .one(&txn)
        .await?
        .ok_or(Error::Invalid("tenant_invitee_unavailable"))?;
    if crate::db::entity::tenant_members::Entity::find_by_id((id, invitee_id))
        .one(&txn)
        .await?
        .is_some_and(|m| m.status == "active")
    {
        return Err(Error::Invalid("tenant_already_member"));
    }
    if !is_owner {
        // Reissuing a member invitation must not replace an active Owner-issued admin invitation.
        let protected = txn
            .query_one_raw(crate::db::pg(
                "SELECT id FROM tenant_invitations
                 WHERE tenant_id=$1 AND invitee_id=$2 AND status='pending' AND role='admin'
                   AND expires_at>statement_timestamp()",
                [id.into(), invitee_id.into()],
            ))
            .await?;
        if protected.is_some() {
            return Err(Error::Invalid("forbidden"));
        }
    }
    limit_invitation(
        state,
        rl_tenant_invite_recipient.key(&invitee_id.to_string())?,
        3,
    )
    .await?;
    let expiry = time::OffsetDateTime::now_utc() + time::Duration::days(7);
    exec(&txn,
        "UPDATE tenant_invitations SET status=CASE WHEN expires_at<=statement_timestamp() THEN 'expired' ELSE 'revoked' END
         WHERE tenant_id=$1 AND invitee_id=$2 AND status='pending'",
        vec![id.into(),invitee_id.into()]).await?;
    let destination = [ContactChannel::Email, ContactChannel::Phone]
        .into_iter()
        .filter(|channel| state.config.notification.available(channel.key()))
        .find_map(|channel| {
            channel
                .verified_value(&invitee)
                .map(|to| (channel.key(), to))
        });
    let (notification, hash) = if let Some((channel, to)) = destination {
        let token = pero_utils::crypto::generate_token();
        let link = pero_utils::oauth::url::credential_link(
            &state.config.sso.base_url,
            "sso/register?entry=invitation",
            &token,
        );
        let notification = notify::enqueue(
            &txn,
            notify::Owner::User(invitee_id),
            &notify::Notification {
                channel,
                kind: "tenant_invitation",
                to,
                code: None,
                link: &link,
            },
            expiry,
        )
        .await?;
        (
            Some(notification),
            Some(pero_utils::crypto::sha256_hex(&token)),
        )
    } else {
        (None, None)
    };
    exec(&txn,"INSERT INTO tenant_invitations(tenant_id,invitee_id,role,token_hash,invited_by,expires_at,client_id,notification_id)
               VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
        vec![id.into(),invitee_id.into(),role.into(),hash.into(),user.into(),expiry.into(),client_id.into(),notification.into()]).await?;
    audit(&txn, user, "tenant.invitation.created", &id.to_string()).await?;
    txn.commit().await?;
    Ok(())
}
pub async fn revoke_invite(
    db: &DatabaseConnection,
    actor: Actor<'_>,
    tenant: Uuid,
    invitation: Uuid,
) -> Result<()> {
    let txn = db.begin().await?;
    let user = actor.authorize(&txn, Some(tenant)).await?.id;
    let actor_role = governance(&txn, user, tenant).await?.role;
    let changed = exec(
        &txn,
        "UPDATE tenant_invitations SET status='revoked' WHERE id=$1 AND tenant_id=$2 AND status='pending' AND (role='member' OR $3)",
        vec![invitation.into(), tenant.into(), (actor_role == "owner").into()],
    )
    .await?;
    if changed != 1 {
        return Err(Error::Invalid("not_found"));
    }
    audit(
        &txn,
        user,
        "tenant.invitation.revoked",
        &format!("{tenant}/{invitation}"),
    )
    .await?;
    txn.commit().await?;
    Ok(())
}
#[derive(FromQueryResult)]
pub struct InviteDetail {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub tenant_name: String,
    pub invitee_id: Uuid,
    pub active_member: bool,
    pub role: String,
    pub expires_at: time::OffsetDateTime,
    pub client_id: Option<Uuid>,
    pub app_id: Option<Uuid>,
    pub status: String,
}

pub async fn invitation_progress<C: ConnectionTrait>(db: &C, token: &str) -> Result<InviteDetail> {
    let hash = pero_utils::crypto::sha256_hex(token);
    InviteDetail::find_by_statement(crate::db::pg(
        format!(
            "SELECT i.id,i.tenant_id,i.invitee_id,i.role,i.expires_at,
                    m.user_id IS NOT NULL AND t.status='active' AS active_member,
                    CASE WHEN visible THEN t.name ELSE '' END AS tenant_name,
                    c.id AS client_id,c.app_id,{INVITATION_STATUS} AS status
             FROM tenant_invitations i JOIN tenants t ON t.id=i.tenant_id
             LEFT JOIN tenant_members m ON m.tenant_id=t.id AND m.user_id=i.invitee_id AND m.status='active'
             CROSS JOIN LATERAL (SELECT i.expires_at>statement_timestamp() AND t.status<>'deleted'
                AND (i.status='pending' OR (i.status='accepted' AND m.user_id IS NOT NULL)) AS visible) link
             LEFT JOIN oauth_clients c ON visible AND c.id=i.client_id AND c.status='active' AND t.status='active'
             WHERE i.token_hash=$1"
        ),
        [hash.into()],
    ))
    .one(db)
    .await?
    .ok_or(Error::Invalid("not_found"))
}

pub async fn finalize_invitation(
    state: &crate::state::app::AppState,
    token: &str,
    session: &crate::state::session::SsoSession,
) -> Result<enrollment::EnrollmentResult> {
    let invite = invitation_progress(&state.db, token).await?;
    if invite.status != "pending" || invite.invitee_id != session.user_id {
        return Err(Error::Invalid("invalid_invitation"));
    }
    accept_invitation(state, invite.id, session).await
}

/// Inbox actions and notification links both require the invited account.
pub async fn accept_invitation(
    state: &crate::state::app::AppState,
    id: Uuid,
    session: &crate::state::session::SsoSession,
) -> Result<enrollment::EnrollmentResult> {
    let txn = state.db.begin().await?;
    admin::lock_policy(&txn).await?;
    if enrollment::policy(&txn, None).await?.emergency_stop {
        return Err(Error::Invalid("registration_closed"));
    }
    let user = session.user_id;
    if crate::service::authentication::security::role(&txn, user)
        .await?
        .is_some()
    {
        account_security::lock_recent_account_session(&txn, session, &state.config.sso).await?;
    } else {
        account_security::lock_account_session(&txn, session, &state.config.sso).await?;
    }
    let tenant: Uuid = txn
        .query_one_raw(crate::db::pg(
            "SELECT i.tenant_id FROM tenant_invitations i JOIN tenants t ON t.id=i.tenant_id
             WHERE i.id=$1 AND i.invitee_id=$2 AND i.status='pending'
               AND t.kind='organization' AND t.status='active' FOR UPDATE OF t",
            [id.into(), user.into()],
        ))
        .await?
        .ok_or(Error::Invalid("invalid_invitation"))?
        .try_get("", "tenant_id")?;
    let row = txn.query_one_raw(crate::db::pg(
        "SELECT i.role, i.client_id, c.app_id FROM tenant_invitations i
         LEFT JOIN oauth_clients c ON c.id=i.client_id
         WHERE i.id=$1 AND i.invitee_id=$2 AND i.tenant_id=$3 AND i.status='pending'
           AND i.expires_at>statement_timestamp()
           AND EXISTS (SELECT 1 FROM tenant_members inviter JOIN users issuer ON issuer.id=inviter.user_id
                       WHERE inviter.tenant_id=i.tenant_id AND inviter.user_id=i.invited_by
                         AND inviter.status='active' AND issuer.status='active' AND issuer.deleted_at IS NULL
                         AND (inviter.role='owner' OR (inviter.role='admin' AND i.role='member')))
         FOR UPDATE OF i",
        [id.into(),user.into(),tenant.into()])).await?.ok_or(Error::Invalid("invalid_invitation"))?;
    let role: String = row.try_get("", "role")?;
    let app_id = row.try_get("", "app_id")?;
    let client_id = row.try_get("", "client_id")?;
    join_member(&txn, tenant, user, &role).await?;
    // A lock wait or membership update can outlive the invitation.
    let accepted = exec(
        &txn,
        "UPDATE tenant_invitations SET status='accepted',accepted_at=clock_timestamp()
         WHERE id=$1 AND expires_at>clock_timestamp()",
        vec![id.into()],
    )
    .await?;
    if accepted == 0 {
        return Err(Error::Invalid("invalid_invitation"));
    }
    audit(
        &txn,
        user,
        "tenant.invitation.accepted",
        &tenant.to_string(),
    )
    .await?;
    txn.commit().await?;
    Ok(enrollment::EnrollmentResult {
        user_id: user,
        authenticated_at: None,
        identity: None,
        app_id,
        client_id,
        auth_request_id: None,
        tenant_id: Some(tenant),
    })
}
