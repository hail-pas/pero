//! Shared enrollment records, verification and administrative decisions.
use crate::{
    db::entity::users,
    service::{
        ManagementError as Error,
        accounts::contact::ContactChannel,
        administration::{admin, permissions},
        authentication::security::execute,
        messaging::notify,
    },
    state::{app::AppState, session::SsoSession},
};
mod completion;
mod delivery;
pub(crate) mod organization;
mod policy;
mod progress;
mod start;

pub use completion::{EnrollmentResult, FinalizeInput, finalize};
pub(crate) use completion::{already_admitted, existing_account};
pub(crate) use delivery::resend;
pub use policy::{Policy, allow_social, policy, save_policy};
pub(crate) use policy::{check, policy_with_app};
pub(in crate::service) use policy::{email_domain, email_domain_allowed};
pub(in crate::service) use progress::PENDING_APPROVAL;
pub use progress::{ListQuery, ProgressList, ProgressRow, list};
pub use start::{InvitationDelivery, InvitationTarget, invite, start_from_request, start_social};

use delivery::{
    cancel_notifications, check_redelivery, enqueue_delivery, redeliver, registration_link,
    require_notification_channel, rotate_token,
};
use sea_orm::{ConnectionTrait, EntityTrait, FromQueryResult, TransactionTrait};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

type Authorization = crate::db::entity::authorization_requests::Model;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct ApplicationSource {
    pub request_id: Uuid,
    pub app_id: Uuid,
    pub client_id: Uuid,
    pub tenant_id: Option<Uuid>,
}

impl From<&Authorization> for ApplicationSource {
    fn from(request: &Authorization) -> Self {
        Self {
            request_id: request.id,
            app_id: request.app_id,
            client_id: request.client_id,
            tenant_id: request.tenant_id,
        }
    }
}

/// A fresh provider callback, authenticated by the browser's signed HttpOnly cookie.
#[derive(Serialize, Deserialize)]
pub struct SocialProof {
    pub provider: Uuid,
    pub subject: String,
    pub proved_at: i64,
    #[serde(default)]
    pub authenticated_at: Option<OffsetDateTime>,
    pub app: Option<Uuid>,
    #[serde(default)]
    pub enrollment_id: Option<Uuid>,
}
impl SocialProof {
    pub fn is_fresh(&self) -> bool {
        let age = OffsetDateTime::now_utc().unix_timestamp() - self.proved_at;
        (0..600).contains(&age)
    }
    pub(crate) fn matches(&self, row: &Enrollment) -> bool {
        self.is_fresh()
            && self.enrollment_id == Some(row.id)
            && self.app == row.app_id
            && row.provider_id == Some(self.provider)
            && row.subject.as_deref() == Some(self.subject.as_str())
    }
}

#[derive(FromQueryResult)]
pub struct Enrollment {
    pub id: Uuid,
    pub app_id: Option<Uuid>,
    pub group_id: Option<Uuid>,
    pub client_id: Option<Uuid>,
    pub auth_request_id: Option<Uuid>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub invitation: bool,
    pub invited_by: Option<Uuid>,
    pub organization_role: Option<String>,
    pub invited_account: Option<Uuid>,
    pub(crate) manual_delivery: bool,
    pub domain_exception: bool,
    pub reason: String,
    pub status: String,
    pub verified_at: Option<OffsetDateTime>,
    pub approved_by: Option<Uuid>,
    pub provider_id: Option<Uuid>,
    pub subject: Option<String>,
    pub completed_user_id: Option<Uuid>,
    pub tenant_id: Option<Uuid>,
    pub expires_at: OffsetDateTime,
    pub last_sent_at: OffsetDateTime,
}
fn invalid() -> Error {
    Error::Invalid("enrollment_unavailable")
}
pub fn email(value: &str) -> Result<String, Error> {
    ContactChannel::Email
        .normalize(value)
        .map(std::borrow::Cow::into_owned)
        .ok_or(Error::Invalid("invalid_email"))
}
pub fn phone(value: &str) -> Result<String, Error> {
    ContactChannel::Phone
        .normalize(value)
        .map(std::borrow::Cow::into_owned)
        .ok_or(Error::Invalid("invalid_phone"))
}

fn contact(row: &Enrollment) -> Option<(ContactChannel, &str)> {
    row.email
        .as_deref()
        .map(|address| (ContactChannel::Email, address))
        .or_else(|| {
            row.phone
                .as_deref()
                .map(|address| (ContactChannel::Phone, address))
        })
}

pub async fn lookup<C: ConnectionTrait>(db: &C, token: &str) -> Result<Enrollment, Error> {
    if token.len() != 43 {
        return Err(invalid());
    }
    Enrollment::find_by_statement(crate::db::pg(
        "SELECT * FROM enrollments
         WHERE token_hash=$1 AND expires_at>statement_timestamp()
           AND status IN ('pending_verification','pending_approval','ready')",
        [pero_utils::crypto::sha256_hex(token).into()],
    ))
    .one(db)
    .await?
    .ok_or_else(invalid)
}
/// Read-only progress remains available after a decision; mutations still use lookup().
pub async fn progress_by_token<C: ConnectionTrait>(
    db: &C,
    token: &str,
) -> Result<Enrollment, Error> {
    if token.len() != 43 {
        return Err(invalid());
    }
    let row = Enrollment::find_by_statement(crate::db::pg(
        "SELECT * FROM enrollments WHERE token_hash=$1",
        [pero_utils::crypto::sha256_hex(token).into()],
    ))
    .one(db)
    .await?
    .ok_or_else(invalid)?;
    Ok(with_expiry(row))
}

pub async fn progress<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Enrollment, Error> {
    Enrollment::find_by_statement(crate::db::pg(
        "SELECT * FROM enrollments WHERE id=$1",
        [id.into()],
    ))
    .one(db)
    .await?
    .map(with_expiry)
    .ok_or_else(invalid)
}

fn with_expiry(mut row: Enrollment) -> Enrollment {
    if row.expires_at <= OffsetDateTime::now_utc()
        && matches!(
            row.status.as_str(),
            "pending_verification" | "pending_approval" | "ready"
        )
    {
        row.status = "expired".into();
    }
    row
}

impl Enrollment {
    pub(crate) fn link_current(&self) -> bool {
        self.expires_at > OffsetDateTime::now_utc()
            && !matches!(self.status.as_str(), "revoked" | "expired")
    }

    pub(crate) fn existing_invitee_error(&self) -> Option<&'static str> {
        if self.group_id.is_some() {
            Some("enrollment_existing_group_invitee")
        } else if self.invitation && self.app_id.is_some() {
            Some("enrollment_existing_app_invitee")
        } else {
            None
        }
    }

    pub(crate) fn is_account_invitation(&self) -> bool {
        self.manual_delivery && self.email.is_none()
    }

    pub(crate) fn allows_browser_resend(&self, verified: bool) -> bool {
        !self.invitation
            && (self.status == "pending_verification"
                || (verified && matches!(self.status.as_str(), "pending_approval" | "ready")))
    }
}

pub async fn verify(state: &AppState, token: &str) -> Result<Uuid, Error> {
    let txn = state.db.begin().await?;
    admin::lock_policy(&txn).await?;
    let row = lookup(&txn, token).await?;
    let p = check(&txn, &row).await?;
    if row.status == "pending_verification" {
        let status = if (!row.invitation
            || row.organization_role.is_some() && row.invited_account.is_none())
            && p.approval_required
        {
            "pending_approval"
        } else {
            "ready"
        };
        let verified = txn
            .execute_raw(crate::db::pg(
                "UPDATE enrollments SET status=$2,verified_at=statement_timestamp() WHERE id=$1
                 AND status='pending_verification' AND expires_at>clock_timestamp()",
                [row.id.into(), status.into()],
            ))
            .await?;
        if verified.rows_affected() != 1 {
            return Err(invalid());
        }
    }
    txn.commit().await?;
    Ok(row.id)
}
pub async fn manage(
    state: &AppState,
    actor: &permissions::Actor,
    id: Uuid,
    action: &str,
    reason: &str,
) -> Result<Option<String>, Error> {
    let txn = state.db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    let actor_id = actor.session.user_id;
    let row = Enrollment::find_by_statement(crate::db::pg(
        "SELECT * FROM enrollments
         WHERE id=$1 AND expires_at>statement_timestamp()
           AND status IN ('pending_verification','pending_approval','ready') FOR UPDATE",
        [id.into()],
    ))
    .one(&txn)
    .await?
    .ok_or_else(invalid)?;
    if reason.chars().count() > 500 {
        return Err(Error::Invalid("invalid_request"));
    }
    let mut activation_link = None;
    match action {
        "approve" | "reject" if row.status == "pending_approval" => {
            let own = users::Entity::find_by_id(actor_id)
                .one(&txn)
                .await?
                .ok_or_else(invalid)?;
            let (channel, address) = contact(&row).ok_or_else(invalid)?;
            if channel
                .current_value(&own)
                .is_some_and(|value| channel.matches(value, address))
            {
                return Err(Error::Invalid("forbidden"));
            }
            if action == "approve" {
                check(&txn, &row).await?;
            }
            let token = pero_utils::crypto::generate_token();
            let updated = txn
                .execute_raw(crate::db::pg(
                    "UPDATE enrollments
                 SET status=$2,approved_by=$3,approved_at=statement_timestamp(),reason=$4,
                     token_hash=$5,last_sent_at=statement_timestamp()
                 WHERE id=$1 AND expires_at>clock_timestamp()",
                    [
                        id.into(),
                        (if action == "approve" {
                            "ready"
                        } else {
                            "rejected"
                        })
                        .into(),
                        actor_id.into(),
                        reason.into(),
                        pero_utils::crypto::sha256_hex(&token).into(),
                    ],
                ))
                .await?;
            if updated.rows_affected() != 1 {
                return Err(invalid());
            }
            cancel_notifications(&txn, id).await?;
            if action == "approve" {
                require_notification_channel(state, channel.key())?;
                enqueue_delivery(
                    &txn,
                    state,
                    id,
                    (channel, address),
                    &token,
                    row.expires_at,
                    row.organization_role.is_some(),
                )
                .await?;
            } else {
                notify::enqueue(
                    &txn,
                    notify::Owner::Enrollment(id),
                    &notify::Notification {
                        channel: channel.key(),
                        kind: "enrollment_rejected",
                        to: address,
                        code: None,
                        link: &registration_link(state, &token),
                    },
                    row.expires_at,
                )
                .await?;
            }
        }
        "revoke" => {
            revoke(&txn, &row).await?;
        }
        "resend" => {
            redeliver(&txn, state, &row, row.organization_role.is_some()).await?;
        }
        "issue_link" if row.invitation && row.organization_role.is_none() => {
            check_redelivery(&txn, &row).await?;
            let token = rotate_token(&txn, &row, true).await?;
            activation_link = Some(registration_link(state, &token));
        }
        _ => return Err(invalid()),
    }
    txn.commit().await?;
    Ok(activation_link)
}

async fn revoke(txn: &sea_orm::DatabaseTransaction, row: &Enrollment) -> Result<(), Error> {
    let changed = txn
        .execute_raw(crate::db::pg(
            "UPDATE enrollments SET status='revoked'
         WHERE id=$1 AND status IN ('pending_verification','pending_approval','ready')
           AND expires_at>clock_timestamp()",
            [row.id.into()],
        ))
        .await?;
    if changed.rows_affected() == 0 {
        return Err(invalid());
    }
    // Organization invitations cancel their own email on revocation.
    if row.organization_role.is_none() {
        cancel_notifications(txn, row.id).await?;
    }
    Ok(())
}

/// Platform permissions govern account invitations and approvals. Organization
/// sponsorship is revoked on loss of membership authority or account status.
pub async fn invalidate_sponsor<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
) -> Result<(), sea_orm::DbErr> {
    execute(
        db,
        "WITH revoked AS (
            UPDATE enrollments SET status='revoked'
            WHERE ((invited_by=$1 AND organization_role IS NULL) OR approved_by=$1)
              AND status IN ('pending_verification','pending_approval','ready')
            RETURNING id
         )
         DELETE FROM notification_outbox o USING revoked WHERE o.enrollment_id=revoked.id",
        vec![user.into()],
    )
    .await
}
async fn audit<C: ConnectionTrait>(
    db: &C,
    user: &users::Model,
    action: &str,
    target: Uuid,
) -> Result<(), Error> {
    execute(db,"INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status) VALUES($1,$2,$3,$4,'success',200)",vec![user.id.into(),user.username.clone().into(),action.into(),target.to_string().into()]).await?;
    Ok(())
}

/// Only flows available to existing accounts can be managed through the portal.
pub async fn owner_action(
    state: &AppState,
    actor: &SsoSession,
    id: Uuid,
    action: &str,
) -> Result<Option<String>, Error> {
    let txn = state.db.begin().await?;
    admin::lock_policy(&txn).await?;
    let user = crate::service::accounts::account_security::lock_account_session(
        &txn,
        actor,
        &state.config.sso,
    )
    .await?;
    let row = Enrollment::find_by_statement(crate::db::pg(
        "SELECT * FROM enrollments
         WHERE id=$1 AND group_id IS NULL AND (NOT invitation OR app_id IS NULL)
         AND (email=$2::citext OR phone=$3::citext) AND expires_at>statement_timestamp() AND (organization_role IS NULL OR invited_account=$4)
         AND status IN ('pending_verification','pending_approval','ready')",
        [
            id.into(),
            ContactChannel::Email.verified_value(&user).into(),
            ContactChannel::Phone.verified_value(&user).into(),
            user.id.into(),
        ],
    ))
    .one(&txn)
    .await?
    .ok_or_else(invalid)?;
    let token = match action {
        "withdraw" => {
            revoke(&txn, &row).await?;
            None
        }
        "resend" => {
            redeliver(&txn, state, &row, row.organization_role.is_some()).await?;
            None
        }
        "continue" => {
            check(&txn, &row).await?;
            Some(rotate_token(&txn, &row, row.manual_delivery).await?)
        }
        _ => return Err(Error::Invalid("invalid_request")),
    };
    audit(&txn, &user, &format!("enrollment_{action}"), id).await?;
    txn.commit().await?;
    Ok(token)
}
