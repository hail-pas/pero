//! Begin a self-service registration or a platform invitation.
use super::{
    ApplicationSource, Authorization, Error, allow_social,
    delivery::{enqueue_delivery, limit_contact, registration_link, require_notification_channel},
    email, invalid, phone,
    policy::{can_invite, eligible, eligible_phone, personal_policy},
};
use crate::{
    service::{
        accounts::contact::ContactChannel, administration::permissions, admission::access_group,
        authentication::security::execute,
    },
    state::app::AppState,
};
use sea_orm::{ConnectionTrait, EntityTrait, TransactionTrait};
use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationDelivery {
    #[default]
    Email,
    Manual,
    AccountLink,
}

pub enum InvitationTarget {
    Platform,
    App(Uuid),
    Group(Uuid),
}

pub async fn invite(
    state: &AppState,
    address: &str,
    target: InvitationTarget,
    actor: &permissions::Actor,
    exception: bool,
    reason: &str,
    delivery: InvitationDelivery,
) -> Result<Option<String>, Error> {
    let address = match (delivery, address.trim()) {
        (InvitationDelivery::AccountLink, "") => None,
        (InvitationDelivery::AccountLink, _) => {
            return Err(Error::Invalid("invalid_request"));
        }
        (_, address) => Some(email(address)?),
    };
    start_contact(
        state,
        address.as_deref(),
        false,
        StartKind::Invitation {
            target,
            actor,
            exception,
            reason,
            delivery,
        },
    )
    .await
    .map(|started| started.activation_link)
}

pub async fn start_from_request(
    state: &AppState,
    address: &str,
    is_phone: bool,
    request: Option<&Authorization>,
    previous: Option<Uuid>,
) -> Result<Uuid, Error> {
    let address = if is_phone {
        phone(address)?
    } else {
        email(address)?
    };
    start_contact(
        state,
        Some(&address),
        is_phone,
        StartKind::SelfService {
            request,
            social: None,
            previous,
        },
    )
    .await
    .map(|started| started.id)
}

enum StartKind<'a> {
    Invitation {
        target: InvitationTarget,
        actor: &'a permissions::Actor,
        exception: bool,
        reason: &'a str,
        delivery: InvitationDelivery,
    },
    SelfService {
        request: Option<&'a Authorization>,
        social: Option<(Uuid, &'a str)>,
        previous: Option<Uuid>,
    },
}

struct StartedEnrollment {
    id: Uuid,
    activation_link: Option<String>,
}

async fn start_contact(
    state: &AppState,
    address: Option<&str>,
    is_phone: bool,
    kind: StartKind<'_>,
) -> Result<StartedEnrollment, Error> {
    let manual = matches!(
        &kind,
        StartKind::Invitation {
            delivery: InvitationDelivery::Manual | InvitationDelivery::AccountLink,
            ..
        }
    );
    let account_invitation = manual && address.is_none();
    let txn = state.db.begin().await?;
    let (invitation, source, social, previous) = match kind {
        StartKind::Invitation {
            target,
            actor,
            exception,
            reason,
            ..
        } => (Some((target, actor, exception, reason)), None, None, None),
        StartKind::SelfService {
            request,
            social,
            previous,
        } => {
            crate::service::administration::admin::read_lock_policy(&txn).await?;
            (None, request.map(ApplicationSource::from), social, previous)
        }
    };
    let (app, group) = match &invitation {
        Some((InvitationTarget::Group(id), ..)) => (None, Some(*id)),
        Some((InvitationTarget::App(id), ..)) => (Some(*id), None),
        _ => (source.map(|s| s.app_id), None),
    };
    let (client_id, request_id) = if let Some(source) = source {
        let current =
            crate::db::entity::authorization_requests::Entity::find_by_id(source.request_id)
                .one(&txn)
                .await?
                .filter(|current| {
                    current.client_id == source.client_id
                        && current.app_id == source.app_id
                        && current.diagnostic_session_id.is_none()
                });
        let active = current
            .as_ref()
            .filter(|r| r.completed_at.is_none() && r.expires_at > OffsetDateTime::now_utc());
        let request = active.ok_or(Error::Invalid("enrollment_request_expired"))?;
        if request.tenant_id.is_some() {
            return Err(Error::Invalid("enrollment_organization_required"));
        }
        crate::db::entity::oauth_clients::Entity::find_by_id(source.client_id)
            .one(&txn)
            .await?
            .filter(|client| {
                client.app_id == source.app_id
                    && crate::service::applications::client::browser_login_uri(client).is_some()
            })
            .ok_or_else(invalid)?;
        (Some(source.client_id), Some(request.id))
    } else {
        (None, None)
    };
    let (invited, actor, exception, reason) =
        if let Some((_, actor, exception, reason)) = invitation {
            let access = permissions::authorize(&txn, actor).await?;
            if !can_invite(&access, app, group, exception)
                || (!access.super_admin && (manual || !reason.is_empty()))
            {
                return Err(Error::Invalid("forbidden"));
            }
            if reason.chars().count() > 500 || (exception && reason.trim().is_empty()) {
                return Err(Error::Invalid("invalid_request"));
            }
            (true, Some(actor.session.user_id), exception, reason)
        } else {
            (false, None, false, "")
        };
    let p = personal_policy(&txn, app).await?;
    if let Some(id) = group {
        access_group::require_active(&txn, id).await?;
    }
    if let Some((provider, _)) = social {
        allow_social(&txn, provider).await?;
    }
    if is_phone {
        eligible_phone(&p)?;
    } else {
        eligible(&p, address, invited, exception).map_err(Error::Invalid)?;
    }
    let provider_id = social.map(|s| s.0);
    let subject = social.map(|s| s.1);
    if let Some(previous) = previous {
        let existing = txn
            .query_one_raw(crate::db::pg(
                "SELECT id FROM enrollments WHERE NOT invitation AND id=$1
                 AND app_id IS NOT DISTINCT FROM $2::uuid AND client_id IS NOT DISTINCT FROM $3::uuid
                 AND auth_request_id IS NOT DISTINCT FROM $4::uuid
                 AND provider_id IS NOT DISTINCT FROM $5::uuid AND subject IS NOT DISTINCT FROM $6::text
                 AND (email=$7::citext OR phone=$8::citext) AND expires_at>now()
                 AND status IN ('pending_verification','pending_approval','ready')",
                [
                    previous.into(),
                    app.into(),
                    client_id.into(),
                    request_id.into(),
                    provider_id.into(),
                    subject.into(),
                    address.filter(|_| !is_phone).into(),
                    address.filter(|_| is_phone).into(),
                ],
            ))
            .await?;
        if let Some(row) = existing {
            return Ok(StartedEnrollment {
                id: row.try_get("", "id")?,
                activation_link: None,
            });
        }
    }
    // Only addressed invitations compete for the partial unique index.
    if invited && let Some(address) = address {
        if (app.is_some() || group.is_some())
            && ContactChannel::Email
                .find_account(&txn, address)
                .await?
                .is_some()
        {
            return Err(Error::Invalid(if group.is_some() {
                "enrollment_existing_group_invitee"
            } else {
                "enrollment_existing_app_invitee"
            }));
        }
        let pending = txn.query_one_raw(crate::db::pg(
            "SELECT id FROM enrollments
             WHERE invitation AND organization_role IS NULL AND email=$1::citext
             AND app_id IS NOT DISTINCT FROM $2::uuid AND group_id IS NOT DISTINCT FROM $3::uuid
             AND expires_at>now() AND status IN ('pending_verification','pending_approval','ready')",
            [address.into(), app.into(), group.into()],
        )).await?;
        if pending.is_some() {
            return Err(Error::Invalid("enrollment_invitation_exists"));
        }
        execute(
            &txn,
            "UPDATE enrollments SET status='expired' WHERE invitation AND organization_role IS NULL AND email=$1::citext
             AND app_id IS NOT DISTINCT FROM $2::uuid AND group_id IS NOT DISTINCT FROM $3::uuid
             AND expires_at<=now() AND status IN ('pending_verification','pending_approval','ready')",
            vec![address.into(), app.into(), group.into()],
        )
        .await?;
    }
    let delivery_contact = if manual {
        None
    } else {
        let channel = if is_phone {
            ContactChannel::Phone
        } else {
            ContactChannel::Email
        };
        let address = address.ok_or_else(invalid)?;
        require_notification_channel(state, channel.key())?;
        limit_contact(state, address, invited).await?;
        Some((channel, address))
    };
    let token = pero_utils::crypto::generate_token();
    let id = Uuid::now_v7();
    let expiry = OffsetDateTime::now_utc() + time::Duration::hours(if invited { 72 } else { 24 });
    execute(
        &txn,
        "INSERT INTO enrollments (
            id,app_id,email,phone,invitation,invited_by,domain_exception,reason,token_hash,expires_at,
            client_id,auth_request_id,provider_id,subject,manual_delivery,status,group_id
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
        vec![
            id.into(),
            app.into(),
            address.filter(|_| !is_phone).into(),
            address.filter(|_| is_phone).into(),
            invited.into(),
            actor.into(),
            exception.into(),
            reason.into(),
            pero_utils::crypto::sha256_hex(&token).into(),
            expiry.into(),
            client_id.into(),
            request_id.into(),
            provider_id.into(),
            subject.into(),
            manual.into(),
            (if account_invitation { "ready" } else { "pending_verification" }).into(),
            group.into(),
        ],
    )
    .await?;
    if let Some(contact) = delivery_contact {
        enqueue_delivery(&txn, state, id, contact, &token, expiry, false).await?;
    }
    txn.commit().await?;
    Ok(StartedEnrollment {
        id,
        activation_link: manual.then(|| registration_link(state, &token)),
    })
}

pub async fn start_social(
    state: &AppState,
    address: &str,
    provider: Uuid,
    subject: &str,
    request: Option<&Authorization>,
    previous: Option<Uuid>,
) -> Result<Uuid, Error> {
    let address = email(address)?;
    start_contact(
        state,
        Some(&address),
        false,
        StartKind::SelfService {
            request,
            social: Some((provider, subject)),
            previous,
        },
    )
    .await
    .map(|started| started.id)
}
