//! Verify ownership and commit the account, grant and membership atomically.
use super::{
    Enrollment, Error, SocialProof, audit, check, contact, delivery::cancel_notifications, email,
    invalid, lookup, organization, phone,
};
use crate::{
    db::entity::{identities, user_app_access, users},
    service::{
        accounts::{contact::ContactChannel, password::PasswordIdentityService},
        admission::{access, access_group},
        authentication::security::{self, execute},
        organizations::tenant,
    },
    state::{app::AppState, session::SsoSession},
};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, TransactionTrait};
use time::OffsetDateTime;
use uuid::Uuid;

impl Enrollment {
    pub(crate) async fn completed_result(
        &self,
        db: &impl ConnectionTrait,
        session: &SsoSession,
    ) -> Result<Option<EnrollmentResult>, Error> {
        if self.status != "completed" || self.completed_user_id != Some(session.user_id) {
            return Ok(None);
        }
        self.result(db, session.user_id, None, None, self.tenant_id)
            .await
            .map(Some)
    }

    async fn result(
        &self,
        db: &impl ConnectionTrait,
        user_id: Uuid,
        identity: Option<identities::Model>,
        authenticated_at: Option<OffsetDateTime>,
        tenant_id: Option<Uuid>,
    ) -> Result<EnrollmentResult, Error> {
        // Organization invitations have no personal app grant. Resolve the
        // originating client on both first completion and a resumed login.
        let client_id = self.client_id.filter(|_| self.link_current());
        let (tenant_id, app_id) = if self.organization_role.is_some() {
            let member = db
                .query_one_raw(crate::db::pg(
                    "SELECT c.app_id FROM tenant_members m JOIN tenants t ON t.id=m.tenant_id
                 LEFT JOIN oauth_clients c ON c.id=$1 AND c.status='active'
                 WHERE m.tenant_id=$2 AND m.user_id=$3 AND m.status='active' AND t.status='active'",
                    [client_id.into(), tenant_id.into(), user_id.into()],
                ))
                .await?;
            match member {
                Some(row) => (tenant_id, row.try_get("", "app_id")?),
                None => (None, None),
            }
        } else {
            (tenant_id, self.app_id)
        };
        Ok(EnrollmentResult {
            user_id,
            identity,
            authenticated_at,
            app_id,
            client_id: client_id.filter(|_| app_id.is_some()),
            auth_request_id: self.auth_request_id.filter(|_| client_id.is_some()),
            tenant_id,
        })
    }
}

pub(crate) async fn existing_account<C: ConnectionTrait>(
    db: &C,
    row: &Enrollment,
) -> Result<Option<users::Model>, Error> {
    let Some((channel, address)) = contact(row) else {
        return Ok(None);
    };
    Ok(channel.find_account(db, address).await?)
}

pub(crate) async fn already_admitted<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Option<Uuid>,
) -> Result<bool, Error> {
    let Some(app) = app else { return Ok(true) };
    Ok(user_app_access::Entity::find_by_id((user, app))
        .one(db)
        .await?
        .is_some_and(|access| access::explicit(&access)))
}

pub struct EnrollmentResult {
    pub user_id: Uuid,
    pub identity: Option<identities::Model>,
    pub authenticated_at: Option<OffsetDateTime>,
    pub app_id: Option<Uuid>,
    pub client_id: Option<Uuid>,
    pub auth_request_id: Option<Uuid>,
    pub tenant_id: Option<Uuid>,
}

#[derive(Default)]
pub struct FinalizeInput<'a> {
    pub join_organization: bool,
    pub username: &'a str,
    pub password: &'a str,
    pub email: &'a str,
    pub phone: &'a str,
}

pub async fn finalize(
    state: &AppState,
    token: &str,
    input: FinalizeInput<'_>,
    session: Option<&SsoSession>,
    social_proof: Option<&SocialProof>,
) -> Result<EnrollmentResult, Error> {
    let initial = lookup(&state.db, token).await?;
    if initial.organization_role.is_some() != input.join_organization {
        return Err(Error::Invalid("invalid_invitation"));
    }
    if initial.verified_at.is_none() && !initial.is_account_invitation() {
        return Err(Error::Invalid("approval_required"));
    }
    let existing = existing_account(&state.db, &initial).await?;
    let exists = existing.is_some();
    if !exists && session.is_some() {
        return Err(Error::Invalid("enrollment_sign_out_required"));
    }
    if !exists && initial.status != "ready" {
        return Err(Error::Invalid("approval_required"));
    }
    let (account_email, account_phone) = if initial.is_account_invitation() {
        let email = (!input.email.trim().is_empty())
            .then(|| email(input.email))
            .transpose()?;
        let phone = (!input.phone.is_empty())
            .then(|| phone(input.phone))
            .transpose()?;
        (email, phone)
    } else {
        (None, None)
    };
    if !exists {
        crate::db::helper::user::validate_username(input.username).map_err(Error::Invalid)?;
    }
    let hash = if !exists && initial.provider_id.is_none() {
        state
            .config
            .password
            .validate_password(input.password)
            .map_err(Error::Validation)?;
        Some(PasswordIdentityService::hash_password(input.password).await?)
    } else {
        None
    };
    let txn = state.db.begin().await?;
    crate::service::administration::admin::lock_policy(&txn).await?;
    let row = lookup(&txn, token).await?;
    let p = check(&txn, &row).await?;
    let existing = existing_account(&txn, &row).await?;
    if existing.is_some()
        && let Some(error) = row.existing_invitee_error()
    {
        return Err(Error::Invalid(error));
    }
    if row.invited_account.is_some() && existing.as_ref().map(|u| u.id) != row.invited_account {
        return Err(invalid());
    }
    if row.verified_at.is_none() && !row.is_account_invitation() {
        return Err(Error::Invalid("approval_required"));
    }
    let existing_session = existing
        .as_ref()
        .map(|user| {
            session
                .filter(|s| s.user_id == user.id)
                .ok_or(Error::Invalid("existing_account_login_required"))
        })
        .transpose()?;
    // A matching account has already cleared account creation. OAuth checks
    // application access separately when this enrollment resumes.
    if existing_session.is_none()
        && (row.status != "ready"
            || ((!row.invitation || row.organization_role.is_some())
                && p.approval_required
                && row.approved_by.is_none()))
    {
        return Err(Error::Invalid("approval_required"));
    }
    let mut identity = None;
    let mut authenticated_at = None;
    let user = if let Some(session) = existing_session {
        let (user, current) = crate::service::accounts::account_security::lock_account(
            &txn,
            session,
            &state.config.sso,
        )
        .await?;
        let (channel, address) = contact(&row).ok_or_else(invalid)?;
        let contact_matches = channel
            .current_value(&user)
            .is_some_and(|value| channel.matches(value, address));
        if !contact_matches {
            return Err(invalid());
        }
        if security::role(&txn, user.id).await?.is_some() {
            if row.organization_role.is_none() {
                return Err(invalid());
            }
            security::RecentAuthPolicy::from(&state.config.sso)
                .require_sensitive(&current, OffsetDateTime::now_utc())?;
        }
        if !row.manual_delivery && !channel.is_verified(&user) {
            execute(
                &txn,
                match channel {
                    ContactChannel::Email => {
                        "UPDATE users SET email_verified_at=now(),updated_at=now() WHERE id=$1"
                    }
                    ContactChannel::Phone => {
                        "UPDATE users SET phone_verified_at=now(),updated_at=now() WHERE id=$1"
                    }
                },
                vec![user.id.into()],
            )
            .await?;
        }
        user
    } else {
        if session.is_some() {
            return Err(Error::Invalid("enrollment_sign_out_required"));
        }
        use crate::service::accounts::user::RegistrationCredential;
        let credential = if let Some(provider_id) = row.provider_id {
            let proof = social_proof
                .filter(|proof| proof.matches(&row))
                .ok_or(Error::Invalid("social_reauthentication_required"))?;
            authenticated_at = proof.authenticated_at;
            RegistrationCredential::Social {
                provider_id,
                subject: row.subject.as_deref().ok_or_else(invalid)?,
            }
        } else {
            RegistrationCredential::Password(hash.ok_or_else(invalid)?)
        };
        let (user, created_identity) = crate::service::accounts::user::create_registered_user(
            &txn,
            input.username,
            row.email.clone(),
            row.phone.clone(),
            !row.manual_delivery,
            credential,
        )
        .await?;
        use crate::service::accounts::contact::{ContactError, ContactVerificationService};
        for (channel, value) in [
            (ContactChannel::Email, account_email),
            (ContactChannel::Phone, account_phone),
        ] {
            let Some(value) = value else { continue };
            if !state.config.notification.available(channel.key()) {
                return Err(Error::Invalid("notification_disabled"));
            }
            ContactVerificationService::new(state)
                .create_request_in_transaction(
                    &txn,
                    user.id,
                    channel,
                    value,
                    Some(&state.config.sso.base_url),
                )
                .await
                .map_err(|error| match error {
                    ContactError::ContactTaken => Error::Invalid("contact_taken"),
                    _ => Error::Dependency(sea_orm::DbErr::Custom(
                        "Could not prepare contact verification".into(),
                    )),
                })?;
        }
        identity = Some(created_identity);
        user
    };
    if let (Some(group), Some(inviter)) = (row.group_id, row.invited_by) {
        access_group::add_invitee(&txn, group, user.id, inviter, row.id).await?;
    } else if let (Some(app), Some(inviter)) = (row.app_id, row.invited_by) {
        access::ordinary_app(&txn, app).await?;
        access::grant_explicit(
            &txn,
            user.id,
            app,
            inviter,
            access::GrantSource::Invitation,
            None,
        )
        .await?;
    }
    // Only a newly created personal account has an implicit workspace choice.
    // Existing accounts retain the original OAuth tenant selection.
    let tenant_id = if let Some(role) = &row.organization_role {
        let tenant = row.tenant_id.ok_or_else(invalid)?;
        tenant::lock_organization(&txn, tenant).await?;
        organization::check_sponsor(&txn, &row).await?;
        tenant::join_member(&txn, tenant, user.id, role).await?;
        tenant::audit(
            &txn,
            user.id,
            "tenant.invitation.accepted",
            &tenant.to_string(),
        )
        .await?;
        Some(tenant)
    } else if row.client_id.is_some() && identity.is_some() {
        use crate::db::entity::tenants;
        tenants::Entity::find()
            .filter(tenants::Column::OwnerUserId.eq(user.id))
            .filter(tenants::Column::Kind.eq("personal"))
            .one(&txn)
            .await?
            .map(|tenant| tenant.id)
    } else {
        row.tenant_id
    };
    let updated = txn.execute_raw(crate::db::pg("UPDATE enrollments SET status='completed',completed_user_id=$2,tenant_id=$3 WHERE id=$1
         AND status IN ('ready','pending_approval') AND expires_at>clock_timestamp() AND token_hash=$4",
        [row.id.into(),user.id.into(),tenant_id.into(),pero_utils::crypto::sha256_hex(token).into()])).await?;
    if updated.rows_affected() != 1 {
        return Err(invalid());
    }
    cancel_notifications(&txn, row.id).await?;
    audit(&txn, &user, "enrollment_completed", row.id).await?;
    let result = row
        .result(&txn, user.id, identity, authenticated_at, tenant_id)
        .await?;
    txn.commit().await?;
    Ok(result)
}
