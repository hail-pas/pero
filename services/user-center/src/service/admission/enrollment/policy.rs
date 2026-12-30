//! Effective platform and application admission rules.
use super::{Enrollment, Error, email, invalid, organization};
use crate::{
    db::{entity::users, enums::UserStatus},
    service::{
        administration::permissions, admission::application_request,
        authentication::security::execute,
    },
    state::app::AppState,
};
use sea_orm::{ConnectionTrait, EntityTrait, FromQueryResult, TransactionTrait};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize, FromQueryResult)]
pub struct Policy {
    pub app_id: Option<Uuid>,
    pub mode: String,
    pub domains: Vec<String>,
    pub first_login_auto_access: bool,
    pub approval_required: bool,
    pub emergency_stop: bool,
    pub version: i64,
}

impl Policy {
    pub(crate) fn invitations_open(&self) -> bool {
        !self.emergency_stop && self.mode != "closed"
    }
}

pub(super) fn eligible_phone(p: &Policy) -> Result<(), Error> {
    if p.emergency_stop || p.mode != "self_service" || !p.domains.is_empty() {
        return Err(Error::Invalid("registration_closed"));
    }
    Ok(())
}

#[derive(FromQueryResult)]
pub(crate) struct PolicyWithApp {
    #[sea_orm(nested)]
    pub policy: Policy,
    pub app_name: Option<String>,
    pub supports_personal_enrollment: bool,
}

pub(crate) async fn policy_with_app<C: ConnectionTrait>(
    db: &C,
    app: Option<Uuid>,
) -> Result<PolicyWithApp, Error> {
    PolicyWithApp::find_by_statement(crate::db::pg("SELECT p.app_id, a.name AS app_name,
                a.tenant_mode IS DISTINCT FROM 'organization' AS supports_personal_enrollment,
                COALESCE(p.mode, platform.mode) AS mode,
                COALESCE(p.domains, platform.domains) AS domains,
                COALESCE(p.approval_required, platform.approval_required) AS approval_required,
                COALESCE(p.first_login_auto_access,false) AS first_login_auto_access, platform.emergency_stop, COALESCE(p.version, platform.version) AS version
         FROM registration_policies platform
         LEFT JOIN registration_policies p ON p.app_id=$1
         LEFT JOIN apps a ON a.id=$1 AND NOT a.system AND a.status='active'
         WHERE platform.app_id IS NULL AND ($1::uuid IS NULL OR a.id IS NOT NULL)",
        [app.into()],
    ))
    .one(db)
    .await?
    .ok_or_else(invalid)
}

pub async fn policy<C: ConnectionTrait>(db: &C, app: Option<Uuid>) -> Result<Policy, Error> {
    Ok(policy_with_app(db, app).await?.policy)
}

pub(super) async fn personal_policy<C: ConnectionTrait>(
    db: &C,
    app: Option<Uuid>,
) -> Result<Policy, Error> {
    let scope = policy_with_app(db, app).await?;
    scope
        .supports_personal_enrollment
        .then_some(scope.policy)
        .ok_or_else(invalid)
}

pub(in crate::service) fn email_domain(address: &str) -> Option<String> {
    address
        .rsplit_once('@')
        .and_then(|(_, domain)| url::Host::parse(domain).ok())
        .map(|host| host.to_string())
}

pub(in crate::service) fn email_domain_allowed(domains: &[String], address: &str) -> bool {
    email_domain(address).is_some_and(|host| domains.contains(&host))
}

pub(super) fn eligible(
    p: &Policy,
    address: Option<&str>,
    invited: bool,
    exception: bool,
) -> Result<(), &'static str> {
    if !p.invitations_open() || (!invited && p.mode != "self_service") {
        return Err("registration_closed");
    }
    if !exception
        && !p.domains.is_empty()
        && !address.is_some_and(|address| email_domain_allowed(&p.domains, address))
    {
        return Err("email_domain_not_allowed");
    }
    Ok(())
}
pub async fn save_policy(
    state: &AppState,
    actor: &permissions::Actor,
    mut input: Policy,
    inherit: bool,
) -> Result<(), Error> {
    let txn = state.db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    let target = policy_with_app(&txn, input.app_id).await?;
    if input.first_login_auto_access
        && (!target.supports_personal_enrollment
            || input.app_id.is_none()
            || input.approval_required
            || input.mode != "self_service"
            || inherit)
    {
        return Err(Error::Invalid("invalid_request"));
    }
    let current = target.policy;
    if current.version != input.version {
        return Err(Error::Invalid("policy_conflict"));
    }
    let organization_review = input.mode == "invite_only" || input.approval_required;
    let requires_account_approval = input.mode == "self_service" && input.approval_required;
    if inherit && input.app_id.is_some() {
        execute(
            &txn,
            "DELETE FROM registration_policies WHERE app_id=$1",
            vec![input.app_id.into()],
        )
        .await?;
    } else {
        if !matches!(
            input.mode.as_str(),
            "closed" | "invite_only" | "self_service"
        ) || input.domains.len() > 100
        {
            return Err(Error::Invalid("invalid_request"));
        }
        input.domains = input
            .domains
            .iter()
            .map(|d| {
                email(&format!("x@{}", d.trim())).map(|v| v.split_once('@').unwrap().1.to_owned())
            })
            .collect::<Result<_, _>>()?;
        execute(
            &txn,
            "INSERT INTO registration_policies (app_id, mode, domains, approval_required, emergency_stop,first_login_auto_access)
             VALUES ($1,$2,$3,$4,$5,$6)
             ON CONFLICT (app_id) DO UPDATE SET mode=EXCLUDED.mode, domains=EXCLUDED.domains,
                 approval_required=EXCLUDED.approval_required, emergency_stop=EXCLUDED.emergency_stop,
                 first_login_auto_access=EXCLUDED.first_login_auto_access,version=EXCLUDED.version",
            vec![
                input.app_id.into(), input.mode.into(), input.domains.into(),
                input.approval_required.into(), (input.app_id.is_none() && input.emergency_stop).into(),input.first_login_auto_access.into(),
            ],
        )
        .await?;
    }
    if input.app_id.is_none() {
        execute(
            &txn,
            "UPDATE enrollments SET status=CASE WHEN $1 THEN 'pending_approval' ELSE 'ready' END
             WHERE organization_role IS NOT NULL AND invited_account IS NULL AND verified_at IS NOT NULL
               AND approved_by IS NULL AND expires_at>statement_timestamp()
               AND status=CASE WHEN $1 THEN 'ready' ELSE 'pending_approval' END",
            vec![organization_review.into()],
        )
        .await?;
        let (from, to) = if requires_account_approval {
            ("ready", "pending_approval")
        } else {
            ("pending_approval", "ready")
        };
        execute(
            &txn,
            "UPDATE enrollments SET status=$2 WHERE status=$1 AND NOT invitation
             AND approved_by IS NULL AND verified_at IS NOT NULL AND expires_at>now()",
            vec![from.into(), to.into()],
        )
        .await?;
    }
    application_request::close_if_managed(&txn, input.app_id).await?;
    txn.commit().await?;
    Ok(())
}

pub(crate) async fn check<C: ConnectionTrait>(db: &C, row: &Enrollment) -> Result<Policy, Error> {
    let mut p = personal_policy(db, row.app_id).await?;
    if p.app_id.is_some() && !row.invitation {
        let platform = policy(db, None).await?;
        p.approval_required = platform.mode == "self_service" && platform.approval_required;
    }
    if let Some(id) = row.provider_id {
        allow_social(db, id).await?;
    }
    if !row.invitation && row.app_id.is_some() && row.client_id.is_none() {
        return Err(Error::Invalid("enrollment_client_unavailable"));
    }
    if row.phone.is_some() {
        eligible_phone(&p)?;
    } else {
        eligible(
            &p,
            row.email.as_deref(),
            row.invitation,
            row.domain_exception,
        )
        .map_err(Error::Invalid)?;
    }
    if row.organization_role.is_some() {
        organization::check_sponsor(db, row).await?;
        // Organization governance alone never bypasses invite-only platform admission.
        p.approval_required |= p.mode == "invite_only";
    } else if let Some(actor) = row.invited_by {
        let user = users::Entity::find_by_id(actor)
            .one(db)
            .await?
            .ok_or_else(invalid)?;
        if user.status != UserStatus::Active || user.deleted_at.is_some() {
            return Err(invalid());
        }
        let access = permissions::load(db, actor).await?;
        if !can_invite(&access, row.app_id, row.group_id, row.domain_exception)
            || (row.is_account_invitation() && !access.super_admin)
        {
            return Err(invalid());
        }
    }
    if let Some(actor) = row.approved_by
        && crate::service::authentication::security::role(db, actor)
            .await?
            .as_deref()
            != Some("super_admin")
    {
        return Err(Error::Invalid("approval_required"));
    }
    Ok(p)
}

pub(super) fn can_invite(
    access: &permissions::Access,
    app: Option<Uuid>,
    group: Option<Uuid>,
    exception: bool,
) -> bool {
    access.super_admin
        || (app.is_none()
            && group.is_none()
            && !exception
            && access.can_global(permissions::Permission::UsersCreate))
}

pub async fn allow_social<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<(), Error> {
    let provider = crate::service::authentication::provider::require_enabled_social(db, id)
        .await
        .map_err(|error| match error.kind() {
            pero_error::ErrorKind::Unauthorized => Error::Invalid("registration_closed"),
            _ => Error::from(error),
        })?;
    if provider
        .settings
        .get("allow_registration")
        .and_then(|v| v.as_bool())
        != Some(true)
    {
        return Err(Error::Invalid("registration_closed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_domain_and_independent_modes() {
        let mut p = Policy {
            app_id: None,
            mode: "self_service".into(),
            domains: vec!["example.com".into()],
            first_login_auto_access: false,
            approval_required: true,
            emergency_stop: false,
            version: 1,
        };
        assert!(eligible(&p, Some("a@example.com"), false, false).is_ok());
        assert!(eligible(&p, Some("a@sub.example.com"), false, false).is_err());
        p.mode = "invite_only".into();
        assert!(eligible(&p, Some("a@example.com"), false, false).is_err());
        assert!(eligible(&p, Some("a@external.com"), true, true).is_ok());
        assert!(eligible(&p, None, true, false).is_err());
        assert!(eligible(&p, None, true, true).is_ok());
        p.emergency_stop = true;
        assert!(eligible(&p, Some("a@example.com"), true, false).is_err());
    }
}
