//! Browser sessions and delegated management grants share the same organization lock.
use super::{Error, Result, lock_organization};
use crate::{
    db::entity::{oauth_clients, users},
    service::{
        authentication::security, oauth2::token_status::ActiveAccess, organizations::tenant_context,
    },
};
use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub enum Actor<'a> {
    Account(
        &'a crate::state::session::SsoSession,
        &'a crate::config::SsoConfig,
    ),
    Delegated(&'a ActiveAccess, &'a crate::config::SsoConfig),
}

impl Actor<'_> {
    pub(in crate::service) fn user_id(self) -> Uuid {
        match self {
            Self::Account(session, _) => session.user_id,
            Self::Delegated(access, _) => access.user.id,
        }
    }

    pub(in crate::service) async fn authorize(
        self,
        txn: &DatabaseTransaction,
        organization: Option<Uuid>,
    ) -> Result<users::Model> {
        use crate::db::{enums::UserStatus, helper::session::lock_active};
        let (session, config) = match self {
            Self::Account(session, config) => (session, config),
            Self::Delegated(access, config) => {
                return authorize_delegation(txn, access, config, organization, false)
                    .await
                    .map(|(user, _)| user);
            }
        };
        // Match token issuance: shared user and session locks before the organization lock.
        let user = users::Entity::find_by_id(session.user_id)
            .filter(users::Column::Status.eq(UserStatus::Active))
            .filter(users::Column::DeletedAt.is_null())
            .lock_shared()
            .one(txn)
            .await?
            .ok_or(Error::Invalid("unauthorized"))?;
        let current = lock_active(txn, session.id, user.id, config.session_idle_ttl_seconds)
            .await?
            .ok_or(Error::Invalid("unauthorized"))?;
        if let Some(id) = organization {
            lock_organization(txn, id).await?;
        }
        security::RecentAuthPolicy::from(config)
            .require_sensitive(&current, time::OffsetDateTime::now_utc())?;
        Ok(user)
    }
}

pub(super) async fn authorize_delegation(
    txn: &DatabaseTransaction,
    access: &ActiveAccess,
    config: &crate::config::SsoConfig,
    organization: Option<Uuid>,
    allow_personal_recovery: bool,
) -> Result<(users::Model, oauth_clients::Model)> {
    use crate::db::enums::CommonStatus;
    let context = access.tenant.as_ref();
    let tenant = context.map(|tenant| tenant.tenant_id);
    if !access
        .claims
        .scope
        .split_whitespace()
        .any(|scope| scope == "tenant.manage")
        || organization.is_some()
            && organization != tenant
            && !(allow_personal_recovery && context.is_some_and(|t| t.tenant_kind == "personal"))
    {
        return Err(Error::Invalid("forbidden"));
    }
    // Keep the client, grant, user and session stable until the organization write commits.
    let client = oauth_clients::Entity::find_by_id(access.client_id)
        .lock_shared()
        .one(txn)
        .await?
        .filter(|client| {
            client.status == CommonStatus::Active
                && client.token_version == access.claims.client_version
        })
        .ok_or(Error::Invalid("unauthorized"))?;
    let user = access.user.id;
    let grant = crate::service::admission::access::lock_grant_access(txn, user, client.app_id)
        .await?
        .filter(|grant| grant.token_version == access.claims.access_version)
        .ok_or(Error::Invalid("unauthorized"))?;
    let session = grant
        .lock_session(txn, access.sso_session_id, config.session_idle_ttl_seconds)
        .await?
        .ok_or(Error::Invalid("unauthorized"))?;
    if let Some(id) = organization {
        lock_organization(txn, id).await?;
    }
    if !tenant_context::lock_context(txn, user, tenant).await?
        || !tenant_context::grant_context_is_current(
            txn,
            user,
            client.app_id,
            tenant,
            access.claims.tenant_version,
            access.claims.tenant_member_version,
        )
        .await?
        || crate::service::oauth2::app_session::sso_for_client(
            txn,
            access.client_session_id,
            user,
            client.id,
            client.app_id,
            tenant,
        )
        .await?
            != Some(access.sso_session_id)
        || access.claims.exp <= time::OffsetDateTime::now_utc().unix_timestamp()
    {
        return Err(Error::Invalid("unauthorized"));
    }
    security::RecentAuthPolicy::from(config)
        .require_live(&session, time::OffsetDateTime::now_utc())?;
    Ok((grant.user, client))
}
