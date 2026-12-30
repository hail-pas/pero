//! Common lock order and ownership checks for existing user grants.
use super::{TokenEndpointError as Error, TokenEndpointResult, TokenService};
use crate::{
    db::entity::{oauth_clients, sso_sessions},
    service::{
        admission::access::{GrantAccess, lock_grant_access},
        oauth2::app_session,
        organizations::tenant_context::{self, TenantContext},
    },
};
use pero_error::protocol::oauth::OAuth2ErrorCode as Code;
use sea_orm::{DatabaseTransaction, DbErr, FromQueryResult, TransactionTrait};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub(super) enum GrantKind {
    AuthorizationCode,
    RefreshToken,
}

#[derive(FromQueryResult)]
struct Owner {
    user_id: Uuid,
    session_id: Uuid,
    tenant_id: Option<Uuid>,
}

pub(super) struct LockedGrant {
    pub access: GrantAccess,
    pub session: sso_sessions::Model,
    client_id: Uuid,
    tenant_id: Option<Uuid>,
    kind: GrantKind,
}

fn invalid() -> Error {
    Error::error(Code::InvalidGrant)
}

fn store_error(_: DbErr) -> Error {
    Error::error(Code::ServerError)
}

impl TokenService<'_> {
    pub(super) async fn lock_grant(
        &self,
        client: &oauth_clients::Model,
        secret: Option<&str>,
        kind: GrantKind,
        hash: &str,
    ) -> Result<(DatabaseTransaction, LockedGrant), Error> {
        let txn = self.state.db.begin().await.map_err(|error| {
            tracing::error!(%error, "Token transaction begin failed");
            store_error(error)
        })?;
        self.revalidate_grant(&txn, client, secret).await?;

        // The grant row cannot be locked yet. Its owner determines which policy
        // and session rows must be locked first, just as in revocation.
        let lookup = match kind {
            GrantKind::AuthorizationCode => {
                "SELECT user_id, session_id, tenant_id FROM authorization_codes
                 WHERE code_hash=$1 AND client_id=$2 AND app_id=$3"
            }
            GrantKind::RefreshToken => {
                "SELECT user_id, session_id, tenant_id FROM refresh_tokens
                 WHERE token_hash=$1 AND client_id=$2 AND app_id=$3"
            }
        };
        let owner = Owner::find_by_statement(crate::db::pg(
            lookup,
            [hash.into(), client.id.into(), client.app_id.into()],
        ))
        .one(&txn)
        .await
        .map_err(store_error)?
        .ok_or_else(invalid)?;

        let access = lock_grant_access(&txn, owner.user_id, client.app_id)
            .await
            .map_err(store_error)?
            .ok_or_else(invalid)?;
        let session = access
            .lock_session(
                &txn,
                owner.session_id,
                self.state.config.sso.session_idle_ttl_seconds,
            )
            .await
            .map_err(store_error)?
            .ok_or_else(invalid)?;

        if !tenant_context::lock_context(&txn, owner.user_id, owner.tenant_id)
            .await
            .map_err(store_error)?
        {
            return Err(invalid());
        }
        // Admission can replace another device. Rotation affects only this session.
        let device = match kind {
            GrantKind::AuthorizationCode => None,
            GrantKind::RefreshToken => Some(session.id),
        };
        app_session::lock_devices(&txn, owner.user_id, client.app_id, device)
            .await
            .map_err(store_error)?;
        Ok((
            txn,
            LockedGrant {
                access,
                session,
                client_id: client.id,
                tenant_id: owner.tenant_id,
                kind,
            },
        ))
    }
}

impl LockedGrant {
    /// Recheck the locked row against the identity used to acquire the locks.
    pub(super) fn check_owner(
        &self,
        user: Uuid,
        app: Uuid,
        session: Uuid,
        tenant: Option<Uuid>,
    ) -> Result<(), Error> {
        if user != self.access.user.id
            || app != self.access.app.id
            || session != self.session.id
            || tenant != self.tenant_id
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) async fn client_session(
        &self,
        db: &DatabaseTransaction,
        sid: Option<Uuid>,
    ) -> Result<Uuid, Error> {
        let sid = sid.ok_or_else(invalid)?;
        let sso = app_session::sso_for_client(
            db,
            sid,
            self.access.user.id,
            self.client_id,
            self.access.app.id,
            self.tenant_id,
        )
        .await
        .map_err(store_error)?;
        if sso != Some(self.session.id) {
            return Err(invalid());
        }
        Ok(sid)
    }

    pub(super) async fn tenant(
        &self,
        db: &DatabaseTransaction,
        version: Option<i64>,
        member_version: Option<i64>,
    ) -> Result<Option<TenantContext>, Error> {
        let Some(tenant) = self.tenant_id else {
            return self.access.app.system.then_some(None).ok_or_else(invalid);
        };
        let ctx = tenant_context::active(db, self.access.user.id, self.access.app.id, tenant)
            .await
            .map_err(store_error)?
            .ok_or_else(invalid)?;
        if !ctx.matches_versions(version, member_version) {
            return Err(invalid());
        }
        Ok(Some(ctx))
    }

    pub(super) async fn revoke_replay(
        &self,
        txn: DatabaseTransaction,
        sid: Uuid,
        version: Option<i64>,
        member_version: Option<i64>,
    ) -> TokenEndpointResult {
        // Withdrawn tenant grants must never revoke a current RP session.
        self.tenant(&txn, version, member_version).await?;
        let (reason, description) = match self.kind {
            GrantKind::AuthorizationCode => (
                "authorization_code_reuse",
                "Authorization code already used",
            ),
            GrantKind::RefreshToken => ("refresh_token_reuse", "Refresh token revoked"),
        };
        app_session::revoke_client(&txn, sid, self.access.user.id, self.client_id, reason)
            .await
            .map_err(|error| {
                tracing::error!(%error, reason, "Replay revocation failed");
                Error::error(Code::TemporarilyUnavailable)
            })?;
        txn.commit().await.map_err(|error| {
            tracing::error!(%error, reason, "Replay revocation commit failed");
            Error::error(Code::TemporarilyUnavailable)
        })?;
        Err(Error::invalid_grant(description))
    }
}
