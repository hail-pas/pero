use crate::{
    db::{
        entity::oauth_clients as oc,
        enums::{CommonStatus, OauthClientType},
    },
    service::applications::client,
};
use pero_error::protocol::oauth::OAuth2ErrorCode;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect,
    TransactionTrait,
};

use super::{TokenEndpointError, TokenRequest, TokenService};

impl TokenService<'_> {
    pub(crate) async fn revalidate_grant<C: ConnectionTrait>(
        &self,
        db: &C,
        client: &oc::Model,
        secret: Option<&str>,
    ) -> Result<(), TokenEndpointError> {
        let current = oc::Entity::find_by_id(client.id)
            .lock_shared()
            .one(db)
            .await
            .map_err(|error| {
                tracing::error!(%error, "Client policy check unavailable");
                TokenEndpointError::error_desc(
                    OAuth2ErrorCode::TemporarilyUnavailable,
                    "Client policy check unavailable",
                )
            })?;
        if !client::same_policy(current, client)
            || client
                .secret_expires_at
                .is_some_and(|at| at <= time::OffsetDateTime::now_utc())
        {
            return Err(TokenEndpointError::Unauthorized);
        }
        // A request can wait for a policy lock across the old secret's deadline.
        if client
            .previous_secret_expires_at
            .is_some_and(|end| end <= time::OffsetDateTime::now_utc())
            && !pero_utils::crypto::verify_secret(
                secret.unwrap_or_default(),
                client.secret_hash.as_deref().unwrap_or_default(),
            )
            .unwrap_or(false)
        {
            return Err(TokenEndpointError::Unauthorized);
        }
        Ok(())
    }

    pub(super) async fn authenticate_client(
        &self,
        form: &TokenRequest,
    ) -> Result<oc::Model, TokenEndpointError> {
        let client = client_query(form)
            .one(&self.state.db)
            .await?
            .ok_or(TokenEndpointError::Unauthorized)?;
        if let Some(field) = verify_credentials(&client, form)? {
            self.record_use(&client, field).await;
        }
        if client::SUPPORTED_GRANT_TYPES.contains(&form.grant_type.as_str())
            && !client.grant_types.contains(&form.grant_type)
        {
            return Err(TokenEndpointError::error(
                OAuth2ErrorCode::UnauthorizedClient,
            ));
        }

        Ok(client)
    }

    /// Introspection, revocation and sync need the client policy for the entire
    /// operation. Read it under the shared lock once on the normal path.
    pub(crate) async fn authenticate_api(
        &self,
        form: &TokenRequest,
        source: &str,
    ) -> Result<(DatabaseTransaction, oc::Model), TokenEndpointError> {
        self.limit_source(form, source, 6000).await?;
        let mut txn = self.state.db.begin().await?;
        let client = client_query(form)
            .lock_shared()
            .one(&txn)
            .await?
            .ok_or(TokenEndpointError::Unauthorized)?;
        if let Some(field) = verify_credentials(&client, form)? {
            // Sampling is independent of the API outcome. Release the read
            // lock first, then recheck policy and expiry after reacquiring it.
            txn.rollback().await?;
            self.record_use(&client, field).await;
            txn = self.state.db.begin().await?;
            self.revalidate_grant(&txn, &client, form.client_secret.as_deref())
                .await?;
        }
        Ok((txn, client))
    }

    async fn record_use(&self, client: &oc::Model, field: &'static str) {
        let statement = crate::db::pg(
            format!(
                "UPDATE oauth_clients SET {field}=statement_timestamp()
                 WHERE id=(SELECT id FROM oauth_clients
                     WHERE id=$1 AND credential_revision=$2
                       AND ({field} IS NULL OR {field}<statement_timestamp()-interval '5 minutes')
                     FOR NO KEY UPDATE SKIP LOCKED)"
            ),
            [client.id.into(), client.credential_revision.into()],
        );
        // Sampling must not block authentication behind a concurrent rotation.
        let _ = crate::db::helper::best_effort(
            &self.state.db,
            std::time::Duration::from_millis(100),
            async |txn| txn.execute_raw(statement).await,
        )
        .await;
    }
}

fn client_query(form: &TokenRequest) -> sea_orm::Select<oc::Entity> {
    oc::Entity::find().filter(oc::Column::Identifier.eq(form.client_id.trim()))
}

/// Return the timestamp column due for sampling, if any.
fn verify_credentials(
    client: &oc::Model,
    form: &TokenRequest,
) -> Result<Option<&'static str>, TokenEndpointError> {
    let now = time::OffsetDateTime::now_utc();
    if client.status != CommonStatus::Active
        || client.secret_expires_at.is_some_and(|end| end <= now)
    {
        return Err(TokenEndpointError::Unauthorized);
    }

    match client.r#type {
        OauthClientType::Confidential => {
            let secret = form.client_secret.as_deref().unwrap_or_default();
            let verify = |hash: &str| {
                pero_utils::crypto::verify_secret(secret, hash).map_err(|error| {
                    tracing::error!(
                        client_id = %client.id,
                        reason = error.code(),
                        "OAuth client secret verification unavailable"
                    );
                    TokenEndpointError::error_desc(
                        OAuth2ErrorCode::TemporarilyUnavailable,
                        "Client secret verification unavailable",
                    )
                })
            };
            let current = client.secret_hash.as_deref().unwrap_or_default();
            let (field, last) = if !current.is_empty() && verify(current)? {
                ("last_secret_use", client.last_secret_use)
            } else if client
                .previous_secret_expires_at
                .is_some_and(|end| end > now)
                && let Some(previous) = client.previous_secret_hash.as_deref()
                && verify(previous)?
            {
                ("last_previous_use", client.last_previous_use)
            } else {
                return Err(TokenEndpointError::Unauthorized);
            };
            Ok(last
                .is_none_or(|at| at < now - time::Duration::minutes(5))
                .then_some(field))
        }
        OauthClientType::Public if form.client_secret.is_none() => Ok(None),
        OauthClientType::Public => Err(TokenEndpointError::Unauthorized),
    }
}
