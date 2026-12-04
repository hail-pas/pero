use pero_error::protocol::oauth::OAuth2ErrorCode;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect};

use super::{TokenEndpointError, TokenRequest, TokenService};
use crate::db::entity::oauth_clients as oc;
use crate::db::enums::{CommonStatus, OauthClientType};

impl TokenService<'_> {
    pub(crate) async fn revalidate_client<C: ConnectionTrait>(
        &self,
        db: &C,
        authenticated: &oc::Model,
    ) -> Result<(), TokenEndpointError> {
        let current = oc::Entity::find_by_id(authenticated.id)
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
        if current.as_ref() != Some(authenticated) {
            return Err(TokenEndpointError::unauthorized(
                "Client policy changed; authenticate again",
            ));
        }
        Ok(())
    }

    pub(super) async fn authenticate_client(
        &self,
        form: &TokenRequest,
    ) -> Result<oc::Model, TokenEndpointError> {
        let client_identifier = form.client_id.trim();
        let client = oc::Entity::find()
            .filter(oc::Column::Identifier.eq(client_identifier))
            .one(&self.state.db)
            .await
            .map_err(|e| {
                tracing::error!("Client query: {e}");
                TokenEndpointError::error_desc(
                    OAuth2ErrorCode::TemporarilyUnavailable,
                    "OAuth client lookup unavailable",
                )
            })?
            .ok_or_else(|| TokenEndpointError::unauthorized("Client not found"))?;

        if client.status != CommonStatus::Active {
            return Err(TokenEndpointError::unauthorized("Client is disabled"));
        }

        match client.r#type {
            OauthClientType::Confidential => {
                let secret = form.client_secret.as_deref().unwrap_or("");
                let hash = client.secret_hash.clone().unwrap_or_default();
                let verify = |hash: String| async move {
                    pero_utils::crypto::verify_secret_async(secret, &hash)
                        .await
                        .map_err(|error| {
                            tracing::error!(
                                client_id = %client_identifier,
                                reason = error.code(),
                                "OAuth client secret verification unavailable"
                            );
                            TokenEndpointError::error_desc(
                                OAuth2ErrorCode::TemporarilyUnavailable,
                                "Client secret verification unavailable",
                            )
                        })
                };
                let mut valid = !hash.is_empty() && verify(hash).await?;
                if !valid
                    && client
                        .previous_secret_expires_at
                        .is_some_and(|at| at > time::OffsetDateTime::now_utc())
                    && let Some(previous) = client.previous_secret_hash.clone()
                {
                    valid = verify(previous).await?;
                }
                if !valid {
                    return Err(TokenEndpointError::unauthorized("Invalid client secret"));
                }
            }
            OauthClientType::Public => {
                if form.client_secret.is_some() {
                    return Err(TokenEndpointError::unauthorized(
                        "Public client must not send secret",
                    ));
                }
            }
        }

        if crate::service::client::SUPPORTED_GRANT_TYPES.contains(&form.grant_type.as_str())
            && !client.grant_types.contains(&form.grant_type)
        {
            return Err(TokenEndpointError::error(
                OAuth2ErrorCode::UnauthorizedClient,
            ));
        }

        Ok(client)
    }
}
