use std::borrow::Cow;

use pero_api_axum::oauth::TokenSuccessBody;
use pero_cache_redis::rate_limit::{RateLimitError, enforce_rate_limit};
use pero_cache_redis::rate_limit_key::rl_token;
use pero_error::protocol::oauth::OAuth2ErrorCode;

use crate::state::app::AppState;

mod authorization_code;
mod client_auth;
pub(crate) mod client_credentials;
mod device_code;
mod grant;
mod refresh_token_rotation;
mod token_issuer;

#[derive(Default)]
pub struct TokenRequest {
    pub grant_type: String,
    pub device_code: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
    pub client_id: String,
    pub client_secret: Option<String>,
}

pub type TokenEndpointResult = Result<TokenSuccessBody, TokenEndpointError>;

#[derive(Debug)]
pub enum TokenEndpointError {
    OAuth {
        code: OAuth2ErrorCode,
        desc: Option<Cow<'static, str>>,
    },
    Unauthorized,
}

impl From<sea_orm::DbErr> for TokenEndpointError {
    fn from(e: sea_orm::DbErr) -> Self {
        tracing::error!(%e, "OAuth store unavailable");
        Self::error(OAuth2ErrorCode::TemporarilyUnavailable)
    }
}

impl TokenEndpointError {
    const RATE_LIMITED: &'static str = "OAuth request rate limit exceeded";

    pub(crate) fn outcome(&self) -> crate::service::monitor::Outcome {
        use crate::service::monitor::Outcome;
        use OAuth2ErrorCode as Code;
        let Self::OAuth { code, desc } = self else {
            return Outcome::Rejected;
        };
        match code {
            Code::AuthorizationPending => Outcome::Pending,
            Code::SlowDown => Outcome::SlowDown,
            Code::ExpiredToken => Outcome::Expired,
            Code::AccessDenied | Code::InvalidScope | Code::UnauthorizedClient => {
                Outcome::Restricted
            }
            Code::TemporarilyUnavailable if desc.as_deref() == Some(Self::RATE_LIMITED) => {
                Outcome::RateLimited
            }
            Code::ServerError | Code::TemporarilyUnavailable => Outcome::Dependency,
            _ => Outcome::Rejected,
        }
    }

    pub(crate) fn error(code: OAuth2ErrorCode) -> Self {
        Self::OAuth { code, desc: None }
    }

    fn invalid_grant(description: &'static str) -> Self {
        Self::error_desc(OAuth2ErrorCode::InvalidGrant, description)
    }

    pub(super) fn error_desc(code: OAuth2ErrorCode, desc: impl Into<Cow<'static, str>>) -> Self {
        Self::OAuth {
            code,
            desc: Some(desc.into()),
        }
    }
}

pub struct TokenService<'a> {
    state: &'a AppState,
}

impl<'a> TokenService<'a> {
    pub fn new(state: &'a AppState) -> Self {
        Self { state }
    }

    pub async fn authenticate_endpoint(
        &self,
        form: &TokenRequest,
        source: &str,
        limit: u64,
    ) -> Result<crate::db::entity::oauth_clients::Model, TokenEndpointError> {
        self.limit_source(form, source, limit).await?;
        self.authenticate_client(form).await
    }

    async fn limit_source(
        &self,
        form: &TokenRequest,
        source: &str,
        limit: u64,
    ) -> Result<(), TokenEndpointError> {
        // Unauthenticated traffic must not consume another client's shared quota.
        let category = if form.grant_type == crate::service::applications::client::SERVICE_GRANT {
            "machine"
        } else {
            "user"
        };
        let unavailable = || {
            TokenEndpointError::error_desc(
                OAuth2ErrorCode::TemporarilyUnavailable,
                "OAuth request rate limiter unavailable",
            )
        };
        let key = rl_token
            .key(&format!(
                "source:{limit}:{category}:{}",
                pero_utils::crypto::sha256_hex(source)
            ))
            .map_err(|_| {
                tracing::error!(category, "OAuth token rate-limit key could not be built");
                unavailable()
            })?;
        enforce_rate_limit(&self.state.cache, &key, limit)
            .await
            .map_err(|error| match error {
                RateLimitError::Denied { current, max } => {
                    tracing::warn!(
                        category,
                        current,
                        max,
                        "OAuth token request rate limit exceeded"
                    );
                    TokenEndpointError::error_desc(
                        OAuth2ErrorCode::TemporarilyUnavailable,
                        TokenEndpointError::RATE_LIMITED,
                    )
                }
                RateLimitError::Redis(error) => {
                    tracing::error!(%error, "OAuth request rate limiter unavailable");
                    unavailable()
                }
            })?;
        Ok(())
    }

    pub async fn token(&self, form: &TokenRequest, source: &str) -> TokenEndpointResult {
        self.exchange(form, source, None, None).await
    }
    pub(crate) async fn exchange(
        &self,
        form: &TokenRequest,
        source: &str,
        ip: Option<ipnetwork::IpNetwork>,
        agent: Option<String>,
    ) -> TokenEndpointResult {
        use crate::service::applications::client::{DEVICE_GRANT, SERVICE_GRANT};
        let limit = if form.grant_type == DEVICE_GRANT {
            600
        } else {
            60
        };
        let client = self.authenticate_endpoint(form, source, limit).await?;
        let result = if matches!(form.grant_type.as_str(), DEVICE_GRANT | SERVICE_GRANT)
            && (form.code.is_some()
                || form.redirect_uri.is_some()
                || form.refresh_token.is_some()
                || form.code_verifier.is_some())
            || form.device_code.is_some() && form.grant_type != DEVICE_GRANT
        {
            Err(TokenEndpointError::error(OAuth2ErrorCode::InvalidRequest))
        } else {
            match form.grant_type.as_str() {
                DEVICE_GRANT => self.poll(form, &client, ip, agent).await,
                SERVICE_GRANT => self.client_credentials(form, &client).await,
                "authorization_code" => self.handle_authorization_code(form, &client).await,
                "refresh_token" => self.handle_refresh_token(form, &client).await,
                _ => Err(TokenEndpointError::error(
                    OAuth2ErrorCode::UnsupportedGrantType,
                )),
            }
        };
        self.state.monitor.record_client(
            client.id,
            result.as_ref().map_or_else(
                |e| e.outcome(),
                |_| crate::service::monitor::Outcome::Success,
            ),
        );
        result
    }
}

#[test]
fn token_quota_denial_is_not_a_limiter_outage() {
    use crate::service::monitor::Outcome;
    let unavailable = OAuth2ErrorCode::TemporarilyUnavailable;
    let denied = TokenEndpointError::error_desc(unavailable, TokenEndpointError::RATE_LIMITED);
    let outage =
        TokenEndpointError::error_desc(unavailable, "OAuth request rate limiter unavailable");
    assert_eq!(denied.outcome(), Outcome::RateLimited);
    assert_eq!(outage.outcome(), Outcome::Dependency);
    assert_eq!(
        TokenEndpointError::error(unavailable).outcome(),
        Outcome::Dependency
    );
}

#[cfg(test)]
mod security_tests;
