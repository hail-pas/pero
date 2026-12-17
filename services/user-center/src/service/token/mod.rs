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
mod refresh_token_rotation;
mod token_issuer;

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

impl TokenEndpointError {
    pub(crate) fn error(code: OAuth2ErrorCode) -> Self {
        Self::OAuth { code, desc: None }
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
        // Unauthenticated traffic must not consume another client's shared quota.
        let client_rate_limit_key = format!(
            "source:{limit}:{}:{}",
            if form.grant_type == crate::service::client::SERVICE_GRANT {
                "machine"
            } else {
                "user"
            },
            pero_utils::crypto::sha256_hex(source)
        );
        let Ok(key) = rl_token.key(&client_rate_limit_key) else {
            tracing::error!(client_id = %form.client_id, "OAuth token rate-limit key could not be built");
            return Err(TokenEndpointError::error_desc(
                OAuth2ErrorCode::TemporarilyUnavailable,
                "OAuth request rate limiter unavailable",
            ));
        };
        match enforce_rate_limit(&self.state.cache, &key, limit).await {
            Ok(()) => {}
            Err(RateLimitError::Denied { current, max }) => {
                tracing::warn!(
                    client_id = %form.client_id,
                    current,
                    max,
                    "OAuth token request rate limit exceeded"
                );
                return Err(TokenEndpointError::error_desc(
                    OAuth2ErrorCode::TemporarilyUnavailable,
                    "OAuth request rate limit exceeded",
                ));
            }
            Err(RateLimitError::Redis(e)) => {
                tracing::error!(error = %e, "rate_limit_check redis error");
                return Err(TokenEndpointError::error_desc(
                    OAuth2ErrorCode::TemporarilyUnavailable,
                    "OAuth request rate limiter unavailable",
                ));
            }
        }

        self.authenticate_client(form).await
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
        use crate::service::client::{DEVICE_GRANT, SERVICE_GRANT};
        let limit = if form.grant_type == DEVICE_GRANT {
            600
        } else {
            60
        };
        let client = self.authenticate_endpoint(form, source, limit).await?;
        if matches!(form.grant_type.as_str(), DEVICE_GRANT | SERVICE_GRANT)
            && (form.code.is_some()
                || form.redirect_uri.is_some()
                || form.refresh_token.is_some()
                || form.code_verifier.is_some())
            || form.device_code.is_some() && form.grant_type != DEVICE_GRANT
        {
            return Err(TokenEndpointError::error(OAuth2ErrorCode::InvalidRequest));
        }
        match form.grant_type.as_str() {
            DEVICE_GRANT => self.poll(form, &client, ip, agent).await,
            SERVICE_GRANT => self.client_credentials(form, &client).await,
            "authorization_code" => self.handle_authorization_code(form, &client).await,
            "refresh_token" => self.handle_refresh_token(form, &client).await,
            _ => Err(TokenEndpointError::error(
                OAuth2ErrorCode::UnsupportedGrantType,
            )),
        }
    }
}

#[cfg(test)]
mod security_tests;
