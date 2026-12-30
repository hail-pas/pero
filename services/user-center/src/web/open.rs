use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::state::app::AppState;

#[derive(Debug, Serialize)]
pub struct OpenIdConfiguration {
    pub issuer: String,
    pub backchannel_logout_supported: bool,
    pub backchannel_logout_session_supported: bool,
    pub authorization_endpoint: String,
    pub device_authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub introspection_endpoint: String,
    pub revocation_endpoint: String,
    pub introspection_endpoint_auth_methods_supported: Vec<&'static str>,
    pub revocation_endpoint_auth_methods_supported: Vec<&'static str>,
    pub jwks_uri: String,
    pub end_session_endpoint: String,
    pub response_types_supported: Vec<&'static str>,
    pub prompt_values_supported: Vec<&'static str>,
    pub subject_types_supported: Vec<&'static str>,
    pub id_token_signing_alg_values_supported: Vec<&'static str>,
    pub scopes_supported: Vec<&'static str>,
    pub token_endpoint_auth_methods_supported: Vec<&'static str>,
    pub claims_supported: Vec<&'static str>,
    pub code_challenge_methods_supported: Vec<&'static str>,
    pub grant_types_supported: &'static [&'static str],
}

pub async fn openid_configuration(State(state): State<AppState>) -> Response {
    let issuer = &state.config.oidc.issuer;
    let base = issuer.trim_end_matches('/');

    let doc = OpenIdConfiguration {
        issuer: issuer.clone(),
        backchannel_logout_supported: true,
        backchannel_logout_session_supported: true,
        authorization_endpoint: format!("{base}/oauth2/authorize"),
        device_authorization_endpoint: format!("{base}/api/oauth2/device_authorization"),
        token_endpoint: format!("{base}/api/oauth2/token"),
        introspection_endpoint: format!("{base}/api/oauth2/introspect"),
        revocation_endpoint: format!("{base}/api/oauth2/revoke"),
        introspection_endpoint_auth_methods_supported: vec![
            "client_secret_basic",
            "client_secret_post",
        ],
        revocation_endpoint_auth_methods_supported: vec![
            "client_secret_basic",
            "client_secret_post",
            "none",
        ],
        userinfo_endpoint: format!("{base}/api/oauth2/userinfo"),
        jwks_uri: format!("{base}/api/oauth2/jwks"),
        end_session_endpoint: format!("{base}/oauth2/session/end"),
        response_types_supported: vec!["code"],
        prompt_values_supported: vec![
            "none",
            "login",
            "consent",
            "select_account",
            "create",
            "mfa",
        ],
        subject_types_supported: vec!["public"],
        id_token_signing_alg_values_supported: vec!["RS256"],
        scopes_supported: vec!["openid", "profile", "email", "phone", "tenant.manage"],
        token_endpoint_auth_methods_supported: vec![
            "client_secret_basic",
            "client_secret_post",
            "none",
        ],
        claims_supported: vec![
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "auth_time",
            "nonce",
            "at_hash",
            "c_hash",
            "name",
            "email",
            "email_verified",
            "phone_number",
            "phone_number_verified",
            "preferred_username",
            "picture",
            "sid",
            "tenant_id",
            "tenant_kind",
            "membership_role",
        ],
        code_challenge_methods_supported: vec!["S256"],
        grant_types_supported: crate::service::applications::client::SUPPORTED_GRANT_TYPES,
    };

    (
        axum::http::StatusCode::OK,
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/json; charset=utf-8",
            ),
            (axum::http::header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        serde_json::to_string(&doc).unwrap_or_default(),
    )
        .into_response()
}
