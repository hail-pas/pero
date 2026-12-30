use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use pero_error::protocol::oauth::{BearerError, OAuth2Error, OAuth2ErrorCode};
use serde::Serialize;

#[derive(Clone, Serialize)]
pub struct TokenSuccessBody {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    pub scope: String,
}

impl std::fmt::Debug for TokenSuccessBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSuccessBody")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

fn response(status: StatusCode, body: impl Serialize) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        axum::Json(body),
    )
        .into_response()
}

pub fn token_success_response(body: TokenSuccessBody) -> Response {
    response(StatusCode::OK, body)
}

pub fn token_error_response(code: OAuth2ErrorCode, desc: Option<&str>) -> Response {
    let mut err = OAuth2Error::new(code);
    err.description = desc.map(str::to_owned);
    response(err.status, err.response_body())
}

pub fn token_error_unauthorized_response(desc: &str) -> Response {
    let err = OAuth2Error::invalid_client(desc);
    (
        [(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"OAuth2 token endpoint\"",
        )],
        response(err.status, err.response_body()),
    )
        .into_response()
}

pub fn bearer_error_response(err: BearerError) -> Response {
    let body = serde_json::json!({
        "error": err.code.as_str(),
        "error_description": err.description.as_deref().unwrap_or(err.code.as_str()),
    });
    (
        [(header::WWW_AUTHENTICATE, err.www_authenticate_value())],
        response(err.status, body),
    )
        .into_response()
}
