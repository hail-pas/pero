use crate::db::helper::signing_key::verification_keys;
use crate::state::app::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

pub async fn jwks(State(state): State<AppState>) -> Response {
    let keys = match verification_keys(&state.db).await {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("JWKS: keys query failed: {e}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };

    let jwks: Vec<serde_json::Value> = keys
        .iter()
        .filter_map(|(kid, public_key)| {
            match pero_utils::oauth::jwk::rsa_public_key_to_jwk(public_key, kid, "RS256") {
                Ok(jwk) => Some(jwk),
                Err(e) => {
                    tracing::warn!("JWKS: skip key {kid}: {e}");
                    None
                }
            }
        })
        .collect();

    axum::Json(serde_json::json!({"keys": jwks})).into_response()
}
