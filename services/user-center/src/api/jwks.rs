use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sea_orm::QuerySelect;

use crate::db::entity::identity_provider_keys as ipk;
use crate::db::helper::identity_provider::find_local_provider;
use crate::db::helper::signing_key::verification_keys;
use crate::state::app::AppState;

pub async fn jwks(State(state): State<AppState>) -> Response {
    let provider = match find_local_provider(&state.db).await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("JWKS: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "local provider not found",
            )
                .into_response();
        }
    };

    let keys = match verification_keys(provider.id)
        .select_only()
        .columns([ipk::Column::Kid, ipk::Column::PublicKeyPem])
        .into_tuple::<(String, String)>()
        .all(&state.db)
        .await
    {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("JWKS: keys query failed: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response();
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
