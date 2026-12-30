//! Transactional RP session tracking and at-least-once OIDC logout delivery.
use crate::state::app::AppState;
use pero_http_client_core::HttpClientExt;
use sea_orm::{DbErr, FromQueryResult, TransactionTrait};
use uuid::Uuid;

pub(in crate::service) const EVENT_TOKEN_TTL_SECONDS: i64 = 120;

#[derive(FromQueryResult)]
struct Delivery {
    id: Uuid,
    session_id: Uuid,
    user_id: Uuid,
    endpoint: String,
    identifier: String,
}
pub(crate) async fn deliver_one(state: &AppState) -> Result<bool, DbErr> {
    let lease = Uuid::now_v7();
    let job = Delivery::find_by_statement(super::delivery::Queue::Logout.claim(lease))
        .one(&state.db)
        .await?;
    let Some(job) = job else {
        return Ok(false);
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = serde_json::json!({
        "iss":state.config.oidc.issuer,"aud":job.identifier,"sub":job.user_id,"sid":job.session_id,
        "iat":now,"exp":now+EVENT_TOKEN_TTL_SECONDS,"jti":job.id,
        "events":{"http://schemas.openid.net/event/backchannel-logout":{}}
    });
    super::delivery::Queue::Logout
        .deliver(state, job.id, lease, &job.endpoint, &claims)
        .await
}

pub(in crate::service) async fn send_signed(
    state: &AppState,
    endpoint: &str,
    token_type: &str,
    field: &str,
    claims: &serde_json::Value,
) -> Result<(), &'static str> {
    pero_utils::redirect::validate_provider_endpoint_uri(endpoint)
        .map_err(|_| "invalid_endpoint")?;
    let txn = state.db.begin().await.map_err(|_| "database_error")?;
    let key = crate::db::helper::signing_key::require_active_signing_key(&txn)
        .await
        .map_err(|_| "signing_unavailable")?;
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(key.kid.clone());
    header.typ = Some(token_type.into());
    let signing_key = state
        .signing_keys
        .get(&key.private_key)
        .map_err(|_| "signing_unavailable")?;
    let token = jsonwebtoken::encode(&header, claims, signing_key.as_ref())
        .map_err(|_| "signing_unavailable")?;
    key.record_issuance(&txn, EVENT_TOKEN_TTL_SECONDS)
        .await
        .map_err(|_| "signing_unavailable")?;
    txn.commit().await.map_err(|_| "database_error")?;
    state
        .http_client
        .post(endpoint)
        .no_retry()
        .form(&[(field, token)])
        .send()
        .await
        .map_err(|_| "delivery_failed")?;
    Ok(())
}
pub fn start(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(super::delivery::poll_queue(
        state,
        "backchannel_logout",
        4,
        async |state| deliver_one(&state).await,
    ))
}
