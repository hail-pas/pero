use crate::{
    db::{entity::oauth_clients, enums::OauthClientType},
    service::{messaging::account_sync, oauth2::scope},
    state::app::AppState,
};
use axum::{
    Form,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use sea_orm::{DatabaseTransaction, EntityTrait, QuerySelect};

#[derive(serde::Deserialize)]
pub struct Input {
    sub: Option<uuid::Uuid>,
    username: Option<String>,
    #[serde(default)]
    client_id: String,
    client_secret: Option<String>,
}

pub(super) async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    client_id: String,
    client_secret: Option<String>,
    source: pero_api_axum::extractor::ClientIp,
    bucket: &str,
) -> super::ApiResult<(DatabaseTransaction, oauth_clients::Model)> {
    use crate::db::entity::apps;

    let (db, client) = super::client_auth::authenticate(
        state,
        headers,
        client_id,
        client_secret,
        &format!("{bucket}:{}", source.for_rate_limit()),
    )
    .await?;
    if client.r#type != OauthClientType::Confidential || !client.account_sync_enabled {
        return Err(StatusCode::FORBIDDEN.into());
    }
    let system = apps::Entity::find_by_id(client.app_id)
        .select_only()
        .column(apps::Column::System)
        .into_tuple::<bool>()
        .one(&db)
        .await?;
    if system != Some(false) {
        return Err(StatusCode::FORBIDDEN.into());
    }
    Ok((db, client))
}

pub async fn snapshot(
    State(state): State<AppState>,
    source: pero_api_axum::extractor::ClientIp,
    headers: HeaderMap,
    Form(input): Form<Input>,
) -> super::ApiResult<axum::Json<serde_json::Value>> {
    let (db, client) = authenticate(
        &state,
        &headers,
        input.client_id,
        input.client_secret,
        source,
        "account-sync",
    )
    .await?;
    let lookup = match (input.sub, input.username.as_deref().map(str::trim)) {
        (Some(sub), None) => account_sync::snapshot(&db, client.id, sub).await,
        (None, Some(username)) if !username.is_empty() && !username.contains('\0') => {
            if !scope::contains(&client.scopes, "profile") {
                return Err(StatusCode::FORBIDDEN.into());
            }
            account_sync::snapshot_by_username(&db, client.id, username).await
        }
        _ => return Err(StatusCode::BAD_REQUEST.into()),
    };
    Ok(axum::Json(lookup?.ok_or(StatusCode::NOT_FOUND)?))
}
