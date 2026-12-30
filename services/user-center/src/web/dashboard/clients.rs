use crate::{
    db::enums::OauthClientType,
    service::{
        ManagementError,
        applications::client::{self, ClientInput, Endpoint},
    },
    state::app::AppState,
    web::util::{self, CsrfOnly, ManagementForm},
};
use axum::response::Response;
use axum::{
    Form,
    extract::{Path, State},
};
use axum_extra::extract::CookieJar;
use pero_api_axum::{json_ok, json_ok_with_sensitive};

use super::{
    dto::{ClientForm, SetEnabled},
    guard::AdminContext,
};
use uuid::Uuid;

fn client_input(form: &ClientForm) -> Result<ClientInput, ManagementError> {
    Ok(ClientInput {
        service_introspection_enabled: form.service_introspection_enabled,
        client_type: OauthClientType::try_from_str(&form.client_type)
            .map_err(|_| ManagementError::Invalid("invalid_client_type"))?,
        name: util::empty_or_opt(&form.name),
        login_uri: util::empty_or_opt(&form.login_uri),
        redirect_uris: util::parse_lines(&form.redirect_uris),
        post_logout_redirect_uris: util::parse_lines(&form.post_logout_redirect_uris),
        scopes: util::parse_comma_list(&form.scopes),
        grant_types: util::parse_comma_list(&form.grant_types),
        require_pkce: form.require_pkce,
        access_token_ttl: form.access_token_ttl,
        refresh_token_ttl: form.refresh_token_ttl,
        id_token_ttl: form.id_token_ttl,
    })
}

fn credential_response(result: Result<Option<String>, ManagementError>) -> Response {
    match result {
        Ok(Some(secret)) => json_ok_with_sensitive(serde_json::json!({"secret":secret})),
        Ok(None) => json_ok(),
        Err(error) => util::management_response(Err(error)),
    }
}

pub(super) async fn create(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    ManagementForm(form): ManagementForm<ClientForm>,
) -> Response {
    util::require_csrf!(state, jar, form);
    let (Some(app_id), Some(identifier)) = (form.app_id, form.identifier.as_deref()) else {
        return util::management_response(Err(ManagementError::Invalid("invalid_request")));
    };
    let input = match client_input(&form) {
        Ok(input) => input,
        Err(error) => return util::management_response(Err(error)),
    };
    credential_response(
        client::create(
            &state.db,
            &admin.actor(&state),
            app_id,
            identifier.trim(),
            input,
        )
        .await,
    )
}

pub(super) async fn update(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    ManagementForm(form): ManagementForm<ClientForm>,
) -> Response {
    util::require_csrf!(state, jar, form);
    if form.app_id.is_some() || form.identifier.is_some() {
        return util::management_response(Err(ManagementError::Invalid("invalid_request")));
    }
    let input = match client_input(&form) {
        Ok(input) => input,
        Err(error) => return util::management_response(Err(error)),
    };
    credential_response(client::update(&state.db, &admin.actor(&state), id, input).await)
}

#[derive(serde::Deserialize)]
pub struct CredentialPolicy {
    csrf_token: String,
    owner: String,
    days: i32,
    revision: i64,
}
pub async fn credential_policy(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Form(form): Form<CredentialPolicy>,
) -> Response {
    util::require_csrf!(state, jar, form);
    util::management_response(
        client::credential_policy(
            &state.db,
            &admin.actor(&state),
            id,
            form.revision,
            &form.owner,
            form.days,
        )
        .await,
    )
}

pub async fn reset_secret(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Form(form): Form<CsrfOnly>,
) -> Response {
    util::require_csrf!(state, jar, form);
    credential_response(
        client::reset_secret(&state.db, &admin.actor(&state), id)
            .await
            .map(Some),
    )
}

pub async fn set_enabled(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Form(form): Form<SetEnabled>,
) -> Response {
    util::require_csrf!(state, jar, form);
    util::management_response(
        client::set_enabled(&state.db, &admin.actor(&state), id, form.enabled).await,
    )
}

#[derive(serde::Deserialize)]
pub struct Rotation {
    csrf_token: String,
    grace_seconds: i64,
}
pub async fn rotate_secret(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Form(form): Form<Rotation>,
) -> Response {
    util::require_csrf!(state, jar, form);
    credential_response(
        client::rotate_secret(&state.db, &admin.actor(&state), id, form.grace_seconds)
            .await
            .map(Some),
    )
}
pub async fn retire_secret(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Form(form): Form<CsrfOnly>,
) -> Response {
    util::require_csrf!(state, jar, form);
    util::management_response(client::retire_secret(&state.db, &admin.actor(&state), id).await)
}

async fn save_endpoint(
    state: &AppState,
    admin: AdminContext,
    id: Uuid,
    endpoint: Endpoint,
) -> Response {
    match client::set_endpoint(&state.db, &admin.actor(state), id, endpoint).await {
        // Preserve the settings form's validation response for a missing client.
        Err(ManagementError::Invalid("not_found")) => pero_api_axum::json_error("not_found"),
        result => util::management_response(result),
    }
}

#[derive(serde::Deserialize)]
pub struct LogoutForm {
    csrf_token: String,
    backchannel_logout_uri: String,
}
pub async fn logout_settings(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Form(form): Form<LogoutForm>,
) -> Response {
    util::require_csrf!(state, jar, form);
    let endpoint = Endpoint::Logout(util::empty_or_opt(&form.backchannel_logout_uri));
    save_endpoint(&state, admin, id, endpoint).await
}

#[derive(serde::Deserialize)]
pub struct AccountSyncForm {
    csrf_token: String,
    account_sync_enabled: bool,
    #[serde(default)]
    account_sync_uri: String,
}

pub async fn account_sync_settings(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Form(form): Form<AccountSyncForm>,
) -> Response {
    util::require_csrf!(state, jar, form);
    let enabled = form.account_sync_enabled;
    let uri = if enabled {
        util::empty_or_opt(&form.account_sync_uri)
    } else {
        None
    };
    let endpoint = Endpoint::AccountSync { enabled, uri };
    save_endpoint(&state, admin, id, endpoint).await
}
